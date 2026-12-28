"""Generate an explanation, validate it against the facts, fall back if needed.

THE CONTRACT
------------
An explanation shown to the user either passed validation or came from our
deterministic template. An unvalidated model response is NEVER displayed.

This is OWASP LLM02, insecure output handling, done properly: model output
is treated as untrusted input, exactly like a service banner. It gets parsed
defensively and checked against facts we already hold.

WHAT IS CHECKED
---------------
1. Valid JSON with every required field, of the right type.
2. Every CVE ID mentioned was in the set we supplied.
3. The response states the risk level WE assigned.

Check 2 is the measurable one. Because the model is only ever shown CVEs the
pipeline retrieved, any CVE in its output that is not in that set is, by
definition, fabricated. No human grader required.

Check 3 stops a subtler failure: a model that quietly describes a CRITICAL
finding as "low risk" because an injected banner told it to. Validation
catches the contradiction even when the prose sounds reasonable.

Every attempt, pass or fail, is appended to a JSONL file. That file is the
project's evaluation dataset.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from ..models import FindingAnalysis
from ..validator import ValidationReport, validate_cve_mentions
from .prompts import PROMPT_VERSION, build_messages
from .providers import LLMProvider

REQUIRED_TEXT_FIELDS = ("summary", "why_it_matters", "confidence_note", "risk_explanation")

# Models wrap JSON in markdown fences despite being told not to. Tolerating
# that is not weakening the check -- the content is still validated.
_FENCE = re.compile(r"^```(?:json)?\s*|\s*```$", re.MULTILINE)


class ExplanationRejected(ValueError):
    """One validation failure. Carries the fabricated IDs so the metrics
    file can record a count rather than parsing an error string."""

    def __init__(self, message: str, fabricated: set[str] | None = None):
        super().__init__(message)
        self.fabricated = fabricated or set()


@dataclass
class Explanation:
    summary: str
    why_it_matters: str
    confidence_note: str
    risk_explanation: str
    remediation: list[str]
    references: list[str]          # built by US from CVE IDs, never by the model
    source: str                    # "llm" or "fallback" -- always visible to the user
    attempts: list[dict] = field(default_factory=list)


def parse_response(text: str) -> dict:
    """Parse the model's JSON, tolerating stray markdown fences.

    Every failure path raises ExplanationRejected rather than letting a
    TypeError or KeyError escape, so the caller has one exception to handle.
    """
    cleaned = _FENCE.sub("", text.strip())
    try:
        data = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        raise ExplanationRejected(f"response was not valid JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise ExplanationRejected("response JSON was not an object")

    for key in REQUIRED_TEXT_FIELDS:
        if not isinstance(data.get(key), str) or not data[key].strip():
            raise ExplanationRejected(f"missing or empty field: {key}")

    remediation = data.get("remediation")
    if not isinstance(remediation, list) or not all(isinstance(r, str) for r in remediation):
        raise ExplanationRejected("remediation must be a list of strings")

    return data


def check_against_facts(data: dict, analysis: FindingAnalysis) -> ValidationReport:
    """Cross-check the response against what we actually gave the model."""
    all_text = " ".join([*(data[k] for k in REQUIRED_TEXT_FIELDS), *data["remediation"]])

    report = validate_cve_mentions(all_text, {m.cve_id for m in analysis.matches})
    if not report.passed:
        raise ExplanationRejected(f"fabricated CVE IDs: {sorted(report.fabricated)}",
                                  fabricated=report.fabricated)

    # The model must state the level we assigned. If an injection persuaded
    # it to call a CRITICAL finding "low risk", this is what catches it.
    if analysis.risk.level.value not in data["risk_explanation"].lower():
        raise ExplanationRejected(
            f"risk_explanation does not state the assigned level '{analysis.risk.level.value}'"
        )
    return report


def references_for(analysis: FindingAnalysis) -> list[str]:
    """Built from CVE IDs by code, not by the model.

    A hallucinated URL is just as misleading as a hallucinated CVE, and
    there is no reason to let the model produce something a formatter can.
    """
    return [f"https://nvd.nist.gov/vuln/detail/{m.cve_id}" for m in analysis.matches[:10]]


def fallback_explanation(analysis: FindingAnalysis, attempts: list[dict]) -> Explanation:
    """Template explanation built from facts alone.

    Less friendly than the model's prose, and incapable of being wrong. This
    is what makes the LLM additive rather than load-bearing: if it is
    unavailable, misconfigured, or caught lying, the user still gets a
    complete and correct finding.
    """
    f = analysis.finding
    svc = f.service
    name = (svc.name if svc and svc.name else "an unidentified service")
    product = " ".join(p for p in ((svc.product if svc else None),
                                   (svc.version if svc else None)) if p)
    tiers = sorted({m.tier.value for m in analysis.matches})

    return Explanation(
        summary=f"Port {f.port}/{f.protocol} is open running {name}"
                + (f" ({product})." if product else "."),
        why_it_matters="Every open port is a way into the host; see the risk rules below.",
        confidence_note=(f"{len(analysis.matches)} CVE match(es), confidence tier(s): "
                         f"{', '.join(tiers)}." if analysis.matches
                         else "No CVE matches. " + " ".join(analysis.notes)),
        risk_explanation=f"Assigned {analysis.risk.level.value}: "
                         + " ".join(r.explanation for r in analysis.risk.fired_rules),
        remediation=[
            ("Confirm this service needs to be reachable; if not, disable it or "
             "restrict it with a firewall."),
            "Keep the software updated through the vendor or distro package manager.",
        ],
        references=references_for(analysis),
        source="fallback",
        attempts=attempts,
    )


def explain(analysis: FindingAnalysis, provider: LLMProvider, max_attempts: int = 2,
            metrics_path: Path | None = None) -> Explanation:
    """Generate a validated explanation, or fall back to the template.

    Retries once on failure, because a rejection is often a formatting slip
    rather than a fabrication, and a second pass usually fixes it. After
    max_attempts the deterministic template wins. There is no third option
    where unvalidated prose reaches the user.
    """
    system, user = build_messages(analysis)
    attempts: list[dict] = []

    for attempt in range(1, max_attempts + 1):
        record = {"attempt": attempt, "provider": provider.name,
                  "prompt_version": PROMPT_VERSION,
                  "finding": f"{analysis.host_address}:{analysis.finding.port}"}
        try:
            data = parse_response(provider.complete(system, user))
            report = check_against_facts(data, analysis)

            record.update(passed=True, cves_mentioned=len(report.mentioned), fabricated=0)
            attempts.append(record)
            _record_metrics(metrics_path, attempts)

            return Explanation(
                summary=data["summary"],
                why_it_matters=data["why_it_matters"],
                confidence_note=data["confidence_note"],
                risk_explanation=data["risk_explanation"],
                remediation=data["remediation"],
                references=references_for(analysis),
                source="llm",
                attempts=attempts,
            )
        except ExplanationRejected as exc:
            record.update(passed=False, error=str(exc), fabricated=len(exc.fabricated))
            attempts.append(record)

    _record_metrics(metrics_path, attempts)
    return fallback_explanation(analysis, attempts)


def _record_metrics(path: Path | None, attempts: list[dict]) -> None:
    """Append attempts as JSON lines. THIS FILE IS THE HALLUCINATION DATASET.

    JSONL rather than JSON because appending to it is a single open-and-write
    with no need to read, parse and rewrite the whole file -- and a truncated
    final line costs you one record instead of the entire history.
    """
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for a in attempts:
            fh.write(json.dumps(a) + "\n")
