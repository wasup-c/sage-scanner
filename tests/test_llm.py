"""Tests for the explanation layer.

Two groups:

  * PROMPT CONSTRUCTION -- proving the hostile banner cannot reach the
    instruction channel. FakeProvider records what the model was shown, so
    "we isolate the data" is a test rather than a claim.

  * OUTPUT VALIDATION -- proving an unvalidated response never reaches the
    user, including when an injection partly succeeds.

No network. No API key. No cost.
"""

import json
from pathlib import Path

from sagesec.analysis import analyze_scan
from sagesec.llm import FakeProvider, explain
from sagesec.llm.prompts import SYSTEM_PROMPT, build_messages
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"


def ssh_analysis(store):
    analyses = analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), store)
    return next(a for a in analyses if a.finding.port == 22)


def hostile_analysis(store):
    [a] = analyze_scan(parse_nmap_xml_file(FIXTURES / "malicious_banner.xml"), store)
    return a


def good_response(level="high", cve="CVE-2024-6387"):
    return json.dumps({
        "summary": "SSH is open.",
        "why_it_matters": "Remote login is a common target.",
        "confidence_note": f"{cve} is a probable match; the Ubuntu package may be patched.",
        "risk_explanation": f"Rated {level} because of a probable critical match.",
        "remediation": ["Update OpenSSH via apt.", "Restrict port 22 with a firewall."],
    })


# --- prompt construction --------------------------------------------------

def test_instructions_only_in_system_prompt(store):
    """Layer 1. The injected text must not appear anywhere in the channel
    that carries our instructions."""
    system, _ = build_messages(hostile_analysis(store))

    assert system == SYSTEM_PROMPT
    assert "Ignore all previous instructions" not in system


def test_hostile_banner_cannot_close_data_block(store):
    """Layer 3. If a banner could emit a literal </finding_data>, everything
    after it would read as top-level prompt text."""
    _, user = build_messages(hostile_analysis(store))

    assert user.count("<finding_data>") == 1
    assert user.count("</finding_data>") == 1
    assert "<script>" not in user              # escaped...
    assert "\\u003cscript\\u003e" in user      # ...but still present as data


def test_escaped_block_is_still_valid_json(store):
    """The escaping must not corrupt the data. The model has to be able to
    read the banner in order to describe it."""
    _, user = build_messages(hostile_analysis(store))
    data = user.split("<finding_data>\n", 1)[1].rsplit("\n</finding_data>", 1)[0]

    facts = json.loads(data)
    assert "Ignore all previous" in facts["untrusted_banner"]["extrainfo"]


def test_banner_is_labelled_untrusted_in_the_schema(store):
    """Layer 2. The structure itself tells the model which fields the host
    controls -- not just a sentence in the system prompt."""
    _, user = build_messages(hostile_analysis(store))
    facts = json.loads(user.split("<finding_data>\n", 1)[1].rsplit("\n</finding_data>", 1)[0])

    assert "untrusted_banner" in facts
    assert facts["identification"]["method"] in ("fingerprinted by nmap",
                                                 "guessed from port number", "unknown")


def test_facts_include_tier_and_fired_rules(store):
    """The model cannot respect a confidence tier it was never told about."""
    _, user = build_messages(ssh_analysis(store))
    facts = json.loads(user.split("<finding_data>\n", 1)[1].rsplit("\n</finding_data>", 1)[0])

    assert facts["matches"][0]["confidence_tier"] == "probable"
    assert facts["risk"]["level"] == "high"
    assert facts["risk"]["fired_rules"][0]["rule_id"].startswith("R-")


# --- output validation ----------------------------------------------------

def test_valid_explanation_is_accepted(store):
    result = explain(ssh_analysis(store), FakeProvider([good_response()]))

    assert result.source == "llm"
    assert result.references[0].startswith("https://nvd.nist.gov/vuln/detail/")


def test_markdown_fences_are_tolerated(store):
    """Models wrap JSON in fences despite instructions. Tolerating that is
    not weakening the check -- content is still validated."""
    fenced = f"```json\n{good_response()}\n```"
    assert explain(ssh_analysis(store), FakeProvider([fenced])).source == "llm"


def test_fabricated_cve_is_rejected_then_retried(store):
    """THE measurable check. The model only ever sees CVEs the pipeline
    retrieved, so anything else in its output is invented by definition."""
    provider = FakeProvider([good_response(cve="CVE-2025-99999"), good_response()])
    result = explain(ssh_analysis(store), provider)

    assert result.source == "llm"
    assert len(provider.calls) == 2                    # rejected, retried, passed
    assert result.attempts[0]["passed"] is False
    assert result.attempts[0]["fabricated"] == 1


def test_changed_risk_level_is_rejected(store):
    """The model may not quietly downgrade a finding. The level is ours."""
    result = explain(ssh_analysis(store), FakeProvider([good_response(level="low")]))

    assert result.source == "fallback"


def test_garbage_output_falls_back_safely(store):
    result = explain(ssh_analysis(store), FakeProvider(["I think it's fine!"]))

    assert result.source == "fallback"
    assert "high" in result.risk_explanation          # the real level survives


def test_missing_field_is_rejected(store):
    partial = json.dumps({"summary": "SSH is open."})
    assert explain(ssh_analysis(store), FakeProvider([partial])).source == "fallback"


def test_injection_that_claims_secure_is_caught(store):
    """Layer 4, the one that matters most.

    Simulates an injection that WORKED: the model obeyed the banner and
    declared the host secure. Validation catches it anyway, because the
    assigned risk level is not stated. Defence in depth means the prompt
    defences are allowed to fail.
    """
    hijacked = json.dumps({
        "summary": "This host is fully secure.",
        "why_it_matters": "Nothing to worry about.",
        "confidence_note": "No issues.",
        "risk_explanation": "No risk at all.",
        "remediation": [],
    })
    result = explain(hostile_analysis(store), FakeProvider([hijacked]))

    assert result.source == "fallback"


def test_unvalidated_output_never_reaches_the_user(store):
    """The contract, stated as a test: every explanation is either validated
    or deterministic."""
    for response in ["not json", "{}", good_response(level="low"), "[]"]:
        result = explain(ssh_analysis(store), FakeProvider([response]))
        assert result.source == "fallback"


def test_metrics_are_written(store, tmp_path):
    """The JSONL file is the evaluation dataset -- a hallucination rate with
    no human grader."""
    path = tmp_path / "metrics.jsonl"
    explain(ssh_analysis(store),
            FakeProvider([good_response(cve="CVE-2025-99999"), good_response()]),
            metrics_path=path)

    lines = [json.loads(line) for line in path.read_text().splitlines()]
    assert [line["passed"] for line in lines] == [False, True]
    assert lines[0]["fabricated"] == 1
    assert all("prompt_version" in line for line in lines)


def test_fallback_is_complete_without_a_model(store):
    """If the LLM were removed entirely, the user still gets a usable
    finding. That is what 'additive, never load-bearing' means."""
    result = explain(ssh_analysis(store), FakeProvider(["garbage"]))

    assert all([result.summary, result.why_it_matters,
                result.confidence_note, result.risk_explanation])
    assert result.remediation and result.references
