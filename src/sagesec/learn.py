"""Predict-then-reveal learning mode.

WHY THIS EXISTS
---------------
Showing someone an answer feels like teaching and mostly isn't. They read it,
it makes sense, they feel informed, and a week later they cannot reproduce
any of it. Recognition is not recall.

Having someone COMMIT to a guess first, then compare against the real
answer, is retrieval practice -- one of the most reliably supported findings
in learning research. The gap between what you guessed and what is true is
where the learning happens, and you only get that gap if you guessed first.

So: the learner sees exactly what raw Nmap would show them. Nothing else.
They predict. Only then does SAGE reveal what it found.

This is the feature that makes SAGE a teaching tool rather than an answer
machine. Without it, the project is a nicer-looking scanner.

WHY ask AND show ARE PARAMETERS
-------------------------------
Defaulting to input() and print() keeps normal use simple, but passing them
in means a test can drive an entire session with scripted answers and assert
on everything displayed. An interactive feature that cannot be tested tends
to rot quietly.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .models import FindingAnalysis, RiskLevel

Ask = Callable[[str], str]
Show = Callable[[str], None]

# Ordered low to high. Index distance is how "close" a guess was.
LEVELS = [lvl.value for lvl in RiskLevel]


@dataclass
class SessionResult:
    total: int = 0
    exact: int = 0
    close: int = 0                 # off by exactly one level
    guesses: list[dict] = field(default_factory=list)

    @property
    def score_percent(self) -> int:
        return round(100 * self.exact / self.total) if self.total else 0


def raw_nmap_line(a: FindingAnalysis) -> str:
    """What the learner sees BEFORE guessing: plain Nmap output, nothing more.

    This function is the integrity of the whole exercise. If it leaked the
    tier, the CVE count or the risk level, the learner would be guessing
    from the answer. There is a test asserting "CVE" never appears here.
    """
    f = a.finding
    svc = f.service
    name = svc.name if svc and svc.name else "unknown"
    detail = " ".join(p for p in ((svc.product if svc else None),
                                  (svc.version if svc else None)) if p)
    return f"{f.port}/{f.protocol}  {f.state}  {name}  {detail}".rstrip()


def _ask_level(ask: Ask, show: Show) -> str:
    """Re-ask until the answer is one of the five levels.

    Deliberately forgiving: a typo should not end the session or silently
    record a wrong answer the learner did not intend.
    """
    while True:
        answer = ask(f"  Risk level? ({'/'.join(LEVELS)}): ").strip().lower()
        if answer in LEVELS:
            return answer
        show("  Please type one of the listed levels.")


def reveal(a: FindingAnalysis, show: Show) -> None:
    """Show the analysis AFTER the guess is locked in.

    Deliberately shows the REASONING, not just the verdict: the match reason,
    the fired rule IDs, the pipeline notes. A learner who sees only
    "CRITICAL" learns a label. One who sees "within affected range [8.5, 9.8)
    but Ubuntu may have backported it" learns how the judgment was made.
    """
    ident = a.identity
    show("  --- SAGE's analysis ---")

    if ident:
        version = ident.version or "unknown version"
        distro = f" ({ident.distro} package)" if ident.distro else ""
        show(f"  Identified as: {ident.vendor}:{ident.product} {version}{distro}")

    for note in a.notes:
        show(f"  Note: {note}")

    if a.matches:
        show(f"  CVE matches: {len(a.matches)}")
        for m in a.matches[:3]:
            score = f"CVSS {m.cvss.score}" if m.cvss else "no CVSS"
            kev = ", actively exploited (KEV)" if m.in_kev else ""
            show(f"    {m.cve_id}  [{m.tier.value}]  {score}{kev}")
            show(f"      why: {m.reason}")
        if len(a.matches) > 3:
            show(f"    ... and {len(a.matches) - 3} more")
    else:
        show("  CVE matches: none")

    show(f"  Risk: {a.risk.level.value.upper()}")
    for rule in a.risk.fired_rules:
        show(f"    {rule.rule_id}: {rule.explanation}")


def run_session(analyses: list[FindingAnalysis], ask: Ask = input,
                show: Show = print) -> SessionResult:
    """Run one practice session over a scan's findings."""
    result = SessionResult()
    show("Predict first, then compare. There are no penalties -- the gap between "
         "your guess and the analysis is where the learning happens.\n")

    for i, a in enumerate(analyses, start=1):
        show(f"[{i}/{len(analyses)}] Host {a.host_address}")
        show(f"  {raw_nmap_line(a)}")

        # Three questions, in the order an analyst actually thinks: what is
        # it, how bad is it, what do I do. The service and action answers are
        # recorded but not graded -- there is no single right answer, and
        # scoring them would make the exercise feel like a quiz.
        service_guess = ask("  What do you think this service does? ").strip()
        level_guess = _ask_level(ask, show)
        action_guess = ask("  What would you check or do first? ").strip()

        reveal(a, show)

        actual = a.risk.level.value
        distance = abs(LEVELS.index(level_guess) - LEVELS.index(actual))
        if distance == 0:
            show("  Your risk call: exactly right.")
            result.exact += 1
        elif distance == 1:
            show(f"  Your risk call: close (you said {level_guess}).")
            result.close += 1
        else:
            show(f"  Your risk call: you said {level_guess}. Compare your reasoning "
                 f"with the rules above.")

        result.total += 1
        result.guesses.append({
            "finding": raw_nmap_line(a),
            "service_guess": service_guess,
            "level_guess": level_guess,
            "actual": actual,
            "action_guess": action_guess,
        })
        show("")

    show(f"Session complete: {result.exact}/{result.total} exact, {result.close} close "
         f"({result.score_percent}% exact).")
    return result
