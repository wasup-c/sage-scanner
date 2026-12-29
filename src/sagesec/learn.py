"""Predict-then-reveal learning mode.

WHY THIS EXISTS
---------------
Showing someone an answer feels like teaching and mostly isn't. They read
it, it makes sense, they feel informed, and a week later they cannot
reproduce any of it. Recognition is not recall.

Having someone COMMIT to a guess first, then compare against the real
answer, is retrieval practice. The gap between the guess and the truth is
where the learning happens, and you only get that gap if you guessed first.

WHAT THE LEARNER SEES
---------------------
Exactly the Nmap line, as it would appear in a terminal. No tier, no CVE
count, no risk level. Realism matters: the point is to practise reading what
you will actually be looking at.

THE QUESTIONS
-------------
Multiple choice, generated from the finding (see questions.py):

  1. What does this service do?          -- vocabulary
  2. What does the version string mean?  -- the skill the project rests on
  3. What risk level?                    -- the one that gets scored
  4. What would you do first?            -- finding into action

Question 2 is the important one. Every confidence tier in SAGE comes down to
reading a string like "8.9p1 Ubuntu 3ubuntu0.10" and noticing that "Ubuntu"
is why the match is probable rather than confirmed. A learner who cannot
read that cannot understand the tool's central idea.

Only the risk question is scored. The others give immediate feedback and
move on -- scoring everything would turn practice into an exam, which is the
opposite of the intent.

WHY ask AND show ARE PARAMETERS
-------------------------------
Defaulting to input() and print() keeps normal use simple; injecting them
means a test can drive a whole session with scripted answers and assert on
every line displayed. Interactive features that cannot be tested rot.
"""

from __future__ import annotations

import random
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from .models import FindingAnalysis, RiskLevel
from .questions import Question, questions_for

Ask = Callable[[str], str]
Show = Callable[[str], None]
Shuffle = Callable[[list], None]

# Ordered low to high. Index distance is how close a risk guess was.
LEVELS = [lvl.value for lvl in RiskLevel]


@dataclass
class SessionResult:
    total: int = 0
    exact: int = 0                 # risk level guessed exactly
    close: int = 0                 # risk level off by one
    questions_asked: int = 0
    questions_right: int = 0
    guesses: list[dict] = field(default_factory=list)

    @property
    def score_percent(self) -> int:
        return round(100 * self.exact / self.total) if self.total else 0

    @property
    def question_percent(self) -> int:
        return (round(100 * self.questions_right / self.questions_asked)
                if self.questions_asked else 0)


def raw_nmap_line(a: FindingAnalysis) -> str:
    """What the learner sees BEFORE answering: plain Nmap output, nothing more.

    This function is the integrity of the exercise. If it leaked the tier,
    the CVE count or the risk level, the learner would be reading the answer
    rather than reasoning toward it. A test asserts none of those appear.
    """
    f = a.finding
    svc = f.service
    name = svc.name if svc and svc.name else "unknown"
    detail = " ".join(p for p in ((svc.product if svc else None),
                                  (svc.version if svc else None)) if p)
    return f"{f.port}/{f.protocol}  {f.state}  {name}  {detail}".rstrip()


def _ask_choice(q: Question, ask: Ask, show: Show, shuffle: Shuffle) -> bool:
    """Present one multiple-choice question. Returns whether it was answered
    correctly. Feedback is shown either way -- a wrong answer that explains
    itself teaches more than a right one that does not."""
    options = list(q.choices)
    shuffle(options)

    show(f"\n  {q.prompt}")
    for i, choice in enumerate(options, start=1):
        show(f"    {i}) {choice.text}")

    while True:
        raw = ask(f"  Your answer (1-{len(options)}): ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            picked = options[int(raw) - 1]
            break
        show(f"  Please enter a number from 1 to {len(options)}.")

    show(f"  {'Correct.' if picked.correct else 'Not quite.'} {picked.feedback}")
    if not picked.correct:
        show(f"  The answer was: {q.answer.text}")
    return picked.correct


def _ask_level(ask: Ask, show: Show) -> str:
    """The scored question. Free-form rather than multiple choice, because
    the five levels are a fixed vocabulary the learner should internalise
    rather than pick from a list each time."""
    while True:
        answer = ask(f"\n  What risk level would you assign? "
                     f"({'/'.join(LEVELS)}): ").strip().lower()
        if answer in LEVELS:
            return answer
        show("  Please type one of the listed levels.")


def reveal(a: FindingAnalysis, show: Show) -> None:
    """Show the analysis AFTER the guesses are locked in.

    Shows the REASONING, not just the verdict. A learner who sees "HIGH"
    learns a label; one who sees "within affected range [8.5, 9.8) but Ubuntu
    may have backported it" learns how the judgment was made.
    """
    ident = a.identity
    show("\n  --- SAGE's analysis ---")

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


def run_session(analyses: Sequence[FindingAnalysis], ask: Ask = input,
                show: Show = print, shuffle: Shuffle = random.shuffle,
                limit: int | None = None) -> SessionResult:
    """Run one practice session.

    `limit` caps how many findings are covered. A real scan of a domain
    controller can have fifteen open ports, and sixty questions in one
    sitting is not practice, it is attrition.
    """
    selected = list(analyses)[:limit] if limit else list(analyses)
    result = SessionResult()
    # Concepts covered so far. Each is taught once, then applied.
    taught: set[str] = set()

    show("Predict first, then compare. Nothing is penalised — the gap between your "
         "answer and the analysis is where the learning happens.\n")

    for i, a in enumerate(selected, start=1):
        show(f"[{i}/{len(selected)}] Host {a.host_address}")
        show(f"  {raw_nmap_line(a)}")

        for q in questions_for(a, taught):
            result.questions_asked += 1
            if _ask_choice(q, ask, show, shuffle):
                result.questions_right += 1
            if q.once_per_session:
                taught.add(q.teaches)

        level_guess = _ask_level(ask, show)
        reveal(a, show)

        actual = a.risk.level.value
        distance = abs(LEVELS.index(level_guess) - LEVELS.index(actual))
        if distance == 0:
            show("\n  Your risk call: exactly right.")
            result.exact += 1
        elif distance == 1:
            show(f"\n  Your risk call: close (you said {level_guess}).")
            result.close += 1
        else:
            show(f"\n  Your risk call: you said {level_guess}. Compare your reasoning "
                 f"with the rules above.")

        result.total += 1
        result.guesses.append({
            "finding": raw_nmap_line(a),
            "level_guess": level_guess,
            "actual": actual,
        })
        show("")

    show(f"Session complete: risk level {result.exact}/{result.total} exact, "
         f"{result.close} close ({result.score_percent}%). "
         f"Questions {result.questions_right}/{result.questions_asked} "
         f"({result.question_percent}%).")
    return result
