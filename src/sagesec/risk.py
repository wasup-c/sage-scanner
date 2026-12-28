"""Deterministic risk scoring as a decision table.

WHY A TABLE AND NOT A FORMULA
-----------------------------
The obvious design is an additive score:

    Risk = 0.4*CVSS + 0.3*exposure + 0.2*exploitation + 0.1*sensitivity

Every coefficient in that expression needs a justification, and there is no
honest answer to "why 0.4 and not 0.35". Worse, the output hides its own
reasoning: a 7.3 tells the user nothing about what to do.

A rule like "a vulnerability CISA lists as actively exploited is critical"
can be defended in one sentence, to a reviewer or an interviewer.

HOW IT WORKS
------------
  * Every rule is evaluated -- there is no early exit.
  * The finding's level is the HIGHEST level among rules that fired.
  * ALL fired rules are kept, so the explanation can state every reason
    rather than only the loudest one.
  * Rule IDs are stable strings, so explanations, docs and your own notes
    all cite the same name.
  * The CVE rules use NON-OVERLAPPING bands (KEV / critical / high / medium
    / low), so each CVE is cited by exactly one rule instead of appearing in
    three reasons at once.
  * R-INFO is a floor that always fires, and is dropped as soon as anything
    stronger does.

TWO JUDGMENTS ENCODED HERE ON PURPOSE
-------------------------------------
1. KEV outranks CVSS. "Attackers are using this right now" is more
   actionable than a severity number computed in the abstract.
2. A probable critical is capped at HIGH. If the host may already be patched
   via a distro backport, that finding should not sit above a confirmed one
   in someone's queue.

You are allowed to disagree with any of these. If you change a rule, change
its test first, then the rule, and write why in the commit body. Being able
to defend the table matters more than the particular thresholds in it.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .models import (
    ConfidenceTier,
    CVEMatch,
    Finding,
    FiredRule,
    RiskAssessment,
    RiskLevel,
)

# Services whose mere exposure is worth flagging even with zero known CVEs.
DATABASE_SERVICES = {"mysql", "postgresql", "ms-sql-s", "oracle-tns", "mongodb", "mongod",
                     "redis", "elasticsearch", "memcached", "couchdb"}
REMOTE_DESKTOP_SERVICES = {"ms-wbt-server", "vnc", "x11"}
CLEARTEXT_SERVICES = {"telnet", "ftp", "rlogin", "rsh", "rexec", "pop3", "imap", "snmp"}

# POSSIBLE matches are deliberately excluded. An unverified match must never
# be able to escalate a finding to critical.
TRUSTED_TIERS = {ConfidenceTier.CONFIRMED, ConfidenceTier.PROBABLE}


@dataclass(frozen=True)
class RuleContext:
    """Everything a rule is allowed to look at. Passing this instead of loose
    arguments means adding a new input later touches one place."""

    finding: Finding
    matches: list[CVEMatch]

    @property
    def service_name(self) -> str:
        s = self.finding.service
        return (s.name or "").lower() if s else ""

    def matches_where(self, tiers: set[ConfidenceTier], min_cvss: float = 0.0,
                      below_cvss: float | None = None,
                      kev: bool | None = None) -> list[CVEMatch]:
        """Matches in `tiers` with min_cvss <= score < below_cvss.

        below_cvss is what makes the severity bands non-overlapping. Without
        it, a CVSS 9.8 match would satisfy the critical rule AND the high
        rule AND the medium rule, and the user would read the same CVE cited
        three times in one finding.
        """
        out = []
        for m in self.matches:
            if m.tier not in tiers:
                continue
            if kev is not None and m.in_kev != kev:
                continue
            if min_cvss and (m.cvss is None or m.cvss.score < min_cvss):
                continue
            if below_cvss is not None and m.cvss is not None and m.cvss.score >= below_cvss:
                continue
            out.append(m)
        return out


@dataclass(frozen=True)
class Rule:
    rule_id: str
    level: RiskLevel
    # Returns an explanation string if the rule fires, otherwise None.
    check: Callable[[RuleContext], str | None]


def _ids(matches: list[CVEMatch]) -> str:
    return ", ".join(m.cve_id for m in matches[:5]) + (" and others" if len(matches) > 5 else "")


def _is(matches: list[CVEMatch]) -> str:
    return "is" if len(matches) == 1 else "are"


def _it(matches: list[CVEMatch]) -> str:
    return "it" if len(matches) == 1 else "them"


# --- the rules ------------------------------------------------------------
# Each takes a RuleContext and returns an explanation, or None if it does not
# apply. The explanation is written for a human: it ends up in CLI output and
# in the AI's prompt as a fact the model must respect.


def _kev_trusted(ctx: RuleContext) -> str | None:
    hits = ctx.matches_where(TRUSTED_TIERS, kev=True)
    if hits:
        return (f"{_ids(hits)} {_is(hits)} in CISA's Known Exploited Vulnerabilities catalog: "
                f"attackers are actively exploiting {_it(hits)} in the wild.")
    return None


def _critical_confirmed(ctx: RuleContext) -> str | None:
    # kev=False so a KEV match isn't also cited here -- R-KEV already covers it.
    hits = ctx.matches_where({ConfidenceTier.CONFIRMED}, min_cvss=9.0, kev=False)
    if hits:
        return f"Confirmed match to critical-severity (CVSS >= 9.0) {_ids(hits)}."
    return None


def _critical_probable(ctx: RuleContext) -> str | None:
    hits = ctx.matches_where({ConfidenceTier.PROBABLE}, min_cvss=9.0, kev=False)
    if hits:
        return (f"Probable match to critical-severity {_ids(hits)}. Rated high rather than "
                f"critical because a distro package may already contain a backported fix.")
    return None


def _high_trusted(ctx: RuleContext) -> str | None:
    hits = ctx.matches_where(TRUSTED_TIERS, min_cvss=7.0, below_cvss=9.0, kev=False)
    if hits:
        return f"Confirmed or probable match to high-severity (CVSS 7.0-8.9) {_ids(hits)}."
    return None


def _kev_possible(ctx: RuleContext) -> str | None:
    """An unverified match to something actively exploited. The match could
    not be confirmed, but the stakes justify a manual look."""
    hits = ctx.matches_where({ConfidenceTier.POSSIBLE}, kev=True)
    if hits:
        return (f"Unverified match to actively exploited {_ids(hits)}. The match could not be "
                f"confirmed, but the stakes justify checking manually.")
    return None


def _cleartext(ctx: RuleContext) -> str | None:
    """No CVE required. The protocol itself is the finding."""
    if ctx.service_name in CLEARTEXT_SERVICES:
        return (f"{ctx.service_name} sends data, often including credentials, unencrypted. "
                f"Anyone on the network path can read it.")
    return None


def _sensitive_exposure(ctx: RuleContext) -> str | None:
    """Attack-surface management: should this be reachable at all?"""
    if ctx.service_name in DATABASE_SERVICES:
        return (f"A database service ({ctx.service_name}) is reachable over the network. "
                f"Databases usually should only accept connections from application servers.")
    if ctx.service_name in REMOTE_DESKTOP_SERVICES:
        return (f"A remote desktop service ({ctx.service_name}) is reachable. These are "
                f"frequent targets for credential attacks.")
    return None


def _medium_trusted(ctx: RuleContext) -> str | None:
    hits = ctx.matches_where(TRUSTED_TIERS, min_cvss=4.0, below_cvss=7.0, kev=False)
    if hits:
        return f"Confirmed or probable match to medium-severity (CVSS 4.0-6.9) {_ids(hits)}."
    return None


def _low_or_unverified(ctx: RuleContext) -> str | None:
    # Only the matches no other rule covers: non-KEV matches that are
    # unverified (POSSIBLE), or trusted but below CVSS 4.0 / unscored.
    leftovers = [
        m for m in ctx.matches
        if not m.in_kev and (m.tier not in TRUSTED_TIERS or m.cvss is None or m.cvss.score < 4.0)
    ]
    if leftovers:
        return (f"{len(leftovers)} low-severity or unverified CVE match(es), "
                f"including {_ids(leftovers)}. Worth reviewing, not urgent.")
    return None


def _open_service(ctx: RuleContext) -> str | None:
    """The floor. Always fires, always dropped when anything stronger does."""
    return ("The port is open and adds to the host's attack surface, but no known "
            "vulnerability matched. Confirm the service is actually needed.")


# Ordered most to least severe. The first fired rule becomes primary_rule.
RULES: list[Rule] = [
    Rule("R-KEV", RiskLevel.CRITICAL, _kev_trusted),
    Rule("R-CRIT-CONFIRMED", RiskLevel.CRITICAL, _critical_confirmed),
    Rule("R-CRIT-PROBABLE", RiskLevel.HIGH, _critical_probable),
    Rule("R-HIGH", RiskLevel.HIGH, _high_trusted),
    Rule("R-KEV-POSSIBLE", RiskLevel.MEDIUM, _kev_possible),
    Rule("R-CLEARTEXT", RiskLevel.MEDIUM, _cleartext),
    Rule("R-EXPOSED-SENSITIVE", RiskLevel.MEDIUM, _sensitive_exposure),
    Rule("R-MEDIUM", RiskLevel.MEDIUM, _medium_trusted),
    Rule("R-LOW", RiskLevel.LOW, _low_or_unverified),
    Rule("R-INFO", RiskLevel.INFO, _open_service),
]


def assess(finding: Finding, matches: list[CVEMatch]) -> RiskAssessment:
    """Evaluate every rule and return the level plus every reason it fired."""
    ctx = RuleContext(finding, matches)
    fired = [
        FiredRule(rule.rule_id, rule.level, explanation)
        for rule in RULES
        if (explanation := rule.check(ctx)) is not None
    ]

    # R-INFO is a floor, not a real reason. Drop it the moment anything else
    # fired, so "no vulnerability matched" never appears next to a CVE.
    if len(fired) > 1:
        fired = [f for f in fired if f.rule_id != "R-INFO"]

    # Python's sort is stable, so rules at the same level keep RULES order.
    # That makes primary_rule deterministic rather than incidental.
    fired.sort(key=lambda f: -f.level.rank)

    return RiskAssessment(level=fired[0].level, fired_rules=tuple(fired))
