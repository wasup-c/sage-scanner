"""Tests for the risk decision table.

These tests ARE the specification. If you decide a rule should behave
differently, change the test first, watch it fail, then change the rule --
and say why in the commit body. The table is only defensible if its
behaviour is pinned down somewhere.
"""

from sagesec.models import CVSS, ConfidenceTier, CVEMatch, Finding, RiskLevel, Service
from sagesec.risk import assess


def finding(name="http", port=80):
    return Finding(port=port, protocol="tcp", state="open", service=Service(name=name))


def match(tier=ConfidenceTier.CONFIRMED, score=5.0, kev=False, cve="CVE-2000-0001"):
    return CVEMatch(cve, tier, "reason", "desc", CVSS("3.1", score, "X"), kev)


def rule_ids(result):
    return [r.rule_id for r in result.fired_rules]


# --- the two deliberate judgments -----------------------------------------

def test_kev_beats_everything():
    """Known exploitation in the wild outranks any severity score. A CVSS 5.0
    that attackers are actively using is more urgent than a 9.8 nobody has
    touched."""
    r = assess(finding(), [match(score=5.0, kev=True)])

    assert r.level is RiskLevel.CRITICAL
    assert r.primary_rule.rule_id == "R-KEV"
    assert "actively exploiting" in r.primary_rule.explanation


def test_kev_explanation_agrees_in_number():
    """Surfaced by a real scan: four KEV CVEs read "are ... exploiting it".
    The explanation goes to a learner and into the AI prompt, so it has to
    be well formed."""
    one = assess(finding(), [match(kev=True, cve="CVE-2021-41773")])
    many = assess(finding(), [match(kev=True, cve="CVE-2021-41773"),
                              match(kev=True, cve="CVE-2021-42013")])

    assert "is in CISA" in one.primary_rule.explanation
    assert "exploiting it in the wild" in one.primary_rule.explanation
    assert "are in CISA" in many.primary_rule.explanation
    assert "exploiting them in the wild" in many.primary_rule.explanation


def test_probable_critical_is_capped_at_high():
    """A finding that may already be patched via a distro backport must not
    outrank a confirmed one in someone's queue."""
    r = assess(finding(), [match(ConfidenceTier.PROBABLE, 9.8)])

    assert r.level is RiskLevel.HIGH
    assert r.primary_rule.rule_id == "R-CRIT-PROBABLE"
    assert "backported fix" in r.primary_rule.explanation


def test_confirmed_critical_is_critical():
    """Same CVSS, no backport doubt -- the contrast with the test above."""
    r = assess(finding(), [match(ConfidenceTier.CONFIRMED, 9.8)])

    assert r.level is RiskLevel.CRITICAL
    assert r.primary_rule.rule_id == "R-CRIT-CONFIRMED"


# --- unverified matches cannot escalate -----------------------------------

def test_possible_matches_stay_low():
    """A POSSIBLE match is a maybe. It gets surfaced, never escalated."""
    assert assess(finding(), [match(ConfidenceTier.POSSIBLE, 9.8)]).level is RiskLevel.LOW


def test_possible_kev_is_worth_checking():
    """The one exception: unverified, but actively exploited. Not critical,
    because we could not confirm it -- but worth a manual look."""
    r = assess(finding(), [match(ConfidenceTier.POSSIBLE, 9.8, kev=True)])

    assert r.level is RiskLevel.MEDIUM
    assert "R-KEV-POSSIBLE" in rule_ids(r)


# --- risk without any CVE -------------------------------------------------

def test_exposed_database_without_cves_is_medium():
    """No CVEs is not the same as no risk. A database reachable over the
    network is a finding regardless of patch level."""
    r = assess(finding("mysql", 3306), [])

    assert r.level is RiskLevel.MEDIUM
    assert "R-EXPOSED-SENSITIVE" in rule_ids(r)


def test_cleartext_protocol_is_medium():
    """Telnet needs no CVE to be a problem. The protocol is the finding."""
    r = assess(finding("telnet", 23), [])

    assert r.level is RiskLevel.MEDIUM
    assert "R-CLEARTEXT" in rule_ids(r)
    assert "unencrypted" in r.primary_rule.explanation


def test_remote_desktop_is_flagged():
    assert "R-EXPOSED-SENSITIVE" in rule_ids(assess(finding("ms-wbt-server", 3389), []))


# --- the floor ------------------------------------------------------------

def test_plain_open_port_is_info():
    r = assess(finding("ssh", 22), [])

    assert r.level is RiskLevel.INFO
    assert rule_ids(r) == ["R-INFO"]


def test_info_is_dropped_when_anything_else_fires():
    """R-INFO says "no known vulnerability matched". It must never appear
    next to a CVE finding."""
    r = assess(finding("ssh", 22), [match(score=7.5)])

    assert "R-INFO" not in rule_ids(r)


# --- structure ------------------------------------------------------------

def test_all_reasons_kept_and_ordered_by_severity():
    """An exposed MySQL with a high-severity CVE has two independent
    problems. The user should see both, worst first."""
    r = assess(finding("mysql", 3306), [match(score=7.5)])

    assert rule_ids(r)[0] == "R-HIGH"
    assert "R-EXPOSED-SENSITIVE" in rule_ids(r)
    assert len(r.fired_rules) == 2


def test_severity_bands_do_not_overlap():
    """A single CVSS 9.8 match must be cited by exactly one rule. Without
    below_cvss bounds it would satisfy critical AND high AND medium, and the
    user would read the same CVE three times in one finding."""
    r = assess(finding(), [match(ConfidenceTier.CONFIRMED, 9.8)])

    assert rule_ids(r) == ["R-CRIT-CONFIRMED"]


def test_low_rule_ignores_matches_already_covered():
    assert "R-LOW" not in rule_ids(assess(finding(), [match(score=7.5)]))


def test_kev_match_not_double_counted():
    """R-KEV already cites it, so the severity-band rules must skip it."""
    r = assess(finding(), [match(ConfidenceTier.CONFIRMED, 9.8, kev=True)])

    assert rule_ids(r) == ["R-KEV"]


def test_unscored_match_lands_in_low():
    """Some CVEs have no CVSS score at all. They must not vanish."""
    m = CVEMatch("CVE-2000-0002", ConfidenceTier.CONFIRMED, "r", "d", None, False)
    r = assess(finding(), [m])

    assert r.level is RiskLevel.LOW
    assert "R-LOW" in rule_ids(r)


def test_every_fired_rule_has_an_explanation():
    """Explanations go into the AI's prompt as facts it must respect. An
    empty one would be a silent gap."""
    r = assess(finding("mysql", 3306), [match(score=9.8, kev=True), match(score=2.0)])

    assert all(f.explanation.strip() for f in r.fired_rules)
    assert all(f.rule_id.startswith("R-") for f in r.fired_rules)
