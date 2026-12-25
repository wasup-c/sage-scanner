"""Tests for CVE matching and confidence tiers.

These are the most important tests in the project. They pin down the one
behaviour that makes SAGE different from a GUI around nmap: it reports how
sure it is, and says why.

The `store` fixture comes from conftest.py -- an in-memory database preloaded
with the sample NVD and KEV data.
"""

from sagesec.matcher import evaluate_rule, match_identity, tier_for
from sagesec.models import ConfidenceTier, CPEMatchRule, ServiceIdentity


def ident(product="openssh", vendor="openbsd", version="8.9p1", distro=None):
    return ServiceIdentity("a", vendor, product, version, "nmap-cpe", distro)


def rule(**kw):
    base = {"cve_id": "CVE-2000-0001", "part": "a", "vendor": "v",
            "product": "p", "version": "*"}
    base.update(kw)
    return CPEMatchRule(**base)


# --- the core behaviour ---------------------------------------------------

def test_distro_package_downgrades_to_probable(store):
    """The signature behaviour. Ubuntu backports fixes without bumping the
    upstream version, so a range hit on a distro build cannot be CONFIRMED."""
    matches = match_identity(ident(distro="ubuntu"), store)

    assert {m.cve_id for m in matches} == {"CVE-2024-6387", "CVE-2023-38408"}
    assert all(m.tier is ConfidenceTier.PROBABLE for m in matches)
    # The reason must tell the user WHY, not just state the tier.
    assert "backported fix" in matches[0].reason
    assert "ubuntu" in matches[0].reason


def test_upstream_build_is_confirmed(store):
    """Same version, same CVEs -- but no distro marker, so no backport doubt."""
    matches = match_identity(ident(), store)

    assert all(m.tier is ConfidenceTier.CONFIRMED for m in matches)
    assert "backported" not in matches[0].reason


def test_patched_version_has_no_matches(store):
    """9.8p1 is outside [8.5, 9.8) and outside (-inf, 9.3p2). Reporting a CVE
    we know does not apply is noise, and noise teaches people to ignore
    scanners."""
    assert match_identity(ident(version="9.8p1"), store) == []


def test_apache_2449_matches_both_rule_shapes_and_flags_kev(store):
    """2.4.49 hits an exact-version rule (CVE-2021-41773) and a range rule
    (CVE-2022-22720, <= 2.4.52). Both should match."""
    matches = {m.cve_id: m for m in match_identity(ident("http_server", "apache", "2.4.49"),
                                                   store)}

    assert set(matches) == {"CVE-2021-41773", "CVE-2022-22720"}
    assert matches["CVE-2021-41773"].in_kev is True      # in the KEV fixture
    assert matches["CVE-2022-22720"].in_kev is False
    assert "matches affected version 2.4.49 exactly" in matches["CVE-2021-41773"].reason


def test_no_version_means_no_matches(store):
    """Unknown is not the same as safe. analysis.py turns this into a note."""
    assert match_identity(ident(version=None), store) == []


def test_matches_are_sorted_by_trust_then_severity(store):
    """CONFIRMED before PROBABLE, then higher CVSS first -- so the findings a
    user can act on with least doubt appear at the top."""
    matches = match_identity(ident("http_server", "apache", "2.4.49"), store)
    ranks = [(m.tier.rank, -(m.cvss.score if m.cvss else 0)) for m in matches]

    assert ranks == sorted(ranks, key=lambda t: (-t[0], t[1]))


def test_reason_is_human_readable(store):
    """The reason string ends up verbatim in the finding and in the AI's
    prompt. It has to explain the decision, not just state it."""
    [m, *_] = match_identity(ident(), store)
    assert "within affected range" in m.reason


# --- rule evaluation in isolation -----------------------------------------

def test_exact_version_match():
    applies, reason = evaluate_rule("2.4.49", rule(version="2.4.49"))
    assert applies is True and "exactly" in reason


def test_exact_version_mismatch_is_discarded():
    applies, _ = evaluate_rule("2.4.50", rule(version="2.4.49"))
    assert applies is False


def test_range_match_and_miss():
    r = rule(version_start_including="8.5", version_end_excluding="9.8")
    assert evaluate_rule("8.9p1", r)[0] is True
    assert evaluate_rule("9.9", r)[0] is False


def test_wildcard_without_bounds_is_possible_not_confirmed():
    """NVD saying "all versions" is usually an unanalyzed record, not a real
    claim about every release ever shipped."""
    applies, reason = evaluate_rule("1.0", rule())
    assert applies is None
    assert "all versions" in reason


def test_unparseable_comparison_is_unclear():
    """versions.compare() returning None flows straight through to POSSIBLE."""
    applies, reason = evaluate_rule("1.0weird", rule(version_end_excluding="1.0"))
    assert applies is None
    assert "could not reliably compare" in reason


def test_dash_version_never_applies():
    assert evaluate_rule("1.0", rule(version="-"))[0] is False


def test_conditional_rule_is_flagged_in_reason(store):
    """NVD's AND configurations mean "only when running on platform Y", which
    a network scan cannot verify."""
    from sagesec.models import CVERecord
    store.upsert_cve(
        CVERecord("CVE-2000-9999", "test"),
        [rule(cve_id="CVE-2000-9999", vendor="openbsd", product="openssh",
              version_start_including="8.0", version_end_excluding="9.0", conditional=True)],
    )
    [m] = [m for m in match_identity(ident(), store) if m.cve_id == "CVE-2000-9999"]

    assert m.conditional is True
    assert "in combination with another product" in m.reason


# --- the tier decision itself ---------------------------------------------

def test_tier_for_truth_table():
    upstream, distro = ident(), ident(distro="ubuntu")

    assert tier_for(True, upstream) is ConfidenceTier.CONFIRMED
    assert tier_for(True, distro) is ConfidenceTier.PROBABLE
    assert tier_for(None, upstream) is ConfidenceTier.POSSIBLE
    assert tier_for(None, distro) is ConfidenceTier.POSSIBLE


def test_best_tier_wins_per_cve(store):
    """A CVE with several rules keeps its most trustworthy match, so a
    CONFIRMED hit is never buried under a POSSIBLE one for the same ID."""
    from sagesec.models import CVERecord
    store.upsert_cve(
        CVERecord("CVE-2000-8888", "test"),
        [
            rule(cve_id="CVE-2000-8888", vendor="openbsd", product="openssh"),  # -> POSSIBLE
            rule(cve_id="CVE-2000-8888", vendor="openbsd", product="openssh",
                 version="8.9p1"),                                              # -> CONFIRMED
        ],
    )
    [m] = [m for m in match_identity(ident(), store) if m.cve_id == "CVE-2000-8888"]

    assert m.tier is ConfidenceTier.CONFIRMED
