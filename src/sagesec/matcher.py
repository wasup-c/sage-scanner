"""Match service identities to CVEs and assign a confidence tier to each match.

THIS IS THE HEART OF SAGE.

Everything before this file gathers facts. Everything after it presents them.
This is where the project's one original idea lives: answering not just
"does this CVE apply?" but "how sure are we?"

THE TIERS
---------
    CONFIRMED  The version is unambiguously inside the affected range, and
               nothing suggests a distro package that might carry a
               backported fix. Treat the vulnerability as present.

    PROBABLE   The version is in range, BUT the banner shows a distro package
               (Ubuntu, Debian, RHEL...). Those distros backport security
               fixes WITHOUT changing the upstream version number, so the
               host may already be patched. The user must verify on the box:
                   apt changelog openssh-server | grep CVE-2024-6387

    POSSIBLE   We could not decide. Either the NVD record says "all versions"
               without naming a range, or the version formats could not be
               compared reliably. Surfaced for review, never asserted.

A rule that is definitely OUTSIDE the range produces no match at all. Not a
tier, not a note -- nothing. Reporting a CVE we know does not apply would be
noise, and noise is what teaches people to ignore scanners.

WHY THIS MATTERS MORE THAN IT LOOKS
-----------------------------------
Nessus and OpenVAS solve the backport problem with credentialed scanning:
they log in and ask the package manager. You cannot replicate that in a solo
project. What you CAN do is be honest that the problem exists, on every
single finding, and tell the user exactly how to resolve it.

That is a more useful output for a learner than false certainty in either
direction.
"""

from __future__ import annotations

from .db import VulnStore
from .models import ConfidenceTier, CPEMatchRule, CVEMatch, ServiceIdentity
from .versions import compare, describe_range, in_range


def _has_bounds(rule: CPEMatchRule) -> bool:
    return any((
        rule.version_start_including, rule.version_start_excluding,
        rule.version_end_including, rule.version_end_excluding,
    ))


def evaluate_rule(version: str, rule: CPEMatchRule) -> tuple[bool | None, str]:
    """Decide whether one NVD rule applies to `version`.

    Returns (applies, reason):
        True  -- the version is affected
        False -- definitely not affected; caller discards the rule
        None  -- cannot tell; caller downgrades to POSSIBLE

    The reason string is written for a human to read. It ends up verbatim in
    the finding and in the AI's prompt, so it has to explain the decision,
    not just state it.
    """
    if rule.version == "-":
        # NVD's "-" means "not applicable to versioned software" -- typically
        # hardware or a service with no version concept.
        return False, "rule does not apply to versioned software"

    if rule.version != "*":
        # Exact-version rule: this CVE affects one specific release, e.g.
        # Apache 2.4.49 and nothing else.
        c = compare(version, rule.version)
        if c is None:
            return None, f"could not compare {version} with affected version {rule.version}"
        if c == 0:
            return True, f"{version} matches affected version {rule.version} exactly"
        return False, f"{version} is not affected version {rule.version}"

    if _has_bounds(rule):
        # Wildcard version plus range bounds: the common case.
        bounds = (
            rule.version_start_including, rule.version_start_excluding,
            rule.version_end_including, rule.version_end_excluding,
        )
        span = describe_range(*bounds)
        result = in_range(version, *bounds)
        if result is None:
            return None, f"could not reliably compare {version} with affected range {span}"
        if result:
            return True, f"{version} is within affected range {span}"
        return False, f"{version} is outside affected range {span}"

    # Wildcard version and NO bounds: NVD is saying every version is affected.
    # That is almost always a record awaiting full analysis rather than a
    # genuine claim about all releases ever published. Treating it as a
    # confirmed hit would flood the output; discarding it would hide a real
    # CVE. POSSIBLE is the honest middle.
    return None, "record lists all versions as affected without a specific range"


def tier_for(applies: bool | None, identity: ServiceIdentity) -> ConfidenceTier:
    """Turn (does it apply?) plus (is it a distro build?) into a tier.

    This is the whole decision, in three lines. Everything else in the file
    is bookkeeping around it.
    """
    if applies is None:
        return ConfidenceTier.POSSIBLE
    return ConfidenceTier.PROBABLE if identity.backport_risk else ConfidenceTier.CONFIRMED


def match_identity(identity: ServiceIdentity, store: VulnStore) -> list[CVEMatch]:
    """Every CVE that applies (or might apply) to this identity.

    A single CVE often has several rules covering the same product -- one per
    affected branch. We keep the single most trustworthy match per CVE, so a
    CONFIRMED hit is never buried under a POSSIBLE one for the same ID.
    """
    if not identity.version:
        # No version means no basis for matching. This is not "safe" -- it is
        # "unknown", and analysis.py says so explicitly in a note.
        return []

    best: dict[str, CVEMatch] = {}
    for rule in store.rules_for(identity.vendor, identity.product):
        applies, reason = evaluate_rule(identity.version, rule)
        if applies is False:
            continue

        tier = tier_for(applies, identity)

        # Append the caveats to the reason. The user reads this string, so it
        # has to carry the "why" as well as the "what".
        if tier is ConfidenceTier.PROBABLE:
            reason += (f"; banner indicates a {identity.distro} package, which may include "
                       f"a backported fix")
        if rule.conditional:
            reason += "; NVD lists this as affected only in combination with another product"

        existing = best.get(rule.cve_id)
        if existing is not None and existing.tier.rank >= tier.rank:
            continue  # we already have an equal or better match for this CVE

        # Only hit the database for CVE details once we know we're keeping it.
        record = store.get_cve(rule.cve_id)
        best[rule.cve_id] = CVEMatch(
            cve_id=rule.cve_id,
            tier=tier,
            reason=reason,
            description=record.description if record else "",
            cvss=record.cvss if record else None,
            in_kev=store.in_kev(rule.cve_id),
            conditional=rule.conditional,
        )

    # Most trustworthy first, then most severe. The user should see the
    # findings they can act on with least doubt at the top.
    return sorted(
        best.values(),
        key=lambda m: (-m.tier.rank, -(m.cvss.score if m.cvss else 0.0), m.cve_id),
    )
