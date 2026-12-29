"""Pipeline orchestration: a ScanResult in, analyzed findings out.

    Finding -> resolve identity (cpe) -> match CVEs (matcher) -> assess risk (risk)

NOTHING HERE CALLS AN LLM.
By the time an explanation is generated in Step 10, every fact and every risk
decision already exists inside a FindingAnalysis. The model receives a
finished object and is restricted to putting it into words.

THE REAL WORK OF THIS FILE IS THE NOTES.
A blank CVE list is ambiguous. It can mean four different things:

    1. Nmap never fingerprinted the service (port-number guess)
    2. The software could not be identified
    3. The software was identified but reports no version
    4. We have no vulnerability data for this product yet

Only the fourth is a problem with SAGE; the others are facts about the host
or about unauthenticated scanning. All four look identical in the output
unless something says otherwise -- and a user who sees silence reads "safe".

The notes are what stop that. They are the difference between a tool that is
honest about its limits and one that quietly misleads.
"""

from __future__ import annotations

from dataclasses import dataclass

from .cpe import resolve_identities
from .db import VulnStore
from .matcher import match_identity
from .models import CVEMatch, Finding, FindingAnalysis, RiskLevel, ScanResult
from .risk import assess


def analyze_finding(host_address: str, finding: Finding, store: VulnStore) -> FindingAnalysis:
    """Run one open port through the whole deterministic pipeline."""
    notes: list[str] = []
    identities = resolve_identities(finding.service)
    svc = finding.service

    # --- why we might have no identity (cases 1 and 2) --------------------
    if svc is not None and svc.is_port_table_guess:
        notes.append(
            f"Nmap did not fingerprint this service; '{svc.name}' is only a guess based on "
            f"the port number. Run a service scan (-sV) to identify it."
        )
    elif not identities:
        notes.append("The software could not be identified, so no CVE lookup was possible.")

    # --- match, merging across alternative vendor names -------------------
    # Several identities happen when a product has more than one NVD name
    # (nginx is filed under both "nginx" and "f5"). Keep the best tier per CVE.
    merged: dict[str, CVEMatch] = {}
    for identity in identities:
        if not identity.version:
            # Case 3. Worth its own note, because "identified but unversioned"
            # is a different situation from "unidentified".
            notes.append(
                f"{identity.product} was identified but its version was not, so CVEs "
                f"cannot be matched. Unknown is not the same as safe."
            )
            continue
        for m in match_identity(identity, store):
            if m.cve_id not in merged or m.tier.rank > merged[m.cve_id].tier.rank:
                merged[m.cve_id] = m

    # --- case 4: we never synced data for this product --------------------
    # Checked against ALL identities, so nginx under one vendor name still
    # counts as "we have data" even if the other name is empty.
    if identities and not any(store.rules_for(i.vendor, i.product) for i in identities):
        notes.append(
            f"No local vulnerability data for {identities[0].vendor}:{identities[0].product}. "
            f"Run `sage nvd-sync` so an empty result means 'no known CVEs', not 'never checked'."
        )

    matches = sorted(merged.values(),
                     key=lambda m: (-m.tier.rank, -(m.cvss.score if m.cvss else 0.0)))

    return FindingAnalysis(
        host_address=host_address,
        finding=finding,
        identity=identities[0] if identities else None,
        matches=matches,
        risk=assess(finding, matches),
        notes=notes,
    )


def analyze_scan(result: ScanResult, store: VulnStore) -> list[FindingAnalysis]:
    """Analyze every open port on every host that is up.

    Closed and filtered ports are skipped: `open_findings` filters to
    state == "open". A filtered port tells you about a firewall, not about a
    service, so there is nothing to look up.
    """
    return [
        analyze_finding(host.address, finding, store)
        for host in result.hosts
        if host.status == "up"
        for finding in host.open_findings
    ]


@dataclass(frozen=True)
class HostSummary:
    address: str
    open_ports: int
    highest_risk: RiskLevel
    counts: dict[str, int]


def summarize(analyses: list[FindingAnalysis]) -> list[HostSummary]:
    """Per-host rollup for the top of the CLI output."""
    by_host: dict[str, list[FindingAnalysis]] = {}
    for a in analyses:
        by_host.setdefault(a.host_address, []).append(a)

    summaries = []
    for address, items in by_host.items():
        counts = {level.value: 0 for level in RiskLevel}
        for a in items:
            counts[a.risk.level.value] += 1
        summaries.append(HostSummary(
            address=address,
            open_ports=len(items),
            # max() needs the rank property -- enums are not ordered.
            highest_risk=max((a.risk.level for a in items), key=lambda lvl: lvl.rank),
            counts=counts,
        ))
    return summaries
