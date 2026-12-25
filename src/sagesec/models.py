"""The finding schema: the contract between every pipeline stage.

Every stage (parser, CVE matcher, risk scorer, LLM explainer, frontend)
reads and writes these types. Keeping this contract stable and versioned is
what lets any one stage be rewritten later without touching the others.

Bump SCHEMA_VERSION whenever a field is added, removed, or changes meaning.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

SCHEMA_VERSION = "0.2.0"


class ConfidenceTier(str, Enum):
    """How much we trust that a CVE actually applies to a detected service.

    This is the core idea of the project: scanner output is a hypothesis,
    not a fact. Version-based matching is noisy (banners can lie, and distros
    like Ubuntu backport security fixes without changing the version string),
    so every CVE match carries a tier the AI must explain to the user.

    Assigned by matcher.py for every CVE match.
    """

    CONFIRMED = "confirmed"  # exact CPE/version match, no distro-patch ambiguity
    PROBABLE = "probable"    # version is in an affected range, but OS may backport fixes
    POSSIBLE = "possible"    # product matched, version unknown or unparseable
    UNMATCHED = "unmatched"  # no reliable product identification at all

    @property
    def rank(self) -> int:
        """Higher = more trustworthy. Used to keep the best tier per CVE.

        Enum members can't be ordered directly, and we need "is this match
        better than the one I already have?" in several places.
        """
        return {"confirmed": 3, "probable": 2, "possible": 1, "unmatched": 0}[self.value]


class RiskLevel(str, Enum):
    """Final risk label for a finding. Assigned by risk.py, never by the LLM."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


@dataclass(frozen=True)
class Service:
    """What Nmap believes is running on a port.

    Every text field here came from the *remote host* (service banners) and is
    attacker-controlled. Treat it as untrusted data everywhere downstream:
    escape it before rendering and never interpolate it into LLM instructions.
    """

    name: str | None = None        # e.g. "ssh"
    product: str | None = None     # e.g. "OpenSSH"
    version: str | None = None     # e.g. "8.9p1 Ubuntu 3ubuntu0.10"
    extrainfo: str | None = None   # e.g. "Ubuntu Linux; protocol 2.0"
    ostype: str | None = None
    method: str | None = None      # "probed" (real fingerprint) or "table" (port-number guess)
    conf: int | None = None        # Nmap's 0-10 confidence in the identification
    cpes: tuple[str, ...] = ()     # CPEs Nmap reported, e.g. "cpe:/a:openbsd:openssh:8.9p1"

    @property
    def is_port_table_guess(self) -> bool:
        """True when Nmap only guessed the service from the port number.

        "3306 is open, so it's probably MySQL" is not the same as actually
        fingerprinting MySQL. Beginners rarely know Nmap makes this
        distinction, so the UI and the AI should surface it.
        """
        return self.method == "table"


@dataclass(frozen=True)
class Finding:
    """One port on one host, plus whatever is known about it."""

    port: int
    protocol: str                  # "tcp" or "udp"
    state: str                     # "open", "closed", "filtered", "open|filtered", ...
    reason: str | None = None      # why Nmap chose that state, e.g. "syn-ack"
    service: Service | None = None


@dataclass(frozen=True)
class OSMatch:
    name: str
    accuracy: int


@dataclass
class Host:
    address: str
    addr_type: str                 # "ipv4", "ipv6", or "mac"
    status: str                    # "up" or "down"
    hostnames: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    os_matches: list[OSMatch] = field(default_factory=list)

    @property
    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.state == "open"]


@dataclass
class ScanResult:
    scanner: str
    scanner_version: str | None
    args: str | None
    started: int | None            # unix timestamps from Nmap
    finished: int | None
    hosts: list[Host] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Vulnerability intelligence and analysis output (added in schema 0.2.0)
#
# Note the trust split. Everything ABOVE this line that came from a Service is
# attacker-controlled: the scanned host wrote those strings. Everything BELOW
# is produced by our own deterministic code or copied from NVD/KEV, so it is
# trusted input to the explanation layer.
#
# That boundary is the whole security model of the LLM layer. Keep new fields
# on the correct side of it.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CVSS:
    """A single CVSS score. NVD may publish several versions per CVE; nvd.py
    picks one and records which."""

    version: str                   # "3.1", "3.0", "4.0", or "2.0"
    score: float                   # 0.0 - 10.0
    severity: str                  # "LOW" / "MEDIUM" / "HIGH" / "CRITICAL"
    vector: str | None = None      # e.g. "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H"


@dataclass(frozen=True)
class CVERecord:
    """The descriptive half of a CVE: what it is and how bad it is."""

    cve_id: str
    description: str
    published: str | None = None
    last_modified: str | None = None
    cvss: CVSS | None = None


@dataclass(frozen=True)
class CPEMatchRule:
    """One "this product/version range is vulnerable" rule from an NVD record.

    NVD expresses affected software two ways: an exact version inside the CPE
    string, or a wildcard version plus range bounds. Normally only one start
    bound and one end bound are set.
    """

    cve_id: str
    part: str                      # "a" application, "o" OS, "h" hardware
    vendor: str
    product: str
    version: str                   # exact version, "*" (any), or "-" (not applicable)
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    # True when NVD says the product is only vulnerable in combination with
    # something else ("running on Windows"). A network scan can't verify that
    # combination, so the matcher reports the rule with a caveat rather than
    # silently trusting or silently dropping it.
    conditional: bool = False


@dataclass(frozen=True)
class ServiceIdentity:
    """Our best normalized guess at *what software* a service is.

    This is the bridge between "what Nmap saw" and "what NVD calls it".
    """

    part: str
    vendor: str
    product: str
    version: str | None            # upstream version only, e.g. "8.9p1"
    source: str                    # "nmap-cpe" or "alias-table"
    distro: str | None = None      # e.g. "ubuntu" if the banner shows a distro package

    @property
    def backport_risk(self) -> bool:
        """Distros patch security bugs without changing upstream versions.

        When this is True, a version match can only ever be PROBABLE.
        """
        return self.distro is not None


@dataclass(frozen=True)
class CVEMatch:
    """A CVE that applies (or might apply) to one service, with our reasoning."""

    cve_id: str
    tier: ConfidenceTier
    reason: str                    # human-readable: "8.9p1 is within [8.5, 9.8)"
    description: str
    cvss: CVSS | None = None
    in_kev: bool = False
    conditional: bool = False


@dataclass(frozen=True)
class FiredRule:
    """One risk rule that matched. Rule IDs are stable so explanations,
    documentation and interview answers can all cite the same name."""

    rule_id: str                   # e.g. "R-KEV"
    level: RiskLevel
    explanation: str


@dataclass(frozen=True)
class RiskAssessment:
    level: RiskLevel
    fired_rules: tuple[FiredRule, ...]

    @property
    def primary_rule(self) -> FiredRule:
        """The most severe reason. fired_rules is sorted by severity."""
        return self.fired_rules[0]


@dataclass
class FindingAnalysis:
    """Everything the pipeline knows about one open port.

    This object is the single input to both the LLM explainer and the
    learning mode. If a fact isn't in here, the explanation layer has no
    legitimate way to know it.
    """

    host_address: str
    finding: Finding
    identity: ServiceIdentity | None
    matches: list[CVEMatch]
    risk: RiskAssessment
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
