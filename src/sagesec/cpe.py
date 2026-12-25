"""CPE parsing and service resolution: Nmap's words -> NVD's words.

THE PROBLEM THIS SOLVES
-----------------------
Nmap says:  product="OpenSSH"  version="8.9p1 Ubuntu 3ubuntu0.10"
NVD says:   cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*

Same software, completely different names. Nothing matches until something
translates between them. That translation is this file, and it is the bridge
between "what the scanner saw" and "what the vulnerability database knows".

WHAT A CPE IS
-------------
Common Platform Enumeration is a naming standard for software. Two formats
are in circulation and we have to read both:

    CPE 2.2 URI     cpe:/a:openbsd:openssh:8.9p1          <- Nmap emits this
    CPE 2.3 string  cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*   <- NVD uses this

Fields in order: part, vendor, product, version, update, then edition,
language and others we ignore. "part" is a=application, o=operating system,
h=hardware.

Note how 2.3 splits OpenSSH's "8.9p1" into version="8.9" and update="p1".
That is why CPE.full_version exists -- we have to glue them back together to
compare against what a banner actually reports.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import unquote

from .models import Service, ServiceIdentity
from .versions import detect_distro, split_upstream

# NVD writes "any version" as "*" in CPE 2.3. Nmap may leave the field empty.
WILDCARDS = {"*", "", None}


@dataclass(frozen=True)
class CPE:
    part: str
    vendor: str
    product: str
    version: str = "*"
    update: str = "*"

    @property
    def full_version(self) -> str:
        """Join version and update the way banners show them.

        NVD splits OpenSSH "8.9p1" into version="8.9", update="p1".
        Recombining gives us "8.9p1", which is what versions.compare() needs.
        "-" means "not applicable" and is treated like a wildcard here.
        """
        if self.update in ("*", "-", ""):
            return self.version
        return f"{self.version}{self.update}"

    def match_prefix(self) -> str:
        """The vendor/product prefix NVD's virtualMatchString filter accepts.

        Used in Step 5 to fetch only the CVEs for products we actually saw,
        instead of mirroring all ~300,000 CVEs.
        """
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}"


def _unescape_23(value: str) -> str:
    """CPE 2.3 escapes punctuation with a backslash: "node\\.js" -> "node.js"."""
    return value.replace("\\", "")


def parse_cpe(text: str) -> CPE | None:
    """Parse either CPE format. Returns None for anything unrecognizable.

    Returning None rather than raising is deliberate: CPE strings arrive from
    Nmap (influenced by the scanned host) and from NVD records. One malformed
    entry should be skipped, not crash a scan.
    """
    text = (text or "").strip()

    if text.startswith("cpe:2.3:"):
        fields = text[len("cpe:2.3:"):].split(":")
        if len(fields) < 3:
            return None
        # Pad so short strings don't IndexError on version/update.
        fields = [_unescape_23(f) for f in fields] + ["*"] * 2
        part, vendor, product, version, update = fields[:5]

    elif text.startswith("cpe:/"):
        # 2.2 percent-encodes special characters, so unquote each field.
        fields = [unquote(f) for f in text[len("cpe:/"):].split(":")]
        if len(fields) < 3:
            return None
        fields += ["*"] * 2
        part, vendor, product, version, update = fields[:5]
        version = version or "*"
        update = update or "*"
    else:
        return None

    if not vendor or not product or part not in ("a", "o", "h"):
        return None
    return CPE(part.lower(), vendor.lower(), product.lower(), version, update)


# ---------------------------------------------------------------------------
# Fallback table: Nmap product name -> how NVD names the same software.
#
# Used only when Nmap reports a product but no usable application CPE.
#
# GROW THIS AS YOU MEET NEW SERVICES IN YOUR LAB. When something resolves to
# nothing, look it up in the NVD CPE dictionary and add a row:
#     https://nvd.nist.gov/products/cpe/search
#
# Do NOT guess vendor names. They are frequently not what you would expect:
#   vsftpd's vendor is "beasts" (from "Very Secure FTP Daemon" by Chris Evans,
#   whose site is scarybeastsecurity), Apache httpd is "http_server" not
#   "apache", and nginx moved from vendor "nginx" to "f5" after the
#   acquisition -- so we check both.
# ---------------------------------------------------------------------------
PRODUCT_ALIASES: dict[str, list[tuple[str, str, str]]] = {
    "openssh": [("a", "openbsd", "openssh")],
    "apache httpd": [("a", "apache", "http_server")],
    "nginx": [("a", "f5", "nginx"), ("a", "nginx", "nginx")],
    "microsoft iis httpd": [("a", "microsoft", "internet_information_services")],
    "mysql": [("a", "oracle", "mysql")],
    "mariadb": [("a", "mariadb", "mariadb")],
    "postgresql db": [("a", "postgresql", "postgresql")],
    "vsftpd": [("a", "beasts", "vsftpd")],
    "proftpd": [("a", "proftpd", "proftpd")],
    "samba smbd": [("a", "samba", "samba")],
    "isc bind": [("a", "isc", "bind")],
    "dnsmasq": [("a", "thekelleys", "dnsmasq")],
    "lighttpd": [("a", "lighttpd", "lighttpd")],
}


def resolve_identities(service: Service | None) -> list[ServiceIdentity]:
    """Turn Nmap's service guess into zero or more normalized identities.

    Returns a LIST because one product can have several legitimate NVD names
    (nginx is filed under two vendors). The matcher tries all of them and
    merges the results.

    Returns an EMPTY list when we cannot identify the software reliably. That
    is a real answer, not a failure: analysis.py turns it into a note telling
    the user why no CVE lookup happened. Silence would be worse -- the user
    would read "no CVEs" as "safe".

    Order of preference:
      1. An application CPE that Nmap itself reported. Nmap's fingerprint
         database is well maintained, so trust it over our alias table.
      2. Our alias table, keyed on Nmap's product name.
    """
    # A port-table guess is "3306 is open, so it's probably MySQL". That is a
    # guess about the PORT, not a fingerprint of the SERVICE. Matching CVEs
    # against it would attribute vulnerabilities to software we never saw.
    if service is None or service.is_port_table_guess or not service.product:
        return []

    distro = detect_distro(service.version, service.extrainfo, service.ostype)
    upstream = split_upstream(service.version)

    for raw in service.cpes:
        cpe = parse_cpe(raw)
        if cpe is None or cpe.part != "a":
            # Skip OS CPEs like cpe:/o:linux:linux_kernel. They describe the
            # HOST, not the service on this port. Matching kernel CVEs to an
            # SSH finding would be wrong and confusing.
            continue
        # Prefer the version from the CPE; fall back to the parsed banner when
        # Nmap gave a product-level CPE with no version.
        version = cpe.full_version if cpe.version not in WILDCARDS else upstream
        return [ServiceIdentity(cpe.part, cpe.vendor, cpe.product, version, "nmap-cpe", distro)]

    aliases = PRODUCT_ALIASES.get(service.product.lower(), [])
    return [
        ServiceIdentity(part, vendor, product, upstream, "alias-table", distro)
        for part, vendor, product in aliases
    ]
