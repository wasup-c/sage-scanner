"""Tests for CPE parsing and service resolution.

The resolve_* tests are really tier tests in disguise: whether an identity
carries a distro marker decides CONFIRMED vs PROBABLE two steps later.
"""

from sagesec.cpe import parse_cpe, resolve_identities
from sagesec.models import Service

# --- parsing --------------------------------------------------------------

def test_parse_cpe_22_uri_from_nmap():
    cpe = parse_cpe("cpe:/a:openbsd:openssh:8.9p1")
    assert (cpe.part, cpe.vendor, cpe.product, cpe.version) == ("a", "openbsd", "openssh", "8.9p1")


def test_parse_cpe_23_joins_update_into_version():
    """NVD splits "8.9p1" across two fields; we glue it back together so it
    can be compared against what a banner reports."""
    cpe = parse_cpe("cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*")
    assert cpe.full_version == "8.9p1"


def test_parse_cpe_23_wildcard_version():
    assert parse_cpe("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*").full_version == "*"


def test_parse_cpe_unescapes_23_punctuation():
    assert parse_cpe(r"cpe:2.3:a:nodejs:node\.js:18.0:*:*:*:*:*:*:*").product == "node.js"


def test_parse_cpe_is_case_insensitive():
    cpe = parse_cpe("cpe:/a:OpenBSD:OpenSSH:8.9p1")
    assert (cpe.vendor, cpe.product) == ("openbsd", "openssh")


def test_match_prefix_for_nvd_filter():
    cpe = parse_cpe("cpe:/a:openbsd:openssh:8.9p1")
    assert cpe.match_prefix() == "cpe:2.3:a:openbsd:openssh"


def test_parse_cpe_rejects_garbage():
    """Malformed CPEs are skipped, never raised. One bad NVD record or one
    hostile banner must not crash a scan."""
    assert parse_cpe("not a cpe") is None
    assert parse_cpe("cpe:/a:") is None
    assert parse_cpe("") is None
    assert parse_cpe("cpe:/x:vendor:product") is None      # invalid part letter


# --- resolution -----------------------------------------------------------

def test_resolve_prefers_nmap_application_cpe():
    svc = Service(name="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.10",
                  extrainfo="Ubuntu Linux; protocol 2.0", method="probed",
                  cpes=("cpe:/o:linux:linux_kernel", "cpe:/a:openbsd:openssh:8.9p1"))
    [ident] = resolve_identities(svc)
    assert (ident.vendor, ident.product, ident.version) == ("openbsd", "openssh", "8.9p1")
    assert ident.source == "nmap-cpe"
    # The distro marker is what will cap this at PROBABLE in Step 6.
    assert ident.distro == "ubuntu"
    assert ident.backport_risk is True


def test_os_cpe_alone_is_not_a_service_identity():
    """cpe:/o:linux:linux_kernel describes the HOST, not the service on this
    port. Matching kernel CVEs to an SSH finding would be wrong."""
    svc = Service(name="ssh", product="Some SSH", version="1.0", method="probed",
                  cpes=("cpe:/o:linux:linux_kernel",))
    assert resolve_identities(svc) == []


def test_resolve_falls_back_to_alias_table():
    svc = Service(name="ftp", product="vsftpd", version="3.0.3", method="probed")
    [ident] = resolve_identities(svc)
    assert (ident.vendor, ident.product, ident.source) == ("beasts", "vsftpd", "alias-table")
    assert ident.distro is None and ident.backport_risk is False


def test_resolve_multiple_names_for_nginx():
    """nginx moved vendors after the F5 acquisition, so NVD has records under
    both. Return both and let the matcher merge."""
    svc = Service(name="http", product="nginx", version="1.18.0", method="probed")
    assert {i.vendor for i in resolve_identities(svc)} == {"f5", "nginx"}


def test_port_table_guess_is_never_resolved():
    """method="table" means Nmap guessed from the port number alone. That is
    a guess about the PORT, not a fingerprint of the SERVICE."""
    assert resolve_identities(Service(name="mysql", method="table", conf=3)) == []


def test_unknown_product_resolves_to_nothing():
    """Fails closed. analysis.py turns this into an explicit note rather than
    letting the user read silence as safety."""
    svc = Service(name="http", product="Some Custom Server", version="1.0", method="probed")
    assert resolve_identities(svc) == []


def test_resolve_handles_missing_service():
    assert resolve_identities(None) == []


def test_version_falls_back_to_banner_when_cpe_has_none():
    """Nmap sometimes reports a product-level CPE with no version. Use the
    version parsed out of the banner instead of giving up."""
    svc = Service(name="http", product="Apache httpd", version="2.4.52 (Ubuntu)",
                  method="probed", cpes=("cpe:/a:apache:http_server",))
    [ident] = resolve_identities(svc)
    assert ident.version == "2.4.52"
    assert ident.distro == "ubuntu"
