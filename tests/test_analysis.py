"""End-to-end tests for the deterministic pipeline.

These are integration tests: XML in, FindingAnalysis out, every stage
involved. If one of these breaks and the unit tests still pass, the bug is
in how the pieces fit together rather than in any one of them.
"""

from pathlib import Path

from sagesec.analysis import analyze_scan, summarize
from sagesec.db import VulnStore
from sagesec.models import ConfidenceTier, RiskLevel
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"


def by_port(analyses):
    return {a.finding.port: a for a in analyses}


def test_ubuntu_host_end_to_end(store):
    results = by_port(analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), store))

    # Port 8080 is filtered, not open -- a fact about a firewall, not a service.
    assert set(results) == {22, 80, 3306}

    ssh = results[22]
    assert ssh.identity.vendor == "openbsd"
    assert all(m.tier is ConfidenceTier.PROBABLE for m in ssh.matches)
    # Critical CVE, but capped at HIGH because Ubuntu may have backported it.
    assert ssh.risk.level is RiskLevel.HIGH
    assert ssh.risk.primary_rule.rule_id == "R-CRIT-PROBABLE"


def test_port_table_guess_gets_an_explanatory_note(store):
    """A blank CVE list must never be silent. The user needs to know WHY."""
    mysql = by_port(analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), store))[3306]

    assert mysql.identity is None
    assert mysql.matches == []
    assert any("did not fingerprint" in n for n in mysql.notes)
    assert any("-sV" in n for n in mysql.notes)
    # No CVEs is not no risk: an exposed database is still a finding.
    assert mysql.risk.level is RiskLevel.MEDIUM


def test_unidentified_service_gets_a_different_note(store):
    """telnetd was fingerprinted with full confidence but cannot be named,
    which is a different situation from a port-number guess."""
    telnet = by_port(analyze_scan(
        parse_nmap_xml_file(FIXTURES / "apache_2449_scan.xml"), store))[23]

    assert any("could not be identified" in n for n in telnet.notes)
    assert not any("did not fingerprint" in n for n in telnet.notes)
    assert telnet.risk.level is RiskLevel.MEDIUM   # R-CLEARTEXT


def test_upstream_apache_end_to_end(store):
    results = by_port(analyze_scan(
        parse_nmap_xml_file(FIXTURES / "apache_2449_scan.xml"), store))

    web = results[80]
    assert web.risk.level is RiskLevel.CRITICAL
    assert web.risk.primary_rule.rule_id == "R-KEV"
    # No distro marker in the banner, so nothing caps these at PROBABLE.
    assert all(m.tier is ConfidenceTier.CONFIRMED for m in web.matches)


def test_missing_nvd_data_is_called_out():
    """The note that separates 'no known CVEs' from 'never checked'. Without
    it, an empty database silently reports every host as clean."""
    empty = VulnStore(":memory:")
    ssh = by_port(analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), empty))[22]

    assert ssh.matches == []
    assert any("nvd-sync" in n for n in ssh.notes)
    empty.close()


def test_analysis_is_json_serializable(store):
    """The CLI's --json output and any future API depend on this."""
    import json
    [a, *_] = analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), store)
    json.dumps(a.to_dict())


def test_summary_rolls_up_per_host(store):
    [s] = summarize(analyze_scan(parse_nmap_xml_file(FIXTURES / "sample_scan.xml"), store))

    assert s.address == "10.10.10.30"
    assert s.open_ports == 3
    assert s.highest_risk is RiskLevel.HIGH
    assert s.counts["high"] == 2 and s.counts["medium"] == 1


def test_down_hosts_are_skipped(store):
    """A host that is down has nothing to analyze."""
    xml = """<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95">
      <host><status state="down"/><address addr="10.10.10.99" addrtype="ipv4"/>
      <ports><port protocol="tcp" portid="22"><state state="open"/></port></ports>
      </host></nmaprun>"""
    from sagesec.parser import parse_nmap_xml_string
    assert analyze_scan(parse_nmap_xml_string(xml), store) == []
