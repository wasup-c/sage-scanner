"""Tests for scan storage and change detection.

The two fixtures are built so one pair covers every diff category:

    22/tcp   unchanged      -> must NOT appear
    80/tcp   2.4.52 -> 2.4.58 -> a CHANGE
    3306/tcp disappeared    -> a CLOSE
    23/tcp   new telnet     -> an OPEN
"""

from pathlib import Path

import pytest

from sagesec.analysis import analyze_scan
from sagesec.db import VulnStore
from sagesec.history import ScanNotFoundError, diff_scans, latest_two
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"


def save(store, xml):
    """Parse, analyze and record one scan. Returns its id."""
    result = parse_nmap_xml_file(FIXTURES / xml)
    return store.save_scan(result, analyze_scan(result, store))


@pytest.fixture
def two_scans(store):
    """The same host a week apart."""
    return save(store, "sample_scan.xml"), save(store, "sample_scan_later.xml")


# --- storage --------------------------------------------------------------

def test_save_scan_records_metadata_and_findings(store):
    scan_id = save(store, "sample_scan.xml")
    [record] = store.scans()

    assert record.id == scan_id
    assert record.target == "10.10.10.30"
    assert record.finding_count == 3          # 8080 is filtered, not open
    assert record.host_count == 1
    assert record.saved_at                    # when we recorded it, not when it ran


def test_stored_findings_summarise_the_analysis(store):
    scan_id = save(store, "sample_scan.xml")
    ssh = next(f for f in store.findings_for_scan(scan_id) if f.port == 22)

    assert ssh.service_name == "ssh"
    assert ssh.version == "8.9p1 Ubuntu 3ubuntu0.10"
    assert ssh.risk_level == "high"
    assert ssh.match_count == 2
    assert ssh.kev_count == 0


def test_scan_with_no_findings_is_still_recorded(store):
    """"We looked and saw nothing" is a result worth keeping. A LEFT JOIN in
    scans() is what makes it show up."""
    from sagesec.parser import parse_nmap_xml_string
    xml = ('<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95">'
           '<host><status state="up"/><address addr="10.10.10.99" addrtype="ipv4"/>'
           '<ports></ports></host></nmaprun>')
    result = parse_nmap_xml_string(xml)
    store.save_scan(result, analyze_scan(result, store))

    [record] = store.scans()
    assert record.finding_count == 0


def test_scans_are_listed_newest_first(two_scans):
    pass  # ordering asserted in the next test, kept here as documentation


def test_history_ordering(store, two_scans):
    first, second = two_scans
    assert [s.id for s in store.scans()] == [second, first]


def test_deleting_a_scan_removes_its_findings(store):
    """ON DELETE CASCADE, which only works because db.py enables
    PRAGMA foreign_keys -- SQLite leaves it off by default."""
    scan_id = save(store, "sample_scan.xml")
    with store.conn:
        store.conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))

    assert store.findings_for_scan(scan_id) == []


# --- the diff -------------------------------------------------------------

def test_diff_detects_all_four_categories(store, two_scans):
    old, new = two_scans
    d = diff_scans(store, old, new)

    assert [f.port for f in d.opened] == [23]      # telnet appeared
    assert [f.port for f in d.closed] == [3306]    # mysql gone
    assert [c.after.port for c in d.changed] == [80]
    # Port 22 did not change, so it must not appear anywhere.
    assert 22 not in {f.port for f in d.opened + d.closed}
    assert 22 not in {c.after.port for c in d.changed}


def test_change_records_what_actually_differed(store, two_scans):
    old, new = two_scans
    [change] = diff_scans(store, old, new).changed

    assert "version" in change.kinds
    assert change.before.version == "2.4.52"
    assert change.after.version == "2.4.58"
    assert "2.4.52 -> 2.4.58" in change.description


def test_risk_increases_are_separable(store, two_scans):
    """The subset a defender reads first. A port that got SAFER is good news
    that can wait."""
    old, new = two_scans
    d = diff_scans(store, old, new)

    for change in d.risk_increases:
        assert change.after.risk_level != change.before.risk_level


def test_reversing_the_diff_reverses_opens_and_closes(store, two_scans):
    """Order matters, which is why the CLI prints both scan ids."""
    old, new = two_scans
    forward, backward = diff_scans(store, old, new), diff_scans(store, new, old)

    assert [f.port for f in forward.opened] == [f.port for f in backward.closed]
    assert [f.port for f in forward.closed] == [f.port for f in backward.opened]


def test_diffing_a_scan_against_itself_is_empty(store):
    scan_id = save(store, "sample_scan.xml")
    d = diff_scans(store, scan_id, scan_id)

    assert d.is_empty
    assert not d.opened and not d.closed and not d.changed


def test_diff_output_is_stable(store, two_scans):
    """A diff that reorders itself between runs is a diff nobody trusts."""
    old, new = two_scans
    a, b = diff_scans(store, old, new), diff_scans(store, old, new)

    assert [f.key for f in a.opened] == [f.key for f in b.opened]
    assert [c.after.key for c in a.changed] == [c.after.key for c in b.changed]


def test_unknown_scan_id_raises(store, two_scans):
    old, _ = two_scans
    with pytest.raises(ScanNotFoundError, match="999"):
        diff_scans(store, old, 999)


# --- the key choice -------------------------------------------------------

def test_same_port_different_service_is_a_change_not_a_swap(store):
    """telnet replaced by SSH on port 23: same exposure, now safer. That is
    a CHANGE the defender should see, not a close plus an open."""
    from sagesec.models import StoredFinding
    before = StoredFinding("h", 23, "tcp", "open", "telnet", None, None, "medium", 0, 0)
    after = StoredFinding("h", 23, "tcp", "open", "ssh", "OpenSSH", "9.6", "info", 0, 0)

    assert before.key == after.key


def test_same_service_different_port_is_not_the_same_finding():
    """SSH moving from 22 to 2222 IS a close plus an open -- the exposure
    moved, and a defender needs to know."""
    from sagesec.models import StoredFinding
    a = StoredFinding("h", 22, "tcp", "open", "ssh", "OpenSSH", "9.6", "info", 0, 0)
    b = StoredFinding("h", 2222, "tcp", "open", "ssh", "OpenSSH", "9.6", "info", 0, 0)

    assert a.key != b.key


def test_latest_two_needs_two_scans(store):
    assert latest_two(store) is None

    first = save(store, "sample_scan.xml")
    assert latest_two(store) is None

    second = save(store, "sample_scan_later.xml")
    assert latest_two(store) == (first, second)      # oldest first


def test_separate_databases_do_not_share_history(tmp_path):
    """Scan history lives in the same file as the CVE mirror, so --db
    isolates it too."""
    a, b = VulnStore(tmp_path / "a.db"), VulnStore(tmp_path / "b.db")
    save(a, "sample_scan.xml")

    assert len(a.scans()) == 1
    assert b.scans() == []
    a.close()
    b.close()
