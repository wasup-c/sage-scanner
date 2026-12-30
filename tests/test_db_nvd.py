"""Tests for the vulnerability store and the NVD client.

Not one of these touches the network. The HTTP call is injected, so the whole
file runs offline, instantly, and never spends your NVD API quota.
"""

import json
import urllib.error
from pathlib import Path

import pytest

from sagesec.db import VulnStore
from sagesec.nvd import NVDClient, NVDError, parse_cve_item, sync_product

FIXTURES = Path(__file__).parent / "fixtures"
SAMPLE = json.loads((FIXTURES / "nvd_sample.json").read_text())


def _item(cve_id):
    return next(v for v in SAMPLE["vulnerabilities"] if v["cve"]["id"] == cve_id)


# --- parsing --------------------------------------------------------------

def test_parse_range_rule():
    record, [rule] = parse_cve_item(_item("CVE-2024-6387"))
    assert record.cvss.score == 8.1 and record.cvss.version == "3.1"
    assert (rule.vendor, rule.product, rule.version) == ("openbsd", "openssh", "*")
    assert rule.version_start_including == "8.5" and rule.version_end_excluding == "9.8"


def test_parse_exact_version_rule():
    """Some CVEs name one specific version rather than a range."""
    _, [rule] = parse_cve_item(_item("CVE-2021-41773"))
    assert rule.version == "2.4.49"
    assert rule.version_start_including is None


def test_rejected_records_are_skipped():
    """A Rejected CVE is a withdrawn identifier. Storing one would mean
    reporting a vulnerability that does not exist."""
    assert parse_cve_item(_item("CVE-2099-0001")) is None


def test_secondary_cvss_used_when_no_primary():
    """CVE-2024-6387's only score is Secondary (from Red Hat). Use it rather
    than dropping the score entirely."""
    record, _ = parse_cve_item(_item("CVE-2024-6387"))
    assert record.cvss is not None and record.cvss.severity == "HIGH"


def test_and_configuration_marks_rule_conditional():
    """NVD's AND means "vulnerable app X, but only on platform Y". A network
    scan cannot verify Y, so keep X's rule and flag the caveat."""
    item = {"cve": {"id": "CVE-2000-0001", "descriptions": [], "configurations": [{
        "operator": "AND",
        "nodes": [
            {"cpeMatch": [{"vulnerable": True,
                           "criteria": "cpe:2.3:a:example:app:1.0:*:*:*:*:*:*:*"}]},
            {"cpeMatch": [{"vulnerable": False,
                           "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"}]},
        ],
    }]}}
    _, rules = parse_cve_item(item)
    assert len(rules) == 1          # the vulnerable:false platform is dropped
    assert rules[0].conditional


def test_negated_nodes_are_skipped():
    item = {"cve": {"id": "CVE-2000-0002", "descriptions": [], "configurations": [{
        "nodes": [{"negate": True, "cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:example:app:1.0:*:*:*:*:*:*:*"}]}],
    }]}}
    _, rules = parse_cve_item(item)
    assert rules == []


# --- storage --------------------------------------------------------------

def test_store_round_trip(store):
    assert store.counts() == {"cves": 4, "cpe_rules": 4, "kev": 1,
                              "scans": 0, "scan_findings": 0}
    assert len(store.rules_for("openbsd", "openssh")) == 2
    assert store.get_cve("CVE-2022-22720").cvss.severity == "CRITICAL"
    assert store.in_kev("CVE-2021-41773")
    assert not store.in_kev("CVE-2024-6387")


def test_lookup_is_case_insensitive(store):
    assert len(store.rules_for("OpenBSD", "OpenSSH")) == 2


def test_upsert_replaces_rules_instead_of_duplicating(store):
    """NVD narrows ranges when it re-analyzes a CVE. Merging old rules with
    new ones would keep stale claims alive and cause false positives."""
    record, rules = parse_cve_item(_item("CVE-2024-6387"))
    store.upsert_cve(record, rules)
    store.upsert_cve(record, rules)
    assert len(store.rules_for("openbsd", "openssh")) == 2


def test_rules_lookup_is_parameterized(store):
    """vendor/product derive from service banners, which the scanned host
    controls. A SQL payload must be treated as an ordinary string."""
    assert store.rules_for("x' OR '1'='1", "y") == []
    assert store.counts()["cpe_rules"] == 4     # nothing dropped or altered


def test_unknown_product_returns_empty(store):
    assert store.rules_for("nobody", "nothing") == []
    assert store.get_cve("CVE-1999-0001") is None


# --- fetching -------------------------------------------------------------

class FakeFetch:
    """Stands in for the network. Serves canned pages and records requests.

    This is why the suite runs offline. Pass an Exception in the page list to
    simulate an HTTP error.
    """

    def __init__(self, pages):
        self.pages = list(pages)
        self.urls, self.headers = [], []

    def __call__(self, url, headers):
        self.urls.append(url)
        self.headers.append(headers)
        page = self.pages.pop(0)
        if isinstance(page, Exception):
            raise page
        return page


def test_client_paginates_and_sends_key_in_header():
    page1 = {"totalResults": 3, "resultsPerPage": 2, "vulnerabilities": []}
    page2 = {"totalResults": 3, "resultsPerPage": 1, "vulnerabilities": []}
    fetch = FakeFetch([page1, page2])
    client = NVDClient(api_key="secret", fetch=fetch, sleep=lambda s: None)

    assert len(list(client.iter_pages({"virtualMatchString": "cpe:2.3:a:x:y"}))) == 2
    assert "startIndex=2" in fetch.urls[1]        # advanced by what page 1 returned
    assert fetch.headers[0]["apiKey"] == "secret"
    assert "secret" not in fetch.urls[0]          # key never lands in a URL


def test_client_retries_on_rate_limit():
    """NVD answers 403 when you are rate limited, not 429. Back off and retry
    rather than failing the whole sync."""
    err = urllib.error.HTTPError("u", 403, "Forbidden", {}, None)
    fetch = FakeFetch([err, {"totalResults": 0, "resultsPerPage": 0, "vulnerabilities": []}])
    sleeps = []
    client = NVDClient(api_key="k", fetch=fetch, sleep=sleeps.append)

    list(client.iter_pages({}))
    assert len(fetch.urls) == 2 and sleeps        # backed off, then succeeded


def test_client_gives_up_after_max_retries():
    err = urllib.error.HTTPError("u", 503, "Unavailable", {}, None)
    client = NVDClient(api_key="k", fetch=FakeFetch([err] * 3), sleep=lambda s: None)
    with pytest.raises(NVDError):
        list(client.iter_pages({}))


def test_client_without_key_uses_slower_delay(monkeypatch):
    """NVD allows ~5 requests/30s without a key and ~50 with one, so a
    keyless client must wait longer between requests.

    monkeypatch.delenv is required, not decorative. NVDClient falls back to
    os.environ["NVD_API_KEY"] when no key is passed, so on a machine where
    the developer has exported a real key this test would silently compare
    two keyed clients and fail. A test whose result depends on the shell it
    runs in is worse than no test.
    """
    monkeypatch.delenv("NVD_API_KEY", raising=False)

    assert NVDClient(api_key=None, fetch=FakeFetch([])).delay > \
           NVDClient(api_key="k", fetch=FakeFetch([])).delay


def test_sync_product_stores_and_records_time():
    store = VulnStore(":memory:")
    client = NVDClient(api_key="k", fetch=FakeFetch([SAMPLE]), sleep=lambda s: None)

    assert sync_product(store, client, "openbsd", "openssh") == 4   # 5 minus the rejected one
    # The timestamp is how analysis.py tells "no CVEs" apart from "never checked".
    assert store.get_meta("synced:openbsd:openssh") is not None
