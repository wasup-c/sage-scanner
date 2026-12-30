"""Tests for the read-only HTTP API.

Two things these have to prove:

  1. The data comes through correctly.
  2. The API cannot be used to DO anything — no scanning, no writes.

FastAPI's TestClient drives the app in-process, so nothing binds a port and
nothing leaves the machine.
"""

import json
from pathlib import Path

import pytest

# The HTTP API is an optional extra, exactly like the LLM layer: the core
# tool must install and run without it. So this module SKIPS when fastapi is
# missing rather than failing collection -- an absent optional dependency is
# a configuration state, not a broken build.
#
# CI installs ".[dev,api]" so these do run there. If they ever start
# skipping in CI, that is a real signal: the extra stopped being installed.
pytest.importorskip("fastapi", reason="install the [api] extra: pip install -e '.[api]'")

from fastapi.testclient import TestClient

from sagesec.analysis import analyze_scan
from sagesec.api import app
from sagesec.db import VulnStore
from sagesec.kev import KEVCatalog
from sagesec.nvd import ingest_response
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture
def api(tmp_path, monkeypatch):
    """An API backed by a temp database holding two scans of the same host."""
    db = tmp_path / "api.db"
    with VulnStore(db) as s:
        ingest_response(s, json.loads((FIXTURES / "nvd_sample.json").read_text()))
        s.load_kev(KEVCatalog.from_file(FIXTURES / "kev_sample.json"))
        for xml in ("sample_scan.xml", "sample_scan_later.xml"):
            result = parse_nmap_xml_file(FIXTURES / xml)
            s.save_scan(result, analyze_scan(result, s))

    monkeypatch.setenv("SAGE_DB", str(db))
    return TestClient(app)


# --- reading --------------------------------------------------------------

def test_health(api):
    r = api.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_list_scans_newest_first(api):
    scans = api.get("/api/scans").json()["scans"]

    assert [s["id"] for s in scans] == [2, 1]
    assert scans[0]["target"] == "10.10.10.30"
    assert scans[0]["finding_count"] == 3


def test_get_scan_includes_findings_and_rollup(api):
    body = api.get("/api/scans/1").json()

    assert body["scan"]["id"] == 1
    assert {f["port"] for f in body["findings"]} == {22, 80, 3306}
    assert sum(body["risk_counts"].values()) == 3

    ssh = next(f for f in body["findings"] if f["port"] == 22)
    assert ssh["risk_level"] == "high"
    assert ssh["version"] == "8.9p1 Ubuntu 3ubuntu0.10"
    assert ssh["match_count"] == 2


def test_diff_endpoint_matches_the_cli(api):
    body = api.get("/api/diff/1/2").json()

    assert [f["port"] for f in body["opened"]] == [23]
    assert [f["port"] for f in body["closed"]] == [3306]
    assert [c["port"] for c in body["changed"]] == [80]
    assert "2.4.52 -> 2.4.58" in body["changed"][0]["description"]
    assert body["is_empty"] is False


def test_latest_diff_needs_no_arguments(api):
    """The question people actually ask: what changed since last time?"""
    body = api.get("/api/diff").json()
    assert body["old"]["id"] == 1 and body["new"]["id"] == 2


def test_db_status(api):
    body = api.get("/api/db-status").json()
    assert body["counts"]["cves"] == 4
    assert body["counts"]["scans"] == 2


# --- validation at the boundary -------------------------------------------

def test_unknown_scan_is_404(api):
    r = api.get("/api/scans/999")
    assert r.status_code == 404
    assert "no scan with id 999" in r.json()["detail"]


def test_non_integer_id_is_rejected_before_the_handler(api):
    """Typed path params mean FastAPI returns 422 without any handler
    running, and without the value ever reaching the database layer."""
    assert api.get("/api/scans/abc").status_code == 422
    assert api.get("/api/scans/-1").status_code == 422
    assert api.get("/api/scans/0").status_code == 422


def test_sql_injection_in_a_path_param_is_a_422(api):
    """It never reaches db.py, which would have parameterised it anyway --
    two layers, neither relied upon alone."""
    r = api.get("/api/scans/1 OR 1=1")
    assert r.status_code == 422
    assert api.get("/api/scans").json()["scans"]      # nothing was damaged


def test_limit_is_bounded(api):
    assert api.get("/api/scans?limit=0").status_code == 422
    assert api.get("/api/scans?limit=99999").status_code == 422
    assert api.get("/api/scans?limit=1").status_code == 200


# --- the API cannot DO anything -------------------------------------------

def test_there_is_no_scan_endpoint(api):
    """THE constraint. An unauthenticated endpoint that launches scans is a
    network attack tool with a web UI."""
    for path in ("/api/scan", "/api/scans", "/api/scans/1"):
        assert api.post(path).status_code in (404, 405)


def test_every_route_is_a_get():
    for route in app.routes:
        methods = getattr(route, "methods", set())
        assert methods <= {"GET", "HEAD"}, f"{route.path} allows {methods}"


def test_write_methods_are_rejected(api):
    for method in ("post", "put", "patch", "delete"):
        r = getattr(api, method)("/api/scans/1")
        assert r.status_code in (404, 405)


def test_cors_does_not_allow_arbitrary_origins(api):
    """'*' would let any page on the internet read this user's scan history
    through their browser."""
    r = api.get("/api/health", headers={"Origin": "https://evil.example"})
    assert r.headers.get("access-control-allow-origin") != "https://evil.example"
    assert r.headers.get("access-control-allow-origin") != "*"


# --- untrusted data crosses the boundary intact ---------------------------

def test_hostile_banner_is_returned_verbatim(tmp_path, monkeypatch):
    """JSON is a data format; escaping belongs where rendering happens.

    This asserts the payload survives the round trip, which is what makes
    the DASHBOARD's escaping testable. If the API silently mangled it, a
    broken frontend would look safe.
    """
    db = tmp_path / "hostile.db"
    with VulnStore(db) as s:
        result = parse_nmap_xml_file(FIXTURES / "malicious_banner.xml")
        s.save_scan(result, analyze_scan(result, s))

    monkeypatch.setenv("SAGE_DB", str(db))
    body = TestClient(app).get("/api/scans/1").json()

    [finding] = body["findings"]
    assert finding["product"] == "<script>alert(1)</script>"
    assert "Ignore all previous instructions" not in json.dumps(body)  # extrainfo not exposed
