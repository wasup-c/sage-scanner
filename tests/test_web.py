"""Tests for the dashboard.

These are not UI tests. They enforce the one property that makes the
dashboard safe to point at a scan of a hostile host: scan-derived text
reaches the page as text, never as markup.
"""

import re

import pytest

pytest.importorskip("fastapi", reason="install the [api] extra: pip install -e '.[api]'")

from fastapi.testclient import TestClient

from sagesec.api import WEB_ROOT, app

INDEX = WEB_ROOT / "index.html"


def code_only(source: str) -> str:
    """Strip comments, so these tests check code and not prose.

    The first version of the innerHTML test failed on index.html's own
    comment explaining why innerHTML is never used -- a grep over a whole
    file cannot tell a hazard from a warning about one. Stripping comments
    first makes the test mean what it is supposed to mean, and keeps the
    comments free to name the thing they are warning about.
    """
    source = re.sub(r"<!--.*?-->", "", source, flags=re.DOTALL)  # HTML
    source = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)  # CSS and JS block
    # JS line comments, leading or trailing. The lookbehind keeps a "//"
    # inside a URL (https://...) from swallowing the rest of the line.
    source = re.sub(r"(?<![:\w])//.*$", "", source, flags=re.MULTILINE)
    return source


def test_dashboard_ships_with_the_package() -> None:
    assert INDEX.is_file(), "src/sagesec/web/index.html is missing"


def test_dashboard_never_uses_innerhtml() -> None:
    """The rule, as a test.

    innerHTML parses its argument as markup. Assigning a banner to it is
    how a scanner dashboard turns a scanned host's payload into script
    running in the analyst's browser -- the analyst gets attacked by the
    thing they were investigating.

    The dashboard clears containers with replaceChildren() and fills them
    with textContent, so the string below should never appear. If a future
    edit reaches for it, this test is the thing that objects.
    """
    source = code_only(INDEX.read_text(encoding="utf-8"))
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert banned not in source, (
            f"{banned} found in index.html. Scan data is attacker-controlled; "
            "build nodes with el()/textContent and clear with replaceChildren()."
        )


def test_dashboard_defines_no_html_accepting_helper() -> None:
    """A helper that takes markup would reintroduce the hazard el() removes."""
    source = code_only(INDEX.read_text(encoding="utf-8"))
    assert "textContent" in source
    assert "replaceChildren" in source
    # eval and new Function are the other routes from a string to execution.
    assert "eval(" not in source
    assert "new Function" not in source


def test_root_serves_the_dashboard() -> None:
    client = TestClient(app)
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers["content-type"]
    assert "SAGE" in r.text


def test_dashboard_is_also_served_as_a_static_file() -> None:
    client = TestClient(app)
    assert client.get("/static/index.html").status_code == 200


def test_dashboard_only_calls_endpoints_that_exist() -> None:
    """Catches a renamed endpoint, which no Python test would notice.

    The dashboard is plain text to Python, so a typo in a fetch() path is
    invisible until someone loads the page. This pins the paths it uses to
    the routes the app actually registers.
    """
    source = code_only(INDEX.read_text(encoding="utf-8"))
    registered = {r.path for r in app.routes}
    for path in ("/api/db-status", "/api/scans", "/api/diff"):
        assert f'api("{path}")' in source, f"dashboard no longer calls {path}"
        assert path in registered, f"{path} is not a registered route"
    # The two built at runtime from a scan id.
    assert '"/api/scans/" + id + "/findings"' in source
    assert "/api/scans/{scan_id}/findings" in registered


def test_dashboard_requests_no_third_party_resources() -> None:
    """No CDN, no font host, no analytics.

    A dashboard that loads code from the internet is a dashboard whose
    behaviour someone else controls, and it would stop working on the
    air-gapped segment this tool is meant for.
    """
    source = code_only(INDEX.read_text(encoding="utf-8"))
    for scheme in ("http://", "https://", "integrity="):
        assert scheme not in source, f"external resource reference: {scheme}"


# --- the contract between the API and the dashboard -----------------------
#
# The dashboard's first version read a bare array from /api/scans, d.cves
# from /api/db-status, and pre-formatted strings from /api/diff. The API
# returns none of those: it wraps lists in envelopes, nests the counts, and
# hands over structured objects.
#
# Nothing caught it. The Python tests never execute the JavaScript, and the
# browser check that did execute it used stub responses written by hand --
# so it verified the dashboard against an assumption about the API rather
# than against the API. The page loaded, found no .length on an object, and
# reported "No saved scans yet" on a database holding five.
#
# These two tests pin both halves. The first fails if the API's shape moves;
# the second fails if the dashboard stops reading that shape.

import json as _json

from sagesec.analysis import analyze_scan
from sagesec.db import VulnStore
from sagesec.kev import KEVCatalog
from sagesec.nvd import ingest_response
from sagesec.parser import parse_nmap_xml_file

FIXTURES = WEB_ROOT.parent.parent.parent / "tests" / "fixtures"

#   endpoint -> (exact top-level keys, accessors index.html must contain)
CONTRACT = {
    "/api/db-status": ({"counts", "kev_loaded_at", "path"}, ["d.counts", "c.cves"]),
    "/api/scans": ({"scans"}, ["d.scans", "s.saved_at"]),
    "/api/scans/1/findings": ({"findings"}, ["d.findings"]),
    "/api/diff": (
        {"old", "new", "opened", "closed", "changed", "risk_increase_count", "is_empty"},
        ["d.old.id", "d.new.id", "d.is_empty", "d.risk_increase_count"],
    ),
}

# Fields the findings table renders directly.
FINDING_FIELDS = {
    "host", "port", "protocol", "service_name", "product", "version",
    "risk_level", "match_count", "kev_count",
    "confirmed_count", "probable_count", "possible_count", "label",
}


@pytest.fixture
def seeded_client(tmp_path, monkeypatch):
    db = tmp_path / "contract.db"
    with VulnStore(db) as store:
        ingest_response(store, _json.loads((FIXTURES / "nvd_sample.json").read_text()))
        store.load_kev(KEVCatalog.from_file(FIXTURES / "kev_sample.json"))
        for xml in ("sample_scan.xml", "sample_scan_later.xml"):
            result = parse_nmap_xml_file(FIXTURES / xml)
            store.save_scan(result, analyze_scan(result, store))
    monkeypatch.setenv("SAGE_DB", str(db))
    return TestClient(app)


@pytest.mark.parametrize("endpoint", sorted(CONTRACT))
def test_api_returns_the_shape_the_dashboard_expects(seeded_client, endpoint) -> None:
    response = seeded_client.get(endpoint)
    assert response.status_code == 200, f"{endpoint} -> {response.status_code}"
    expected_keys, _ = CONTRACT[endpoint]
    assert set(response.json()) == expected_keys, (
        f"{endpoint} changed shape. src/sagesec/web/index.html reads these keys "
        "directly and has no schema validation to fall back on."
    )


@pytest.mark.parametrize("endpoint", sorted(CONTRACT))
def test_dashboard_reads_the_shape_the_api_returns(endpoint) -> None:
    source = code_only(INDEX.read_text(encoding="utf-8"))
    _, accessors = CONTRACT[endpoint]
    for accessor in accessors:
        assert accessor in source, (
            f"index.html no longer reads {accessor} for {endpoint}. If the "
            "dashboard changed how it unwraps the response, update CONTRACT."
        )


def test_findings_carry_every_field_the_table_renders(seeded_client) -> None:
    findings = seeded_client.get("/api/scans/1/findings").json()["findings"]
    assert findings, "fixture should produce findings"
    missing = FINDING_FIELDS - set(findings[0])
    assert not missing, f"findings table renders fields the API does not send: {missing}"
