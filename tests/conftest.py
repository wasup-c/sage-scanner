"""Shared pytest fixtures.

conftest.py is special: pytest loads it automatically and makes anything
defined here available to every test file in this directory, with no import.

The `store` fixture builds an in-memory database from the committed JSON
fixtures. Tests that need vulnerability data just add `store` to their
signature and get a fresh, identical database every time -- no network, no
files on disk, no shared state between tests.
"""

import json
from pathlib import Path

import pytest

from sagesec.db import VulnStore
from sagesec.kev import KEVCatalog
from sagesec.nvd import ingest_response

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def no_real_api_key(monkeypatch):
    """Hide NVD_API_KEY from every test in the suite.

    autouse=True means this runs for every test automatically, with no
    opt-in. Two reasons it is worth having:

    1. Test results must not depend on the developer's shell. A suite that
       passes on your machine and fails in CI (or the reverse) because of an
       exported variable is worse than no suite.
    2. Defence in depth. Every NVDClient test injects a fake fetch, so no
       real request can escape -- but if a future test forgets, this ensures
       it cannot do so using your real credentials.

    monkeypatch undoes the change after each test, so your shell is
    unaffected.
    """
    monkeypatch.delenv("NVD_API_KEY", raising=False)


@pytest.fixture
def store():
    """A VulnStore preloaded with the sample NVD and KEV data.

    ":memory:" means SQLite never touches the filesystem. Each test gets its
    own database, so one test cannot corrupt another's data.
    """
    s = VulnStore(":memory:")
    ingest_response(s, json.loads((FIXTURES / "nvd_sample.json").read_text()))
    s.load_kev(KEVCatalog.from_file(FIXTURES / "kev_sample.json"))
    yield s          # the test runs here
    s.close()        # cleanup runs after, pass or fail
