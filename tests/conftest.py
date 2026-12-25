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
