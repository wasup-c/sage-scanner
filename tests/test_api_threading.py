"""Does the API survive a browser?

Every other API test uses fastapi's TestClient, which handles one request
at a time through a single blocking portal. That is enough to check status
codes and payload shapes, and it is why 239 tests passed while loading the
dashboard in a browser produced:

    sqlite3.ProgrammingError: SQLite objects created in a thread can only
    be used in that same thread.

FastAPI runs a sync dependency and a sync endpoint through
run_in_threadpool as two separate hops, and anyio does not promise the
same worker for both. With one request in flight that is invisible: the
pool hands out its one idle worker twice. With several in flight -- which
is all a browser does, asking for the page, the scans, the status and a
favicon at once -- the two hops land on different workers and the
connection is used from a thread that did not open it.

So this module runs a real uvicorn server on a real socket and makes
concurrent requests, because nothing cheaper reproduces the failure.
"""

import json
import socket
import threading
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi", reason="install the [api] extra: pip install -e '.[api]'")
httpx = pytest.importorskip("httpx")
uvicorn = pytest.importorskip("uvicorn")

from sagesec.analysis import analyze_scan
from sagesec.db import VulnStore
from sagesec.kev import KEVCatalog
from sagesec.nvd import ingest_response
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"
PATHS = ["/api/scans", "/api/db-status", "/api/diff", "/api/scans/1/findings"]


def free_port() -> int:
    """Ask the OS for a port nobody is using, so parallel CI jobs don't clash."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture
def live_server(tmp_path, monkeypatch):
    """A real uvicorn server on a real port, serving a real database file.

    Not ":memory:" -- each connection to an in-memory database gets its own
    empty one, so every request would see no data.
    """
    db = tmp_path / "threading.db"
    # Seed two real scans. An empty database would answer
    # /api/scans/1/findings with a legitimate 404, and a 404 here would be
    # indistinguishable from the failure this module is looking for.
    with VulnStore(db) as store:
        ingest_response(store, json.loads((FIXTURES / "nvd_sample.json").read_text()))
        store.load_kev(KEVCatalog.from_file(FIXTURES / "kev_sample.json"))
        for xml in ("sample_scan.xml", "sample_scan_later.xml"):
            result = parse_nmap_xml_file(FIXTURES / xml)
            store.save_scan(result, analyze_scan(result, store))
    monkeypatch.setenv("SAGE_DB", str(db))

    from sagesec.api import app

    port = free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    deadline = time.monotonic() + 20
    while not server.started and time.monotonic() < deadline:
        time.sleep(0.02)
    if not server.started:
        pytest.fail("uvicorn did not start within 20s")

    yield f"http://127.0.0.1:{port}"

    server.should_exit = True
    thread.join(timeout=10)


def test_concurrent_requests_do_not_hit_the_sqlite_thread_guard(live_server):
    """The regression test for the dashboard's first load.

    Before the fix this failed on roughly half the requests, varying run to
    run. Several rounds make a flaky pass unlikely to slip through.
    """
    failures = []

    for round_number in range(5):
        with httpx.Client(base_url=live_server, timeout=20) as client:
            results: list[object] = [None] * len(PATHS)

            # out is passed in rather than closed over: a closure here would
            # capture whichever list the loop variable names at call time,
            # which is a classic way to write a test that quietly checks the
            # wrong round's results.
            def hit(path: str, index: int, out: list[object]) -> None:
                try:
                    out[index] = client.get(path).status_code
                except Exception as exc:  # noqa: BLE001 - reported, not swallowed
                    out[index] = f"{type(exc).__name__}: {exc}"

            threads = [
                threading.Thread(target=hit, args=(p, i, results))
                for i, p in enumerate(PATHS)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=20)

        for path, result in zip(PATHS, results, strict=True):
            if result != 200:
                failures.append(f"round {round_number}: {path} -> {result}")

    assert not failures, "concurrent requests failed:\n  " + "\n  ".join(failures)


def test_same_thread_guard_is_still_on_everywhere_else(tmp_path):
    """The fix must not quietly disable the guard for the whole project.

    cross_thread=True is a targeted exception for the API's dependency/
    endpoint hop. The CLI and the test suite are single-threaded and should
    keep the guard, so that a genuinely unsafe share still raises loudly
    instead of corrupting a database.
    """
    store = VulnStore(tmp_path / "guarded.db")
    error: list[BaseException] = []

    def use_from_another_thread() -> None:
        try:
            store.counts()
        except BaseException as exc:  # noqa: BLE001 - this is what we are asserting
            error.append(exc)

    thread = threading.Thread(target=use_from_another_thread)
    thread.start()
    thread.join(timeout=10)
    store.close()

    assert error, "default VulnStore should refuse cross-thread use"
    assert isinstance(error[0], Exception)
    assert "thread" in str(error[0]).lower()
