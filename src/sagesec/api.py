"""Read-only HTTP API over the local database.

WHAT THIS DELIBERATELY DOES NOT DO
----------------------------------
There is no endpoint that launches a scan.

That is the single most important design decision in this file. An
unauthenticated POST /scan endpoint is a network attack tool with a web UI:
anyone who can reach it can make this machine send traffic to any address
the allowlist permits, with no record of who asked. Scanning stays in the
CLI until authentication exists, and when it arrives it needs its own
threat-model pass before any code is written.

So every route here is a GET, and every one reads from a database that is
already on disk.

WHY SQLITE GETS A FRESH CONNECTION PER REQUEST
-----------------------------------------------
FastAPI runs synchronous endpoints in a thread pool, and a sqlite3
connection may not be shared across threads. Opening one per request is
cheap (SQLite is a file, not a server) and avoids a whole category of
"works locally, corrupts under load" bugs.

WHAT THE FRONTEND STILL HAS TO DO
---------------------------------
This API returns banner text exactly as the scanned host wrote it --
`<script>alert(1)</script>` included. That is correct: JSON is a data
format, and escaping belongs at the point of rendering, where the context
is known. The dashboard MUST escape on output. See tests/test_api.py, which
asserts the payload survives the round trip so the frontend's handling is
testable.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi import Path as PathParam
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import __version__
from .db import DEFAULT_DB_PATH, VulnStore
from .history import ScanNotFoundError, diff_scans, latest_two

# Where the dashboard's static files live, if they have been built.
WEB_ROOT = Path(__file__).parent / "web"

# Only these origins may call the API from a browser. A dev server on
# another port is the realistic case; "*" would let any page on the
# internet read this user's scan history through their browser.
ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get("SAGE_CORS_ORIGINS", "http://localhost:8000,"
                            "http://127.0.0.1:8000").split(",")
    if o.strip()
]


def db_path() -> str:
    return os.environ.get("SAGE_DB", str(DEFAULT_DB_PATH))


def get_store() -> Iterator[VulnStore]:
    """One connection per request, closed when the request ends.

    cross_thread=True is required and is not a shortcut. FastAPI runs a sync
    dependency and a sync endpoint through run_in_threadpool SEPARATELY, and
    anyio does not promise the same worker for both. Under concurrent
    requests -- which is simply what a browser does, firing off several at
    once -- the connection is opened in one worker and used in another, and
    sqlite3's same-thread guard raises ProgrammingError on roughly half of
    them.

    Each request still gets its own connection and closes it, so no two
    threads ever use one connection at the same time, which is the property
    the guard is really protecting.
    """
    store = VulnStore(db_path(), cross_thread=True)
    try:
        yield store
    finally:
        store.close()


StoreDep = Annotated[VulnStore, Depends(get_store)]
# Annotated path params give FastAPI enough to reject a non-integer id with
# a 422 before any handler runs -- validation at the boundary, not in the
# handler.
ScanId = Annotated[int, PathParam(ge=1, description="A scan id from /api/scans")]

app = FastAPI(
    title="SAGE",
    version=__version__,
    description="Read-only access to local scan history. Scanning stays in the CLI.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,   # nothing to authenticate yet; do not invite cookies
    allow_methods=["GET"],     # the API is read-only, and says so in its CORS policy
    allow_headers=["*"],
)


# --- serialisation --------------------------------------------------------
# Plain dicts rather than Pydantic response models: the shapes already exist
# as dataclasses, and a second parallel definition is a second thing to keep
# in step. FastAPI serialises these fine.

def _finding_dict(f) -> dict:
    return {
        "host": f.host,
        "port": f.port,
        "protocol": f.protocol,
        "state": f.state,
        "service_name": f.service_name,
        "product": f.product,
        "version": f.version,
        "risk_level": f.risk_level,
        "match_count": f.match_count,
        "kev_count": f.kev_count,
        "confirmed_count": f.confirmed_count,
        "probable_count": f.probable_count,
        "possible_count": f.possible_count,
        "label": f.label,
    }


def _scan_dict(s) -> dict:
    return {
        "id": s.id,
        "target": s.target,
        "started": s.started,
        "finished": s.finished,
        "saved_at": s.saved_at,
        "schema_version": s.schema_version,
        "host_count": s.host_count,
        "finding_count": s.finding_count,
    }


# --- routes ---------------------------------------------------------------

@app.get("/api/health")
def health() -> dict:
    return {"status": "ok", "version": __version__}


@app.get("/api/db-status")
def db_status(store: StoreDep) -> dict:
    return {
        "counts": store.counts(),
        "kev_loaded_at": store.get_meta("kev_loaded_at"),
        "path": db_path(),
    }


@app.get("/api/scans")
def list_scans(
    store: StoreDep,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
) -> dict:
    return {"scans": [_scan_dict(s) for s in store.scans(limit=limit)]}


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: ScanId, store: StoreDep) -> dict:
    record = store.get_scan(scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"no scan with id {scan_id}")

    findings = store.findings_for_scan(scan_id)
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.risk_level] = counts.get(f.risk_level, 0) + 1

    return {
        "scan": _scan_dict(record),
        "findings": [_finding_dict(f) for f in findings],
        "risk_counts": counts,
    }


@app.get("/api/scans/{scan_id}/findings")
def get_findings(scan_id: ScanId, store: StoreDep) -> dict:
    if store.get_scan(scan_id) is None:
        raise HTTPException(status_code=404, detail=f"no scan with id {scan_id}")
    return {"findings": [_finding_dict(f) for f in store.findings_for_scan(scan_id)]}


@app.get("/api/diff")
def get_latest_diff(store: StoreDep) -> dict:
    """What changed since the previous scan — the question people actually ask."""
    pair = latest_two(store)
    if pair is None:
        raise HTTPException(status_code=404,
                            detail="need at least two saved scans to compare")
    return get_diff(pair[0], pair[1], store)


@app.get("/api/diff/{old_id}/{new_id}")
def get_diff(old_id: ScanId, new_id: ScanId, store: StoreDep) -> dict:
    try:
        d = diff_scans(store, old_id, new_id)
    except ScanNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return {
        "old": _scan_dict(d.old),
        "new": _scan_dict(d.new),
        "opened": [_finding_dict(f) for f in d.opened],
        "closed": [_finding_dict(f) for f in d.closed],
        "changed": [
            {
                "host": c.after.host,
                "port": c.after.port,
                "protocol": c.after.protocol,
                "kinds": list(c.kinds),
                "description": c.description,
                "before": _finding_dict(c.before),
                "after": _finding_dict(c.after),
            }
            for c in d.changed
        ],
        "risk_increase_count": len(d.risk_increases),
        "is_empty": d.is_empty,
    }


# --- the dashboard, if it has been built ----------------------------------

if WEB_ROOT.is_dir():
    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_ROOT / "index.html")

    app.mount("/static", StaticFiles(directory=WEB_ROOT), name="static")


def main() -> int:
    """`sage serve`. Binds to localhost ONLY.

    0.0.0.0 would expose an unauthenticated view of this user's scan history
    to the whole network. Changing the host is a deliberate act, not a
    default.
    """
    import uvicorn

    host = os.environ.get("SAGE_API_HOST", "127.0.0.1")
    port = int(os.environ.get("SAGE_API_PORT", "8000"))
    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"warning: binding to {host} exposes scan history with no "
              f"authentication.")
    uvicorn.run(app, host=host, port=port, log_level="info")
    return 0
