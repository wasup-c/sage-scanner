"""Local SQLite store for NVD and KEV data.

WHY A LOCAL MIRROR INSTEAD OF CALLING NVD PER FINDING
-----------------------------------------------------
  * NVD rate-limits clients: roughly 5 requests per rolling 30 seconds
    without an API key, 50 with one, and it asks for a delay between
    requests regardless. A scan with a dozen findings would stall.
  * Your lab bridge (vmbr1) has no internet access at all. Analysis has to
    work offline, so the data has to already be here.
  * Reproducibility: the same scan against the same snapshot always produces
    identical findings. Tests and evaluation depend on that.
  * A live demo never fails because a government website is slow.

THIS IS THE ONLY MODULE THAT CONTAINS SQL
-----------------------------------------
Keeping it that way means there is exactly one place to audit for injection,
and one place to change if the storage engine ever moves to PostgreSQL.

Every query below uses ? placeholders, never f-strings or concatenation.
That matters more than usual here: `vendor` and `product` are derived from
service banners, which the scanned host controls. A test in test_db_nvd.py
asserts that a vendor of `x' OR '1'='1` matches nothing.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Self

from .kev import KEVCatalog
from .models import CVSS, CPEMatchRule, CVERecord, ScanRecord, StoredFinding

DEFAULT_DB_PATH = Path("data/sage.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve_id         TEXT PRIMARY KEY,
    description    TEXT NOT NULL,
    published      TEXT,
    last_modified  TEXT,
    cvss_version   TEXT,
    cvss_score     REAL,
    cvss_severity  TEXT,
    cvss_vector    TEXT
);

CREATE TABLE IF NOT EXISTS cpe_rules (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    cve_id                   TEXT NOT NULL REFERENCES cves(cve_id) ON DELETE CASCADE,
    part                     TEXT NOT NULL,
    vendor                   TEXT NOT NULL,
    product                  TEXT NOT NULL,
    version                  TEXT NOT NULL,
    version_start_including  TEXT,
    version_start_excluding  TEXT,
    version_end_including    TEXT,
    version_end_excluding    TEXT,
    conditional              INTEGER NOT NULL DEFAULT 0
);

-- The matcher's only query is "all rules for this vendor+product", so that
-- is the index. Without it, every lookup is a full table scan over tens of
-- thousands of rows.
CREATE INDEX IF NOT EXISTS idx_rules_product ON cpe_rules(vendor, product);

CREATE TABLE IF NOT EXISTS kev (
    cve_id           TEXT PRIMARY KEY,
    name             TEXT,
    date_added       TEXT,
    required_action  TEXT,
    ransomware_use   TEXT
);

CREATE TABLE IF NOT EXISTS scans (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    started         TEXT,
    finished        TEXT,
    target          TEXT,
    args            TEXT,
    schema_version  TEXT NOT NULL,
    saved_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scan_findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    host          TEXT NOT NULL,
    port          INTEGER NOT NULL,
    protocol      TEXT NOT NULL,
    state         TEXT NOT NULL,
    service_name  TEXT,
    product       TEXT,
    version       TEXT,
    risk_level    TEXT NOT NULL,
    match_count   INTEGER NOT NULL DEFAULT 0,
    kev_count     INTEGER NOT NULL DEFAULT 0,
    confirmed_count INTEGER NOT NULL DEFAULT 0,
    probable_count  INTEGER NOT NULL DEFAULT 0,
    possible_count  INTEGER NOT NULL DEFAULT 0
);

-- A diff loads every finding for one scan, keyed by host and port.
CREATE INDEX IF NOT EXISTS idx_findings_scan ON scan_findings(scan_id, host, port);

CREATE TABLE IF NOT EXISTS meta (
    key    TEXT PRIMARY KEY,
    value  TEXT
);
"""


class VulnStore:
    def __init__(self, path: str | Path = DEFAULT_DB_PATH, *, cross_thread: bool = False):
        """Open a store.

        cross_thread=True lifts sqlite3's "same thread only" guard. Pass it
        ONLY where one connection is used by one request at a time and the
        threads involved never touch it concurrently.

        The guard exists because a connection shared by two threads running
        at once can corrupt its own state. It is a Python-level check, not a
        SQLite requirement: SQLite itself is built in serialized mode here
        (sqlite3.threadsafety == 3), so sequential use from different threads
        is safe.

        The web API needs this because FastAPI runs a sync dependency and a
        sync endpoint in SEPARATE threadpool workers. "One connection per
        request" is still true there -- the connection is just created in one
        worker and used in another, one after the other, never at the same
        time. See api.get_store().

        Everything else (CLI, tests) leaves this False and keeps the guard.
        """
        # ":memory:" gives a throwaway database that never touches disk.
        # Every test uses it, which is why the suite is fast and leaves no files.
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(path), check_same_thread=not cross_thread)
        # Rows become dict-like, so queries read r["cve_id"] not r[0].
        self.conn.row_factory = sqlite3.Row
        # SQLite disables foreign keys by default, per connection.
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.executescript(SCHEMA)
        self._migrate()

    def _migrate(self) -> None:
        """Add columns that newer versions expect to an older database.

        CREATE TABLE IF NOT EXISTS silently does nothing when the table
        already exists, so a schema change alone would leave existing
        databases missing the new columns and every read would raise.

        ALTER TABLE ADD COLUMN with a default is the one schema change SQLite
        does cheaply and safely, and it is the only kind used here. Anything
        more involved (renaming, dropping, changing a type) needs a
        create-copy-swap and belongs in a real migration tool, not a
        constructor.
        """
        for table, column, ddl in (
            ("scan_findings", "confirmed_count", "INTEGER NOT NULL DEFAULT 0"),
            ("scan_findings", "probable_count", "INTEGER NOT NULL DEFAULT 0"),
            ("scan_findings", "possible_count", "INTEGER NOT NULL DEFAULT 0"),
        ):
            existing = {r["name"] for r in
                        self.conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if column not in existing:
                with self.conn:
                    # Table and column names are from this fixed tuple, never
                    # from input -- placeholders cannot be used for them.
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ writes

    def upsert_cve(self, record: CVERecord, rules: Iterable[CPEMatchRule]) -> None:
        """Insert or replace one CVE and ALL of its rules.

        Rules are replaced wholesale rather than merged, and that is a
        deliberate correctness choice. NVD narrows or widens affected ranges
        when it re-analyzes a CVE. Merging old rules with new ones would keep
        stale claims alive forever and silently produce false positives.

        The CVE row and its rules change inside one transaction (the `with`
        block), so a crash mid-write can never leave a CVE with half its rules.
        """
        c = record.cvss
        with self.conn:
            self.conn.execute(
                """INSERT INTO cves VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(cve_id) DO UPDATE SET
                     description=excluded.description, published=excluded.published,
                     last_modified=excluded.last_modified, cvss_version=excluded.cvss_version,
                     cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity,
                     cvss_vector=excluded.cvss_vector""",
                (
                    record.cve_id, record.description, record.published, record.last_modified,
                    c.version if c else None, c.score if c else None,
                    c.severity if c else None, c.vector if c else None,
                ),
            )
            self.conn.execute("DELETE FROM cpe_rules WHERE cve_id = ?", (record.cve_id,))
            self.conn.executemany(
                """INSERT INTO cpe_rules (cve_id, part, vendor, product, version,
                     version_start_including, version_start_excluding,
                     version_end_including, version_end_excluding, conditional)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        r.cve_id, r.part, r.vendor, r.product, r.version,
                        r.version_start_including, r.version_start_excluding,
                        r.version_end_including, r.version_end_excluding, int(r.conditional),
                    )
                    for r in rules
                ],
            )

    def load_kev(self, catalog: KEVCatalog) -> int:
        """Replace the KEV table with a freshly downloaded catalog."""
        with self.conn:
            self.conn.execute("DELETE FROM kev")
            self.conn.executemany(
                "INSERT INTO kev VALUES (?, ?, ?, ?, ?)",
                [
                    (e.cve_id, e.name, e.date_added, e.required_action, e.ransomware_use)
                    for e in catalog.entries()
                ],
            )
        self.set_meta("kev_loaded_at", _now())
        return len(catalog)

    def save_scan(self, result, analyses) -> int:
        """Record one scan and its analyzed findings. Returns the scan id.

        Stores a SUMMARY per finding, not the full analysis. Keeping every
        CVE match per scan would multiply the database by the match count --
        one Apache port produced 87 -- and a diff only needs to know what
        was listening, at what version, and how bad we called it.

        The scan row and its findings are written in one transaction, so a
        crash can never leave a scan with half its findings.
        """
        target = result.hosts[0].address if result.hosts else None
        with self.conn:
            cur = self.conn.execute(
                "INSERT INTO scans (started, finished, target, args, schema_version, "
                "saved_at) VALUES (?, ?, ?, ?, ?, ?)",
                (str(result.started) if result.started else None,
                 str(result.finished) if result.finished else None,
                 target, result.args, result.schema_version, _now()),
            )
            scan_id = cur.lastrowid
            self.conn.executemany(
                """INSERT INTO scan_findings (scan_id, host, port, protocol, state,
                     service_name, product, version, risk_level, match_count, kev_count,
                     confirmed_count, probable_count, possible_count)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                [
                    (
                        scan_id, a.host_address, a.finding.port, a.finding.protocol,
                        a.finding.state,
                        a.finding.service.name if a.finding.service else None,
                        a.finding.service.product if a.finding.service else None,
                        a.finding.service.version if a.finding.service else None,
                        a.risk.level.value,
                        len(a.matches),
                        sum(1 for m in a.matches if m.in_kev),
                        sum(1 for m in a.matches if m.tier.value == "confirmed"),
                        sum(1 for m in a.matches if m.tier.value == "probable"),
                        sum(1 for m in a.matches if m.tier.value == "possible"),
                    )
                    for a in analyses
                ],
            )
        return scan_id

    def scans(self, limit: int = 20) -> list[ScanRecord]:
        """Most recent scans first, with per-scan counts.

        The counts come from a LEFT JOIN so a scan that found nothing still
        appears -- "we looked and saw nothing" is a result worth keeping.
        """
        rows = self.conn.execute(
            """SELECT s.*,
                      COUNT(DISTINCT f.host) AS host_count,
                      COUNT(f.id)            AS finding_count
               FROM scans s
               LEFT JOIN scan_findings f ON f.scan_id = s.id
               GROUP BY s.id
               ORDER BY s.id DESC
               LIMIT ?""",
            (limit,),
        ).fetchall()
        return [
            ScanRecord(
                id=r["id"], started=r["started"], finished=r["finished"],
                target=r["target"], args=r["args"],
                schema_version=r["schema_version"], saved_at=r["saved_at"],
                host_count=r["host_count"], finding_count=r["finding_count"],
            )
            for r in rows
        ]

    def get_scan(self, scan_id: int) -> ScanRecord | None:
        matches = [s for s in self.scans(limit=10_000) if s.id == scan_id]
        return matches[0] if matches else None

    def findings_for_scan(self, scan_id: int) -> list[StoredFinding]:
        rows = self.conn.execute(
            "SELECT * FROM scan_findings WHERE scan_id = ? ORDER BY host, port",
            (scan_id,),
        ).fetchall()
        return [
            StoredFinding(
                host=r["host"], port=r["port"], protocol=r["protocol"], state=r["state"],
                service_name=r["service_name"], product=r["product"], version=r["version"],
                risk_level=r["risk_level"], match_count=r["match_count"],
                kev_count=r["kev_count"],
                confirmed_count=r["confirmed_count"],
                probable_count=r["probable_count"],
                possible_count=r["possible_count"],
            )
            for r in rows
        ]

    def set_meta(self, key: str, value: str) -> None:
        """Bookkeeping: when KEV was loaded, when each product was synced.

        analysis.py uses this to tell the user "no data for this product yet"
        instead of silently reporting zero CVEs.
        """
        with self.conn:
            self.conn.execute(
                "INSERT INTO meta VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, value),
            )

    # ------------------------------------------------------------------- reads

    def get_meta(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def rules_for(self, vendor: str, product: str) -> list[CPEMatchRule]:
        """Every affected-version rule for one product. The matcher's only query.

        vendor and product come from scan data, so they are parameterized.
        Lowercased because CPE names are case-insensitive by spec but stored
        lowercase by cpe.py.
        """
        rows = self.conn.execute(
            "SELECT * FROM cpe_rules WHERE vendor = ? AND product = ?",
            (vendor.lower(), product.lower()),
        ).fetchall()
        return [
            CPEMatchRule(
                cve_id=r["cve_id"], part=r["part"], vendor=r["vendor"], product=r["product"],
                version=r["version"],
                version_start_including=r["version_start_including"],
                version_start_excluding=r["version_start_excluding"],
                version_end_including=r["version_end_including"],
                version_end_excluding=r["version_end_excluding"],
                conditional=bool(r["conditional"]),
            )
            for r in rows
        ]

    def get_cve(self, cve_id: str) -> CVERecord | None:
        r = self.conn.execute("SELECT * FROM cves WHERE cve_id = ?", (cve_id,)).fetchone()
        if r is None:
            return None
        cvss = None
        if r["cvss_score"] is not None:
            cvss = CVSS(r["cvss_version"], r["cvss_score"], r["cvss_severity"], r["cvss_vector"])
        return CVERecord(r["cve_id"], r["description"], r["published"], r["last_modified"], cvss)

    def in_kev(self, cve_id: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM kev WHERE cve_id = ?", (cve_id,)).fetchone()
        return row is not None

    def counts(self) -> dict[str, int]:
        """Row counts per table, for `sage db-status`."""
        # The f-string is safe ONLY because the table names come from this
        # fixed tuple and never from input. SQL placeholders cannot be used
        # for table or column names -- only for values.
        return {
            table: self.conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("cves", "cpe_rules", "kev", "scans", "scan_findings")
        }


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")
