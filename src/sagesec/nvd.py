"""NVD CVE API 2.0 client and response parser.

TWO JOBS, DELIBERATELY KEPT APART
---------------------------------
1. parse_cve_item() -- turn one NVD JSON record into our CVERecord + rules.
   A pure function. No network, no state. Fully testable from a fixture file.

2. NVDClient -- fetch pages politely: API key, throttling, retries.

The split matters because parsing is where the subtle bugs live, and you want
to test it against saved JSON without waiting on a rate-limited API.

WHY THE HTTP CALL IS INJECTABLE
-------------------------------
NVDClient takes a `fetch` callable. Production passes the real urllib
function; tests pass a fake that returns canned pages. This is dependency
injection, and it is why the whole test suite runs offline in under a second
and never consumes your API quota.

SYNC STRATEGY
-------------
Rather than mirroring all ~300,000 CVEs, sync_product() fetches only the
products you have actually seen in scans, using NVD's virtualMatchString
filter. Far smaller and far faster, and plenty for a lab.
"""

from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any

from .cpe import parse_cpe
from .db import VulnStore, _now
from .models import CVSS, CPEMatchRule, CVERecord

logger = logging.getLogger("sagesec.nvd")

NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_PAGE_SIZE = 2000  # NVD's documented maximum resultsPerPage

# NVD asks clients to pause between requests even with a key.
DELAY_WITH_KEY = 1.0
DELAY_WITHOUT_KEY = 6.0

# Preference order when a CVE carries several CVSS versions. Our risk
# thresholds (9.0 critical, 7.0 high) are CVSS v3 conventions, so v3.1 first.
# v4.0 is ranked below v3.x on purpose: its scores are not interchangeable
# with v3 thresholds, so we only fall back to it when no v3 score exists.
CVSS_PREFERENCE = [
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV2", "2.0"),
]

FetchJSON = Callable[[str, dict[str, str]], dict[str, Any]]


class NVDError(RuntimeError):
    pass


# ----------------------------------------------------------------------------
# Parsing (pure functions -- no network)
# ----------------------------------------------------------------------------


def _english_description(cve: dict[str, Any]) -> str:
    for d in cve.get("descriptions", []):
        if d.get("lang") == "en":
            return d.get("value", "")
    return ""


def _pick_cvss(metrics: dict[str, Any]) -> CVSS | None:
    """Choose one CVSS score from however many NVD published."""
    for key, version in CVSS_PREFERENCE:
        entries = metrics.get(key) or []
        if not entries:
            continue
        # "Primary" scores come from NVD's own analysts; "Secondary" from the
        # vendor who reported the CVE. Prefer Primary for consistency.
        entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        data = entry.get("cvssData", {})
        score = data.get("baseScore")
        if score is None:
            continue
        # CVSS v2 keeps baseSeverity outside cvssData. Check both spots.
        severity = data.get("baseSeverity") or entry.get("baseSeverity") or "UNKNOWN"
        return CVSS(version, float(score), severity.upper(), data.get("vectorString"))
    return None


def _rules_from_configurations(cve_id: str, configurations: list[dict]) -> list[CPEMatchRule]:
    """Flatten NVD's applicability statements into simple match rules.

    NVD configurations are boolean trees. The case worth understanding:

        operator "AND" means "vulnerable product X, but ONLY when running on
        platform Y". The platform appears as a cpeMatch with
        vulnerable: false.

    An unauthenticated network scan cannot verify "running on Y". So we keep
    X's rule and mark it conditional, rather than either silently trusting
    the condition (false positives) or silently dropping the rule (false
    negatives). The matcher surfaces the caveat in its reason string.

    `negate` nodes invert the meaning; we skip them rather than guess.
    """
    rules: list[CPEMatchRule] = []
    for config in configurations:
        conditional = config.get("operator") == "AND"
        for node in config.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue  # the "running on" platform, not the vulnerable thing
                cpe = parse_cpe(m.get("criteria", ""))
                if cpe is None:
                    continue
                rules.append(
                    CPEMatchRule(
                        cve_id=cve_id,
                        part=cpe.part,
                        vendor=cpe.vendor,
                        product=cpe.product,
                        version=cpe.full_version,
                        version_start_including=m.get("versionStartIncluding"),
                        version_start_excluding=m.get("versionStartExcluding"),
                        version_end_including=m.get("versionEndIncluding"),
                        version_end_excluding=m.get("versionEndExcluding"),
                        conditional=conditional,
                    )
                )
    return rules


def parse_cve_item(item: dict[str, Any]) -> tuple[CVERecord, list[CPEMatchRule]] | None:
    """Parse one entry of an NVD response's "vulnerabilities" array.

    Returns None for rejected CVEs. A Rejected record is an identifier that
    was withdrawn -- a duplicate or a mistake. Storing one would mean
    reporting a vulnerability that does not exist.
    """
    cve = item.get("cve", {})
    cve_id = cve.get("id")
    if not cve_id or cve.get("vulnStatus") == "Rejected":
        return None
    record = CVERecord(
        cve_id=cve_id,
        description=_english_description(cve),
        published=cve.get("published"),
        last_modified=cve.get("lastModified"),
        cvss=_pick_cvss(cve.get("metrics", {})),
    )
    return record, _rules_from_configurations(cve_id, cve.get("configurations", []))


def ingest_response(store: VulnStore, response: dict[str, Any]) -> int:
    """Store every CVE in one API response page. Returns how many were stored."""
    stored = 0
    for item in response.get("vulnerabilities", []):
        parsed = parse_cve_item(item)
        if parsed is not None:
            store.upsert_cve(*parsed)
            stored += 1
    return stored


# ----------------------------------------------------------------------------
# Fetching
# ----------------------------------------------------------------------------


def _urllib_fetch(url: str, headers: dict[str, str]) -> dict[str, Any]:
    """The real network call. Swapped out in tests."""
    req = urllib.request.Request(url, headers=headers)
    # Fixed NVD host (see NVD_CVE_URL); the URL is never user-supplied.
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


class NVDClient:
    def __init__(
        self,
        api_key: str | None = None,
        fetch: FetchJSON | None = None,
        sleep: Callable[[float], None] = time.sleep,
        max_retries: int = 3,
    ):
        self.api_key = api_key if api_key is not None else os.environ.get("NVD_API_KEY")
        self._fetch = fetch or _urllib_fetch
        self._sleep = sleep          # injectable so tests don't actually wait
        self.max_retries = max_retries
        self.delay = DELAY_WITH_KEY if self.api_key else DELAY_WITHOUT_KEY
        self._last_request = 0.0

    def _headers(self) -> dict[str, str]:
        headers = {"User-Agent": "sage-security (github.com/wasup-c/sage-scanner)"}
        if self.api_key:
            # Header, never a query parameter. URLs end up in logs, shell
            # history and error messages; headers generally do not.
            headers["apiKey"] = self.api_key
        return headers

    def _throttle(self) -> None:
        """Wait out the remainder of the delay since the last request.

        monotonic() rather than time() because it cannot jump backwards when
        the system clock is adjusted.
        """
        wait = self.delay - (time.monotonic() - self._last_request)
        if wait > 0:
            self._sleep(wait)
        self._last_request = time.monotonic()

    def _get(self, params: dict[str, str | int]) -> dict[str, Any]:
        url = f"{NVD_CVE_URL}?{urllib.parse.urlencode(params)}"
        for attempt in range(1, self.max_retries + 1):
            self._throttle()
            try:
                return self._fetch(url, self._headers())
            except urllib.error.HTTPError as exc:
                # NVD answers 403 when you are rate limited (not 429), and 503
                # when it is overloaded. Both are worth retrying with backoff.
                if exc.code in (403, 429, 500, 502, 503) and attempt < self.max_retries:
                    backoff = self.delay * 2**attempt
                    logger.warning("NVD returned %s, retrying in %.0fs", exc.code, backoff)
                    self._sleep(backoff)
                    continue
                raise NVDError(f"NVD request failed with HTTP {exc.code}") from exc
            except urllib.error.URLError as exc:
                raise NVDError(f"could not reach NVD: {exc.reason}") from exc
        raise NVDError("NVD request failed after retries")

    def iter_pages(self, params: dict[str, str | int]) -> Iterator[dict[str, Any]]:
        """Yield every page of results, following startIndex pagination."""
        start = 0
        while True:
            page = self._get({**params, "resultsPerPage": MAX_PAGE_SIZE, "startIndex": start})
            yield page
            total = int(page.get("totalResults", 0))
            # Advance by what the server actually returned, not what we asked
            # for -- NVD may return fewer. The `or MAX_PAGE_SIZE` guards
            # against a 0 that would loop forever.
            start += int(page.get("resultsPerPage", 0)) or MAX_PAGE_SIZE
            if start >= total:
                break


def sync_product(store: VulnStore, client: NVDClient, vendor: str, product: str,
                 part: str = "a") -> int:
    """Fetch and store every CVE whose rules mention vendor:product.

    virtualMatchString asks NVD to return CVEs applicable to a CPE prefix,
    which is what makes targeted sync possible.
    """
    match = f"cpe:2.3:{part}:{vendor}:{product}"
    logger.info("syncing %s", match)
    stored = sum(ingest_response(store, page)
                 for page in client.iter_pages({"virtualMatchString": match}))
    # Record that we looked, so "zero CVEs" can be distinguished from
    # "never checked" later.
    store.set_meta(f"synced:{vendor}:{product}", _now())
    return stored
