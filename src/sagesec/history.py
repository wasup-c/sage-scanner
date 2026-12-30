"""Comparing two saved scans.

WHY THIS IS A SEPARATE MODULE
-----------------------------
db.py owns SQL and nothing else. Diffing is comparison logic, so it lives
here and reads through the store rather than writing its own queries.

WHAT COUNTS AS "THE SAME FINDING"
---------------------------------
Host + port + protocol. Deliberately NOT the service name:

  * telnet on port 23 replaced by SSH   -> a CHANGE (same exposure, now safer)
  * SSH moved from port 22 to 2222      -> a CLOSE plus an OPEN (exposure moved)

That choice decides what a defender reads in the morning, so it is worth
being explicit about rather than letting it fall out of whatever key the
database happened to use.

WHAT A DIFF IS FOR
------------------
"Port 3306 was not exposed during the previous scan but is now reachable" is
a sentence a SOC analyst can act on. A list of 87 CVEs is not. Change
detection turns a scanner into a monitor.
"""

from __future__ import annotations

from .db import VulnStore
from .models import FindingChange, ScanDiff, StoredFinding


class ScanNotFoundError(LookupError):
    pass


def _changes_between(before: StoredFinding, after: StoredFinding) -> tuple[str, ...]:
    """Which aspects of one port changed. Empty tuple means nothing did."""
    kinds = []
    if before.service_name != after.service_name:
        kinds.append("service")
    if before.version != after.version:
        kinds.append("version")
    if before.risk_level != after.risk_level:
        kinds.append("risk")
    if before.state != after.state:
        kinds.append("state")
    return tuple(kinds)


def diff_scans(store: VulnStore, old_id: int, new_id: int) -> ScanDiff:
    """Compare two saved scans.

    Order matters: old_id is the baseline, new_id is the current state. A
    diff run backwards reports opens as closes, which is why the CLI prints
    both scan ids in its header.
    """
    old_rec, new_rec = store.get_scan(old_id), store.get_scan(new_id)
    if old_rec is None:
        raise ScanNotFoundError(f"no scan with id {old_id}")
    if new_rec is None:
        raise ScanNotFoundError(f"no scan with id {new_id}")

    before = {f.key: f for f in store.findings_for_scan(old_id)}
    after = {f.key: f for f in store.findings_for_scan(new_id)}

    opened = tuple(f for key, f in after.items() if key not in before)
    closed = tuple(f for key, f in before.items() if key not in after)

    changed = tuple(
        FindingChange(before=before[key], after=after[key], kinds=kinds)
        for key in before.keys() & after.keys()
        if (kinds := _changes_between(before[key], after[key]))
    )

    # Sorted so output is stable run to run -- a diff that reorders itself
    # is a diff nobody trusts.
    return ScanDiff(
        old=old_rec,
        new=new_rec,
        opened=tuple(sorted(opened, key=lambda f: f.key)),
        closed=tuple(sorted(closed, key=lambda f: f.key)),
        changed=tuple(sorted(changed, key=lambda c: c.after.key)),
    )


def latest_two(store: VulnStore) -> tuple[int, int] | None:
    """The two most recent scan ids, oldest first. None if there are fewer
    than two. Lets `sage diff` default to "what changed since last time"."""
    recent = store.scans(limit=2)
    if len(recent) < 2:
        return None
    return recent[1].id, recent[0].id
