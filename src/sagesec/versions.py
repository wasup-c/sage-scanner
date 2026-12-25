"""Version parsing and comparison for vulnerability matching.

WHY THIS FILE EXISTS
--------------------
To decide whether a detected service is vulnerable, we have to answer:
"is 8.9p1 inside the range [8.5, 9.8)?"  That sounds trivial and isn't.

String comparison is wrong:      "2.4.10" < "2.4.9"   (because "1" < "9")
packaging.version is too strict: it implements Python's PEP 440 and raises
                                 on real-world strings like OpenSSH's "8.9p1"

Network software uses no single versioning standard, so we tokenize and
compare ourselves.

THE MOST IMPORTANT DESIGN CHOICE
--------------------------------
compare() may return None, meaning "I cannot tell."

A wrong answer of "not vulnerable" hides a real finding; a wrong "vulnerable"
trains the user to ignore the tool. Both are worse than admitting uncertainty.
So when the formats can't be compared reliably we return None, and matcher.py
turns that into a POSSIBLE-tier match instead of a guess.

This is the same instinct as "fail closed" in access control: when you don't
know, don't assert.
"""

from __future__ import annotations

import re

# Split a version into runs of digits and runs of letters, ignoring separators.
#   "8.9p1"        -> ["8", "9", "p", "1"]
#   "3.0.3-rc2"    -> ["3", "0", "3", "rc", "2"]
_TOKEN = re.compile(r"\d+|[a-zA-Z]+")

# Suffixes meaning "before the release":  1.0rc1 < 1.0
PRE_RELEASE = {"a", "alpha", "b", "beta", "rc", "pre", "preview", "dev"}
# Suffixes meaning "after the release":   8.9 < 8.9p1
# OpenSSH's "p" is a portable-release patch level, so 8.9p1 is newer than 8.9.
POST_RELEASE = {"p", "patch", "post", "pl", "r", "sp"}

# Words that show a version string came from a DISTRO PACKAGE rather than an
# upstream build. This is what drives the PROBABLE confidence tier: Ubuntu and
# friends backport security fixes without changing the upstream version, so a
# range match on a distro package may describe an already-patched host.
DISTRO_MARKERS = {
    "ubuntu": "ubuntu",
    "debian": "debian",
    "deb": "debian",
    "red hat": "rhel",
    "rhel": "rhel",
    "centos": "centos",
    "rocky": "rocky",
    "alma": "almalinux",
    "amzn": "amazon-linux",
    "amazon": "amazon-linux",
    "suse": "suse",
}
# Red Hat / CentOS / Rocky encode the release as "el8", "el9", ".el8_4".
_EL_RELEASE = re.compile(r"\bel\d\b|\.el\d")

Token = int | str


def tokenize(version: str) -> list[Token]:
    """'8.9p1' -> [8, 9, 'p', 1];  '2.4.52' -> [2, 4, 52].

    Digit runs become ints so they compare numerically (10 > 9), letter runs
    stay strings and are lowercased so 'P1' and 'p1' behave the same.
    """
    return [int(t) if t.isdigit() else t.lower() for t in _TOKEN.findall(version)]


def split_upstream(nmap_version: str | None) -> str | None:
    """Pull the upstream version out of an Nmap version field.

    Nmap reports e.g. "8.9p1 Ubuntu 3ubuntu0.10". The first whitespace-separated
    token is the upstream version; the rest describes the distro package.

    NVD indexes CVEs by upstream version, so that first token is what we match
    on. The distro part is not thrown away -- detect_distro() reads it to decide
    the confidence tier.

    Returns None when the first token has no digits ("unknown", "Server"), since
    a version with no numbers cannot be compared against anything.
    """
    if not nmap_version:
        return None
    first = nmap_version.split()[0]
    return first if any(ch.isdigit() for ch in first) else None


def detect_distro(*texts: str | None) -> str | None:
    """Look for distro-package markers across several Nmap fields.

    Called with (service.version, service.extrainfo, service.ostype) because
    the evidence can land in any of them:
        version:   "8.9p1 Ubuntu 3ubuntu0.10"
        extrainfo: "Ubuntu Linux; protocol 2.0"   or   "(Ubuntu)"
    """
    haystack = " ".join(t for t in texts if t).lower()
    if not haystack:
        return None
    for marker, distro in DISTRO_MARKERS.items():
        # \b so "debug" doesn't match "deb" and "ubuntu-ish" still matches.
        if re.search(rf"\b{re.escape(marker)}", haystack):
            return distro
    if _EL_RELEASE.search(haystack):
        return "rhel"
    return None


def _suffix_direction(token: Token) -> int | None:
    """-1 if the token marks a pre-release, +1 for post-release, None if unknown."""
    if isinstance(token, int):
        return None
    if token in PRE_RELEASE:
        return -1
    if token in POST_RELEASE:
        return 1
    return None


def compare(a: str, b: str) -> int | None:
    """Compare two versions. Returns -1 (a<b), 0 (equal), 1 (a>b), or None.

    None means the formats can't be compared reliably: an unknown alphabetic
    suffix, two different pre-release labels, or a letter in one position where
    the other has a number.
    """
    ta, tb = tokenize(a), tokenize(b)
    if not ta or not tb:
        return None

    # Walk the tokens in lockstep. strict=False stops zip at the shorter one;
    # the leftover tail is handled below.
    for x, y in zip(ta, tb, strict=False):
        if isinstance(x, int) and isinstance(y, int):
            if x != y:
                return -1 if x < y else 1
        elif isinstance(x, str) and isinstance(y, str):
            if x != y:
                dx, dy = _suffix_direction(x), _suffix_direction(y)
                # "rc" vs "beta": both pre-release, but which came first? No way
                # to know in general, so give up rather than invent an order.
                if dx is None or dy is None or dx == dy:
                    return None
                return -1 if dx < dy else 1
        else:
            # Letter against number at the same position, e.g. "1.a" vs "1.2".
            return None

    # Same length and every token equal.
    if len(ta) == len(tb):
        return 0

    # One version is a prefix of the other. What the longer one ADDS decides.
    longer, sign = (ta, 1) if len(ta) > len(tb) else (tb, -1)
    rest = longer[min(len(ta), len(tb)):]
    first = rest[0]
    if isinstance(first, int):
        # "2.4" vs "2.4.0"  -> equal (trailing zeros add nothing)
        # "2.4" vs "2.4.1"  -> the longer one is greater
        if all(isinstance(t, int) and t == 0 for t in rest):
            return 0
        return sign
    # The longer one adds a letter suffix: "8.9" vs "8.9p1" (post -> greater),
    # "1.0" vs "1.0rc1" (pre -> lesser).
    direction = _suffix_direction(first)
    if direction is None:
        return None
    return sign * direction


def in_range(
    version: str,
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> bool | None:
    """Is `version` inside the bounds? Returns True, False, or None (unclear).

    NVD gives bounds as up to four optional fields, matching the four ways to
    write an interval endpoint. A missing bound means unbounded on that side.

    Note the precedence at the end: a definite False beats an unclear None.
    If we know the version is below the start bound, it doesn't matter that the
    end bound was unparseable -- the rule still doesn't apply. Resolving what we
    can before giving up keeps POSSIBLE matches rarer and more meaningful.
    """
    checks: list[bool | None] = []
    if start_including is not None:
        c = compare(version, start_including)
        checks.append(None if c is None else c >= 0)
    if start_excluding is not None:
        c = compare(version, start_excluding)
        checks.append(None if c is None else c > 0)
    if end_including is not None:
        c = compare(version, end_including)
        checks.append(None if c is None else c <= 0)
    if end_excluding is not None:
        c = compare(version, end_excluding)
        checks.append(None if c is None else c < 0)

    if any(result is False for result in checks):
        return False
    if any(result is None for result in checks):
        return None
    return True


def describe_range(
    start_including: str | None = None,
    start_excluding: str | None = None,
    end_including: str | None = None,
    end_excluding: str | None = None,
) -> str:
    """Render bounds in interval notation: '[8.5, 9.8)' or '(-inf, 2.4.52]'.

    Square bracket = inclusive, parenthesis = exclusive. This string ends up in
    the match reason the user reads, so it has to be unambiguous about whether
    the boundary version itself is affected.
    """
    left = f"[{start_including}" if start_including else (
        f"({start_excluding}" if start_excluding else "(-inf"
    )
    right = f"{end_including}]" if end_including else (
        f"{end_excluding})" if end_excluding else "+inf)"
    )
    return f"{left}, {right}"
