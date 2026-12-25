"""Tests for version comparison.

These read like a specification on purpose: each case documents a real-world
version string the matcher will meet. When you hit a format in your lab that
breaks, add it here FIRST, watch it fail, then fix versions.py.
"""

import pytest

from sagesec.versions import compare, describe_range, detect_distro, in_range, split_upstream


@pytest.mark.parametrize("a,b,expected", [
    ("2.4.52", "2.4.52", 0),
    ("2.4.52", "2.4.53", -1),
    ("2.4.10", "2.4.9", 1),          # numeric, not alphabetical: 10 > 9
    ("8.9p1", "9.8", -1),
    ("8.9p1", "8.9", 1),             # p1 is a post-release patch level
    ("8.9p1", "8.9p2", -1),
    ("1.0rc1", "1.0", -1),           # rc is a pre-release
    ("2.4", "2.4.0", 0),             # trailing zeros add nothing
    ("2.4", "2.4.1", -1),
])
def test_compare(a, b, expected):
    assert compare(a, b) == expected


@pytest.mark.parametrize("a,b", [
    ("1.0rc1", "1.0beta2"),          # two different pre-release labels
    ("1.0x", "1.0"),                 # unknown suffix
    ("1.a", "1.2"),                  # letter vs number in the same position
    ("", "1.0"),
])
def test_compare_returns_none_when_unclear(a, b):
    """The design decision that makes POSSIBLE a real tier: we would rather
    say 'cannot tell' than invent an ordering."""
    assert compare(a, b) is None


def test_compare_is_symmetric():
    """If a < b then b > a. A comparator that fails this would make range
    checks depend on argument order."""
    for a, b in [("8.9p1", "9.8"), ("2.4", "2.4.1"), ("1.0rc1", "1.0")]:
        assert compare(a, b) == -compare(b, a)


def test_in_range_openssh_regresshion_window():
    # CVE-2024-6387 affects OpenSSH [8.5, 9.8)
    assert in_range("8.9p1", start_including="8.5", end_excluding="9.8") is True
    assert in_range("9.8p1", start_including="8.5", end_excluding="9.8") is False
    assert in_range("8.4p1", start_including="8.5", end_excluding="9.8") is False


def test_in_range_open_ended():
    # "everything before 9.3p2 is affected" — no start bound at all
    assert in_range("8.9p1", end_excluding="9.3p2") is True
    assert in_range("9.4", end_excluding="9.3p2") is False


def test_in_range_definite_false_wins_over_unclear():
    """Below the start bound for certain, even though the end bound is
    unparseable. Resolving what we can keeps POSSIBLE matches rare."""
    assert in_range("1.0", start_including="2.0", end_excluding="2.0weird") is False


def test_in_range_unclear_when_nothing_is_decidable():
    assert in_range("1.0weird", end_excluding="1.0") is None


def test_split_upstream():
    assert split_upstream("8.9p1 Ubuntu 3ubuntu0.10") == "8.9p1"
    assert split_upstream("2.4.52") == "2.4.52"
    assert split_upstream(None) is None
    assert split_upstream("unknown") is None      # no digits = not a version


@pytest.mark.parametrize("texts,expected", [
    (("8.9p1 Ubuntu 3ubuntu0.10", "Ubuntu Linux; protocol 2.0"), "ubuntu"),
    (("2.4.52", "(Ubuntu)"), "ubuntu"),
    (("7.9p1 Debian 10+deb10u2",), "debian"),
    (("2.4.37", "(Red Hat Enterprise Linux)"), "rhel"),
    (("1.14.1", "el8"), "rhel"),
    (("2.4.49", "(Unix)"), None),                 # upstream build, no distro
    ((None,), None),
])
def test_detect_distro(texts, expected):
    """detect_distro is what separates CONFIRMED from PROBABLE, so each of
    these is really a tier assertion in disguise."""
    assert detect_distro(*texts) == expected


def test_describe_range():
    assert describe_range(start_including="8.5", end_excluding="9.8") == "[8.5, 9.8)"
    assert describe_range(end_including="2.4.52") == "(-inf, 2.4.52]"
    assert describe_range() == "(-inf, +inf)"
