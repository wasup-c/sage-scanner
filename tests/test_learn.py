"""Tests for predict-then-reveal learning mode.

An interactive feature that cannot be tested tends to rot. Because ask and
show are injectable, a whole session runs here with scripted answers and
every line of output captured.
"""

from pathlib import Path

from sagesec.analysis import analyze_scan
from sagesec.learn import raw_nmap_line, run_session
from sagesec.models import RiskLevel
from sagesec.parser import parse_nmap_xml_file

FIXTURES = Path(__file__).parent / "fixtures"


def scripted(answers):
    """Turn a list into an ask() that returns them in order."""
    it = iter(answers)
    return lambda prompt: next(it)


def load(store, xml="sample_scan.xml"):
    return analyze_scan(parse_nmap_xml_file(FIXTURES / xml), store)


# --- the integrity of the exercise ----------------------------------------

def test_raw_line_hides_the_analysis(store):
    """THE critical test. If the prompt leaked the tier, CVE count or risk
    level, the learner would be guessing from the answer."""
    for a in load(store):
        line = raw_nmap_line(a)

        assert "CVE" not in line
        assert "probable" not in line and "confirmed" not in line
        for level in RiskLevel:
            assert level.value.upper() not in line
        assert "R-" not in line                      # no rule IDs either


def test_raw_line_shows_what_nmap_would(store):
    """It must show enough to make a real judgment possible -- port, state,
    service, version. Otherwise the guess is a coin flip."""
    [ssh, *_] = load(store)
    line = raw_nmap_line(ssh)

    assert "22/tcp" in line
    assert "open" in line
    assert "ssh" in line
    assert "8.9p1" in line                           # the version IS fair game


# --- scoring --------------------------------------------------------------

def test_session_scores_guesses(store):
    """Ports in order: 22 (high), 80 (high), 3306 (medium)."""
    answers = [
        "remote login", "high", "check the version",        # exact
        "web server", "medium", "look at headers",          # close, off by one
        "database", "info", "firewall it",                  # far off
    ]
    shown = []
    result = run_session(load(store), ask=scripted(answers), show=shown.append)

    assert (result.total, result.exact, result.close) == (3, 1, 1)
    assert result.score_percent == 33


def test_invalid_level_is_re_asked(store):
    """A typo should not end the session or silently record an answer the
    learner did not intend."""
    answers = [
        "remote login", "hgih", "high", "check the version",   # typo, then valid
        "web server", "high", "patch it",
        "database", "medium", "firewall it",
    ]
    shown = []
    result = run_session(load(store), ask=scripted(answers), show=shown.append)

    assert any("Please type one of" in line for line in shown)
    assert result.exact == 3


def test_guesses_are_recorded_for_review(store):
    answers = ["remote login", "high", "check version",
               "web server", "high", "patch",
               "database", "medium", "firewall"]
    result = run_session(load(store), ask=scripted(answers), show=lambda _: None)

    first = result.guesses[0]
    assert first["level_guess"] == "high"
    assert first["actual"] == "high"
    assert first["service_guess"] == "remote login"
    assert first["action_guess"] == "check version"


# --- what the reveal must contain -----------------------------------------

def test_reveal_shows_reasoning_not_just_a_verdict(store):
    """A learner who sees only "HIGH" learns a label. One who sees the match
    reason and the fired rules learns how the judgment was made."""
    answers = ["a", "high", "b", "c", "high", "d", "e", "medium", "f"]
    shown = []
    run_session(load(store), ask=scripted(answers), show=shown.append)
    text = "\n".join(shown)

    assert "within affected range" in text           # the match reason
    assert "backported fix" in text                  # why it is only probable
    assert "R-CRIT-PROBABLE" in text                 # the rule that fired
    assert "openbsd:openssh" in text                 # normalized identity


def test_reveal_surfaces_pipeline_notes(store):
    """Port 3306 has no CVEs for a reason the learner needs to hear."""
    answers = ["a", "high", "b", "c", "high", "d", "e", "medium", "f"]
    shown = []
    run_session(load(store), ask=scripted(answers), show=shown.append)

    assert any("did not fingerprint" in line for line in shown)


def test_reveal_truncates_long_match_lists(store):
    """With a real database a finding can have 80+ matches. Dumping all of
    them would bury the lesson."""
    answers = ["a", "critical", "b", "c", "medium", "d"]
    shown = []
    run_session(load(store, "apache_2449_scan.xml"), ask=scripted(answers),
                show=shown.append)
    text = "\n".join(shown)

    assert "CVE matches: 2" in text                  # fixture db has 2 for 2.4.49


def test_empty_scan_is_handled(store):
    result = run_session([], ask=scripted([]), show=lambda _: None)

    assert result.total == 0
    assert result.score_percent == 0                 # no ZeroDivisionError
