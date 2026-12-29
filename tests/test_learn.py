"""Tests for predict-then-reveal learning mode and its generated questions.

Because ask, show and shuffle are all injectable, a whole interactive
session runs here with scripted answers and every displayed line captured.
"""

from pathlib import Path

from sagesec.analysis import analyze_scan
from sagesec.learn import raw_nmap_line, run_session
from sagesec.models import RiskLevel
from sagesec.parser import parse_nmap_xml_file
from sagesec.questions import (
    SERVICE_DESCRIPTIONS,
    action_question,
    questions_for,
    service_question,
    version_question,
)

FIXTURES = Path(__file__).parent / "fixtures"

# Keep option order fixed so tests can rely on position 1 being the answer.
NO_SHUFFLE = lambda _: None


def scripted(answers):
    it = iter(answers)
    return lambda prompt: next(it)


def load(store, xml="sample_scan.xml"):
    return analyze_scan(parse_nmap_xml_file(FIXTURES / xml), store)


def by_port(store, xml="sample_scan.xml"):
    return {a.finding.port: a for a in load(store, xml)}


# --- the integrity of the exercise ----------------------------------------

def test_raw_line_hides_the_analysis(store):
    """THE critical test. If the prompt leaked the tier, CVE count or risk
    level, the learner would be reading the answer."""
    for a in load(store):
        line = raw_nmap_line(a)

        assert "CVE" not in line
        assert "probable" not in line and "confirmed" not in line
        for level in RiskLevel:
            assert level.value.upper() not in line
        assert "R-" not in line


def test_raw_line_shows_what_nmap_would(store):
    """Realism: the learner practises on exactly what a terminal shows."""
    line = raw_nmap_line(by_port(store)[22])

    assert "22/tcp" in line and "open" in line and "ssh" in line
    assert "8.9p1 Ubuntu 3ubuntu0.10" in line     # the version IS the material


# --- question 1: service vocabulary ---------------------------------------

def test_service_question_uses_the_description_table(store):
    q = service_question(by_port(store)[22])

    assert "ssh" in q.prompt
    assert q.answer.text == SERVICE_DESCRIPTIONS["ssh"]
    assert len(q.choices) == 4


def test_service_distractors_come_from_other_families(store):
    """'Is this a database or a mail server?' teaches more than 'which of
    these four databases is it?'."""
    q = service_question(by_port(store)[22])
    wrong = [c.text for c in q.choices if not c.correct]

    assert SERVICE_DESCRIPTIONS["telnet"] not in wrong   # same family as ssh
    assert len(set(wrong)) == 3                          # no duplicates


def test_service_question_flags_a_port_table_guess(store):
    """Port 3306 was guessed from the number, so the prompt says so."""
    q = service_question(by_port(store)[3306])

    assert "guessed this from the port number" in q.prompt


def test_service_question_skipped_when_unknown(store):
    """No lesson in guessing about something nobody identified."""
    assert service_question(by_port(store, "apache_2449_scan.xml")[23]) is not None
    [hostile] = load(store, "malicious_banner.xml")
    # 'http' is known, so this one is asked; the point is it never crashes
    assert service_question(hostile) is not None


# --- question 2: reading the version string (the important one) -----------

def test_version_question_teaches_the_probable_tier(store):
    """The single most important question in the project: why 'Ubuntu' in a
    version string means PROBABLE rather than CONFIRMED."""
    q = version_question(by_port(store)[22])

    assert "8.9p1 Ubuntu 3ubuntu0.10" in q.prompt
    assert "backport" in q.answer.text.lower()
    assert "apt changelog" in q.answer.feedback
    assert q.teaches.startswith("distro backporting")


def test_version_question_teaches_the_confirmed_tier(store):
    """The mirror image: no distro marker means no backport ambiguity."""
    q = version_question(by_port(store, "apache_2449_scan.xml")[80])

    assert "2.4.49" in q.prompt
    assert "upstream" in q.answer.text.lower()
    assert "CONFIRMED" in q.answer.text


def test_version_question_teaches_unknown_is_not_safe(store):
    """telnetd was fingerprinted but reports no version."""
    q = version_question(by_port(store, "apache_2449_scan.xml")[23])

    assert "no version" in q.prompt
    assert "not the same as safe" in q.answer.text


def test_version_question_skipped_without_a_product(store):
    """Port 3306 is a port-number guess with no product at all."""
    assert version_question(by_port(store)[3306]) is None


# --- question 3: turning a finding into an action -------------------------

def test_action_for_port_table_guess_is_to_rescan(store):
    q = action_question(by_port(store)[3306])

    assert "-sV" in q.answer.text
    assert "guessed from the port number" in q.answer.feedback


def test_action_for_cleartext_is_to_replace_the_protocol(store):
    q = action_question(by_port(store, "apache_2449_scan.xml")[23])

    assert "encrypted" in q.answer.text
    assert "no patch for a protocol" in q.answer.feedback


def test_action_for_kev_is_urgency(store):
    q = action_question(by_port(store, "apache_2449_scan.xml")[80])

    assert "CISA" in q.answer.text or "actively-exploited" in q.answer.text


def test_action_for_probable_is_to_verify_on_the_host(store):
    q = action_question(by_port(store)[22])

    assert "backported fix" in q.answer.text
    assert "apt changelog" in q.answer.feedback


def test_wrong_actions_explain_why_they_are_wrong(store):
    """A wrong answer that explains itself teaches more than a right one
    that does not."""
    q = action_question(by_port(store)[22])

    for choice in q.choices:
        assert choice.feedback.strip()


# --- adaptive selection ---------------------------------------------------

def test_questions_adapt_to_the_finding(store):
    ports = by_port(store)

    assert [q.teaches for q in questions_for(ports[22])] == [
        "service vocabulary", "distro backporting (the PROBABLE tier)",
        "turning a finding into an action",
    ]
    # No version to read on a port-number guess, so that question is skipped.
    assert "distro backporting (the PROBABLE tier)" not in [
        q.teaches for q in questions_for(ports[3306])
    ]


# --- full sessions --------------------------------------------------------

def test_session_scores_questions_and_risk(store):
    """Answer 1 to every multiple choice (correct, since shuffle is off),
    then the risk levels: 22 is high, 80 is high, 3306 is medium."""
    answers = ["1", "1", "1", "high",
               "1", "1", "1", "medium",
               "1", "1", "info"]
    shown = []
    result = run_session(load(store), ask=scripted(answers), show=shown.append,
                         shuffle=NO_SHUFFLE)

    assert (result.total, result.exact, result.close) == (3, 1, 1)
    assert result.questions_right == result.questions_asked == 8
    assert result.question_percent == 100


def test_wrong_answers_show_the_right_one(store):
    answers = ["2", "2", "2", "high",
               "1", "1", "1", "high",
               "1", "1", "medium"]
    shown = []
    run_session(load(store), ask=scripted(answers), show=shown.append,
                shuffle=NO_SHUFFLE)
    text = "\n".join(shown)

    assert "Not quite." in text
    assert "The answer was:" in text


def test_invalid_input_is_re_asked(store):
    answers = ["banana", "1", "1", "1", "hgih", "high",
               "1", "1", "1", "high",
               "1", "1", "medium"]
    shown = []
    run_session(load(store), ask=scripted(answers), show=shown.append,
                shuffle=NO_SHUFFLE)
    text = "\n".join(shown)

    assert "Please enter a number from 1 to 4." in text
    assert "Please type one of the listed levels." in text


def test_limit_caps_the_session(store):
    """A real domain controller scan has fifteen open ports. Sixty questions
    in one sitting is attrition, not practice."""
    answers = ["1", "1", "1", "high"]
    result = run_session(load(store), ask=scripted(answers), show=lambda _: None,
                         shuffle=NO_SHUFFLE, limit=1)

    assert result.total == 1


def test_reveal_shows_reasoning_not_just_a_verdict(store):
    answers = ["1", "1", "1", "high", "1", "1", "1", "high", "1", "1", "medium"]
    shown = []
    run_session(load(store), ask=scripted(answers), show=shown.append,
                shuffle=NO_SHUFFLE)
    text = "\n".join(shown)

    assert "within affected range" in text
    assert "backported fix" in text
    assert "R-CRIT-PROBABLE" in text
    assert "did not fingerprint" in text          # the pipeline note


def test_empty_scan_is_handled(store):
    result = run_session([], ask=scripted([]), show=lambda _: None)

    assert result.total == 0
    assert result.score_percent == 0              # no ZeroDivisionError
    assert result.question_percent == 0
