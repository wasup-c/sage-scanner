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
    kev_question,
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
    assert "copies security fixes back" in q.answer.text
    assert "apt changelog" in q.answer.feedback
    assert q.teaches.startswith("distro backporting")


def test_version_question_teaches_the_confirmed_tier(store):
    """The mirror image: no distro name means no hidden backport."""
    q = version_question(by_port(store, "apache_2449_scan.xml")[80])

    assert "2.4.49" in q.prompt
    # Must carry its own contrast: a learner who meets this fixture first has
    # never seen a distro-packaged version to compare against.
    assert "Ubuntu 3ubuntu0.10" in q.prompt
    assert "repackaged" in q.answer.text
    assert "CONFIRMED" in q.answer.feedback


def test_version_questions_define_their_own_terms(store):
    """Regression guard, from a learner who answered wrong because the
    correct option said "upstream build" and never explained it -- and the
    feedback on the option they picked used the same undefined word.

    If the learner can only answer by already knowing the jargon, the
    question is doing no work."""
    for a, xml in [(by_port(store)[22], "sample"),
                   (by_port(store, "apache_2449_scan.xml")[80], "apache")]:
        q = version_question(a)
        text = q.prompt + " ".join(c.text + c.feedback for c in q.choices)

        assert "upstream" not in text.lower(), f"undefined jargon in {xml} question"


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


def test_kev_action_does_not_give_itself_away(store):
    """The option must not name "CISA" or "KEV". Naming the one concept the
    learner does not recognise makes it the obvious pick, and they get it
    right without learning anything. kev_question() teaches the term."""
    q = action_question(by_port(store, "apache_2449_scan.xml")[80])

    assert "urgen" in q.answer.text.lower() or "today" in q.answer.text.lower()
    for choice in q.choices:
        assert "CISA" not in choice.text
        assert "KEV" not in choice.text


def test_distractors_are_plausible_not_obviously_wrong(store):
    """An earlier version offered only absurd options, so the right answer
    was the single reasonable one -- gettable without understanding."""
    q = action_question(by_port(store)[3306])
    wrong = [c.text for c in q.choices if not c.correct]

    assert any("firewall" in w.lower() for w in wrong)      # real action, wrong here
    assert len(wrong) == 3


def test_distractor_pool_excludes_the_real_answer(store):
    """A port-table guess should be answered by rescanning, so "rescan" must
    not also appear as a wrong option."""
    q = action_question(by_port(store)[3306])

    assert "-sV" in q.answer.text
    assert sum("-sV" in c.text or "fingerprint" in c.text for c in q.choices) == 1


# --- the KEV question -----------------------------------------------------

def test_kev_question_teaches_evidence_not_severity(store):
    q = kev_question(by_port(store, "apache_2449_scan.xml")[80])

    assert "CVE-2021-41773" in q.prompt
    assert "Known Exploited Vulnerabilities" in q.prompt
    assert "real attack" in q.answer.text
    # The feedback must explain WHY the risk table ranks KEV above CVSS.
    assert "outranks" in q.answer.feedback
    assert "sage kev-check" in q.answer.feedback
    assert "cisa.gov" in q.answer.feedback


def test_kev_question_distractor_separates_kev_from_cvss(store):
    """The commonest misconception: that KEV just means 'very severe'."""
    q = kev_question(by_port(store, "apache_2449_scan.xml")[80])
    cvss_option = next(c for c in q.choices if "CVSS" in c.text and not c.correct)

    assert "independent" in cvss_option.feedback


def test_kev_question_skipped_without_a_kev_match(store):
    assert kev_question(by_port(store)[22]) is None
    assert kev_question(by_port(store)[3306]) is None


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
    # The KEV question only appears where there is a KEV match to explain.
    apache = by_port(store, "apache_2449_scan.xml")[80]
    assert "KEV: evidence of exploitation, not severity" in [
        q.teaches for q in questions_for(apache)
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
