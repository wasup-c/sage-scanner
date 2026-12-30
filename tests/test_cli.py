"""CLI tests.

main() takes argv as a parameter rather than reading sys.argv, which is what
makes it testable without spawning a subprocess. capsys is a built-in pytest
fixture that captures stdout and stderr.
"""

import json
import os
import sys
from pathlib import Path

from sagesec.cli import main
from sagesec.db import VulnStore
from sagesec.kev import KEVCatalog
from sagesec.nvd import ingest_response

FIXTURES = Path(__file__).parent / "fixtures"


def seeded_db(tmp_path):
    """A real on-disk database in pytest's temp dir, so --db can point at it.

    tmp_path is per-test and cleaned up automatically; nothing touches
    data/sage.db.
    """
    path = tmp_path / "test.db"
    with VulnStore(path) as s:
        ingest_response(s, json.loads((FIXTURES / "nvd_sample.json").read_text()))
        s.load_kev(KEVCatalog.from_file(FIXTURES / "kev_sample.json"))
    return str(path)


def test_analyze_text_output(tmp_path, capsys):
    rc = main(["--db", seeded_db(tmp_path), "analyze",
               str(FIXTURES / "apache_2449_scan.xml")])
    out = capsys.readouterr().out

    assert rc == 0
    assert "CRITICAL" in out
    assert "R-KEV" in out
    assert "CVE-2021-41773" in out
    assert "confirmed" in out          # the tier is visible, not buried


def test_analyze_shows_tier_and_reason(tmp_path, capsys):
    main(["--db", seeded_db(tmp_path), "analyze", str(FIXTURES / "sample_scan.xml")])
    out = capsys.readouterr().out

    assert "probable" in out
    assert "backported fix" in out     # the WHY, not just the label
    assert "[ubuntu package]" in out


def test_analyze_json_output(tmp_path, capsys):
    """The envelope is {"analysis": ..., "explanation": ...} whether or not
    --explain was passed. One stable shape beats two: a consumer can always
    read item["analysis"]["risk"]["level"] without checking flags."""
    main(["--db", seeded_db(tmp_path), "analyze",
          str(FIXTURES / "sample_scan.xml"), "--json"])
    data = json.loads(capsys.readouterr().out)

    assert {item["analysis"]["finding"]["port"] for item in data} == {22, 80, 3306}
    assert all(item["explanation"] is None for item in data)   # no --explain

    ssh = next(i for i in data if i["analysis"]["finding"]["port"] == 22)["analysis"]
    assert ssh["risk"]["level"] == "high"
    assert ssh["matches"][0]["tier"] == "probable"
    assert ssh["identity"]["distro"] == "ubuntu"


def test_analyze_explain_without_sdk_fails_cleanly(tmp_path, capsys, monkeypatch):
    """--explain with no provider configured is a config error, not a crash."""
    monkeypatch.setenv("SAGE_LLM_PROVIDER", "nonexistent")
    rc = main(["--db", seeded_db(tmp_path), "analyze",
               str(FIXTURES / "sample_scan.xml"), "--explain"])

    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_analyze_notes_reach_the_user(tmp_path, capsys):
    main(["--db", seeded_db(tmp_path), "analyze", str(FIXTURES / "sample_scan.xml")])
    assert "note:" in capsys.readouterr().out


def test_analyze_save_then_history_and_diff(tmp_path, capsys):
    """The whole Phase C flow through the CLI."""
    db = seeded_db(tmp_path)

    main(["--db", db, "analyze", str(FIXTURES / "sample_scan.xml"), "--save"])
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan_later.xml"), "--save"])
    capsys.readouterr()

    main(["--db", db, "history"])
    out = capsys.readouterr().out
    assert "10.10.10.30" in out
    assert out.count("10.10.10.30") == 2

    # No arguments: default to the two most recent.
    main(["--db", db, "diff"])
    out = capsys.readouterr().out
    assert "NEWLY EXPOSED" in out and "23/tcp telnet" in out
    assert "NO LONGER EXPOSED" in out and "3306/tcp" in out
    assert "CHANGED" in out and "2.4.52 -> 2.4.58" in out
    assert "22/tcp" not in out               # unchanged ports stay quiet


def test_diff_header_names_both_scans(tmp_path, capsys):
    """A diff run backwards reports opens as closes, so the direction has to
    be visible."""
    db = seeded_db(tmp_path)
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan.xml"), "--save"])
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan_later.xml"), "--save"])
    capsys.readouterr()

    main(["--db", db, "diff", "1", "2"])
    assert "scan 1" in capsys.readouterr().out


def test_history_with_nothing_saved(tmp_path, capsys):
    main(["--db", seeded_db(tmp_path), "history"])
    assert "No saved scans yet" in capsys.readouterr().out


def test_diff_needs_two_scans(tmp_path, capsys):
    db = seeded_db(tmp_path)
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan.xml"), "--save"])
    capsys.readouterr()

    assert main(["--db", db, "diff"]) == 1
    assert "at least two saved scans" in capsys.readouterr().err


def test_diff_unknown_scan_fails_cleanly(tmp_path, capsys):
    db = seeded_db(tmp_path)
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan.xml"), "--save"])
    capsys.readouterr()

    assert main(["--db", db, "diff", "1", "99"]) == 1
    assert "no scan with id 99" in capsys.readouterr().err


def test_analyze_without_save_records_nothing(tmp_path, capsys):
    db = seeded_db(tmp_path)
    main(["--db", db, "analyze", str(FIXTURES / "sample_scan.xml")])
    capsys.readouterr()

    main(["--db", db, "history"])
    assert "No saved scans yet" in capsys.readouterr().out


def test_db_status(tmp_path, capsys):
    main(["--db", seeded_db(tmp_path), "db-status"])
    out = capsys.readouterr().out

    assert "cves" in out and "kev" in out


def test_profiles_lists_all(capsys):
    main(["profiles"])
    out = capsys.readouterr().out

    assert "quick" in out and "service" in out and "os" in out
    assert "needs raw sockets" in out


def test_parse_json_is_schema_shaped(capsys):
    main(["parse", str(FIXTURES / "sample_scan.xml"), "--json"])
    data = json.loads(capsys.readouterr().out)

    assert data["schema_version"]
    assert data["hosts"][0]["address"] == "10.10.10.30"


# --- failure paths --------------------------------------------------------

def test_out_of_scope_scan_fails_cleanly(capsys):
    """A user error gets a one-line message and exit 1, not a stack trace."""
    rc = main(["scan", "8.8.8.8"])

    assert rc == 1
    assert "outside the allowed scan scope" in capsys.readouterr().err


def test_missing_file_fails_cleanly(capsys):
    rc = main(["parse", "/nonexistent/scan.xml"])

    assert rc == 1
    assert "error:" in capsys.readouterr().err


def test_broken_pipe_exits_cleanly(tmp_path, monkeypatch):
    """`sage analyze --json | head -40` is normal shell usage, not an error.

    head exits after 40 lines, the kernel sends SIGPIPE, and the next write
    raises BrokenPipeError. Without handling, the user sees a traceback even
    though the command did exactly what was asked.

    141 is 128 + SIGPIPE(13), the shell convention for dying to a signal.
    grep, jq and nmap all exit the same way under the same conditions.
    """
    class ClosedPipe:
        def write(self, *_):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            pass

        def fileno(self):
            # The handler dup2s onto this, so it must be a real descriptor.
            return os.open(os.devnull, os.O_WRONLY)

    monkeypatch.setattr(sys, "stdout", ClosedPipe())
    rc = main(["--db", seeded_db(tmp_path), "analyze",
               str(FIXTURES / "sample_scan.xml"), "--json"])

    assert rc == 141


def test_explain_with_unreachable_provider_fails_cleanly(tmp_path, capsys, monkeypatch):
    """A stopped Ollama server is a config problem, not a model failure.

    It must NOT fall back to the template (which would imply the model
    answered and was rejected) and must NOT raise. One line, exit 1.
    """
    monkeypatch.setenv("SAGE_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("SAGE_OLLAMA_HOST", "http://127.0.0.1:1")   # nothing listens
    rc = main(["--db", seeded_db(tmp_path), "analyze",
               str(FIXTURES / "sample_scan.xml"), "--explain"])

    assert rc == 1
    assert "ollama serve" in capsys.readouterr().err


def test_nvd_sync_rejects_malformed_product(capsys):
    rc = main(["nvd-sync", "--product", "notavalidformat"])

    assert rc == 1
    assert "vendor:product" in capsys.readouterr().err


def test_nvd_sync_with_no_targets_fails(tmp_path, capsys):
    """A scan where nothing resolves should say so rather than silently
    doing nothing."""
    xml = tmp_path / "empty.xml"
    xml.write_text('<?xml version="1.0"?><nmaprun scanner="nmap" version="7.95">'
                   '<host><status state="up"/><address addr="10.10.10.1" addrtype="ipv4"/>'
                   '<ports></ports></host></nmaprun>')
    rc = main(["nvd-sync", "--from-scan", str(xml)])

    assert rc == 1
    assert "no identifiable products" in capsys.readouterr().err
