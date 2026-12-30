"""SAGE command-line interface.

The project stays a CLI until the pipeline is solid. A frontend added earlier
would have been shaped by what is convenient to render rather than by what is
correct -- and then rewritten anyway.

    sage profiles                               list scan profiles
    sage parse FILE [--json]                    parse saved Nmap XML
    sage scan TARGET [--profile P] [--json]     run an in-scope scan
    sage kev-update                             download KEV into the database
    sage kev-check CVE-ID                       is this CVE known exploited?
    sage nvd-sync --from-scan FILE              fetch CVEs for products in a scan
    sage nvd-sync --product VENDOR:PRODUCT      fetch CVEs for one product
    sage db-status                              what the local database holds
    sage analyze FILE [--save] [--explain] [--json]   full pipeline on saved Nmap XML
    sage history [--limit N]                    list saved scans
    sage diff [OLD NEW]                         what changed between two scans
    sage learn FILE [--limit N]                 predict-then-reveal practice

--json emits the complete finding schema. That is what makes a future web
frontend a consumer of this tool rather than a rewrite of it.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .analysis import analyze_scan, summarize
from .cpe import resolve_identities
from .db import DEFAULT_DB_PATH, VulnStore
from .kev import DEFAULT_KEV_PATH, KEVCatalog, download_kev
from .models import FindingAnalysis, ScanResult
from .nvd import NVDClient, NVDError, sync_product
from .parser import NmapParseError, parse_nmap_xml_file
from .scanner import PROFILES, ScanError, TargetNotAllowedError, run_scan

# Every explanation attempt is appended here. This file is the project's
# hallucination dataset.
DEFAULT_METRICS_PATH = Path("data/explanation_metrics.jsonl")

# ---------------------------------------------------------------- printing

def _print_scan(result: ScanResult) -> None:
    for host in result.hosts:
        names = f" ({', '.join(host.hostnames)})" if host.hostnames else ""
        print(f"\nHost {host.address}{names} is {host.status}")
        if host.os_matches:
            best = max(host.os_matches, key=lambda m: m.accuracy)
            print(f"  OS guess: {best.name} ({best.accuracy}% accuracy)")
        if not host.open_findings:
            print("  No open ports found.")
        for f in host.open_findings:
            svc = f.service
            label = " ".join(p for p in (svc.product, svc.version) if p) if svc else ""
            name = svc.name if svc and svc.name else "unknown"
            note = "  [guessed from port number only]" if svc and svc.is_port_table_guess else ""
            print(f"  {f'{f.port}/{f.protocol}':<10} {name:<12} {label}{note}")


def _emit_scan(result: ScanResult, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.to_dict(), indent=2))
    else:
        _print_scan(result)


def _print_analysis(a: FindingAnalysis, explanation=None) -> None:
    """One finding, laid out so the confidence tier and the fired rules are
    impossible to miss. Those are what make this tool different, so they are
    not buried."""
    f = a.finding
    svc = f.service
    name = svc.name if svc and svc.name else "unknown"
    print(f"\n{f.port}/{f.protocol}  {name}  ->  {a.risk.level.value.upper()}")

    if a.identity:
        distro = f" [{a.identity.distro} package]" if a.identity.distro else ""
        print(f"  Identity: {a.identity.vendor}:{a.identity.product} "
              f"{a.identity.version or '(version unknown)'}{distro}")

    for m in a.matches[:5]:
        score = f"CVSS {m.cvss.score}" if m.cvss else "no CVSS"
        kev = "  KEV" if m.in_kev else ""
        print(f"  {m.cve_id:<16} {m.tier.value:<10} {score}{kev}")
        print(f"    {m.reason}")
    if len(a.matches) > 5:
        print(f"  ... and {len(a.matches) - 5} more")

    for rule in a.risk.fired_rules:
        print(f"  [{rule.rule_id}] {rule.explanation}")
    for note in a.notes:
        print(f"  note: {note}")

    if explanation is not None:
        # The source is always shown. A user must be able to tell a model's
        # prose from our deterministic template.
        tag = "AI explanation" if explanation.source == "llm" else "Explanation (fallback)"
        print(f"  --- {tag} ---")
        print(f"  {explanation.summary}")
        print(f"  Why it matters: {explanation.why_it_matters}")
        print(f"  Confidence: {explanation.confidence_note}")
        print(f"  Risk: {explanation.risk_explanation}")
        for step in explanation.remediation:
            print(f"   - {step}")


# ---------------------------------------------------------------- commands

def cmd_analyze(args) -> int:
    result = parse_nmap_xml_file(args.file)
    with VulnStore(args.db) as store:
        analyses = analyze_scan(result, store)

    explanations: list = [None] * len(analyses)
    if args.explain:
        # Imported lazily: the LLM layer is an optional dependency, and the
        # rest of this command must work without it installed.
        from .llm import LLMUnavailableError, explain, provider_from_env
        try:
            provider = provider_from_env()
            # The call is inside the guard too, not just construction.
            # AnthropicProvider fails fast in __init__ (no key), but
            # OllamaProvider builds fine and only discovers a stopped server
            # on the first request. Both are configuration problems, so both
            # get one line and exit 1 -- not the fallback template, which is
            # for a model that answered badly, and not a traceback.
            explanations = [explain(a, provider, metrics_path=DEFAULT_METRICS_PATH)
                            for a in analyses]
        except LLMUnavailableError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    if args.save:
        with VulnStore(args.db) as store:
            scan_id = store.save_scan(result, analyses)
        print(f"Saved as scan {scan_id}.", file=sys.stderr)

    if args.json:
        out = [{"analysis": a.to_dict(),
                "explanation": asdict(e) if e is not None else None}
               for a, e in zip(analyses, explanations, strict=True)]
        print(json.dumps(out, indent=2))
        return 0

    if not analyses:
        print("No open ports to analyze.")
        return 0

    for s in summarize(analyses):
        counts = ", ".join(f"{k}={v}" for k, v in s.counts.items() if v)
        print(f"Host {s.address}: {s.open_ports} open, highest risk "
              f"{s.highest_risk.value.upper()} ({counts})")
    for a, e in zip(analyses, explanations, strict=True):
        _print_analysis(a, e)
    return 0


def cmd_history(args) -> int:
    with VulnStore(args.db) as store:
        records = store.scans(limit=args.limit)

    if not records:
        print("No saved scans yet. Run: sage analyze FILE --save")
        return 0

    print(f"{'ID':>4}  {'TARGET':<16} {'FINDINGS':>8}  SAVED")
    for r in records:
        print(f"{r.id:>4}  {r.target or '-':<16} {r.finding_count:>8}  {r.saved_at}")
    return 0


def cmd_diff(args) -> int:
    from .history import ScanNotFoundError, diff_scans, latest_two

    with VulnStore(args.db) as store:
        if args.old is None or args.new is None:
            # Default to "what changed since last time", the question a
            # defender actually asks.
            pair = latest_two(store)
            if pair is None:
                print("Need at least two saved scans to compare.", file=sys.stderr)
                return 1
            old_id, new_id = pair
        else:
            old_id, new_id = args.old, args.new

        try:
            d = diff_scans(store, old_id, new_id)
        except ScanNotFoundError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1

    # Both ids in the header: a diff run backwards reports opens as closes,
    # and the reader should be able to tell which direction this is.
    print(f"Comparing scan {d.old.id} ({d.old.saved_at}) -> scan {d.new.id} "
          f"({d.new.saved_at})\n")

    if d.is_empty:
        print("No changes.")
        return 0

    if d.opened:
        print("NEWLY EXPOSED")
        for f in d.opened:
            kev = f"  [{f.kev_count} actively exploited]" if f.kev_count else ""
            print(f"  + {f.host}  {f.label}  -> {f.risk_level.upper()}{kev}")
        print()

    if d.closed:
        print("NO LONGER EXPOSED")
        for f in d.closed:
            print(f"  - {f.host}  {f.label}")
        print()

    if d.changed:
        print("CHANGED")
        for c in d.changed:
            print(f"  ~ {c.after.host}  {c.after.port}/{c.after.protocol}  "
                  f"{c.description}")
        print()

    # Surfaced separately because it is the part that needs acting on today.
    if d.risk_increases:
        print(f"{len(d.risk_increases)} finding(s) got worse since the baseline.")
    return 0


def cmd_learn(args) -> int:
    """Interactive practice. Imported lazily so `sage --help` stays fast and
    the learning mode's imports never affect other commands."""
    from .learn import run_session

    result = parse_nmap_xml_file(args.file)
    with VulnStore(args.db) as store:
        analyses = analyze_scan(result, store)

    if not analyses:
        print("No open ports to practice on.")
        return 0

    run_session(analyses, limit=args.limit)
    return 0


def cmd_nvd_sync(args) -> int:
    """Fetch CVEs for specific products, or for everything a scan identified.

    --from-scan is the one you will use most: it reads a saved scan, resolves
    each service to a vendor:product, and syncs exactly those. No reason to
    mirror CVEs for software you do not run.
    """
    targets: set[tuple[str, str, str]] = set()

    if args.product:
        vendor, _, product = args.product.partition(":")
        if not vendor or not product:
            print("error: --product must look like vendor:product", file=sys.stderr)
            return 1
        targets.add(("a", vendor.lower(), product.lower()))

    if args.from_scan:
        for host in parse_nmap_xml_file(args.from_scan).hosts:
            for f in host.open_findings:
                for ident in resolve_identities(f.service):
                    targets.add((ident.part, ident.vendor, ident.product))

    if not targets:
        print("Nothing to sync: no identifiable products.", file=sys.stderr)
        return 1

    client = NVDClient()
    if not client.api_key:
        print("warning: NVD_API_KEY not set; requests will be slow (6s apart).",
              file=sys.stderr)

    with VulnStore(args.db) as store:
        for part, vendor, product in sorted(targets):
            count = sync_product(store, client, vendor, product, part=part)
            print(f"{vendor}:{product}: {count} CVEs stored")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sage",
        description="SAGE: Security Analysis with Grounded Explanations",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="path to local database")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("profiles", help="list scan profiles")

    p = sub.add_parser("parse", help="parse a saved Nmap XML file")
    p.add_argument("file")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("scan", help="run a scan against an in-scope target")
    p.add_argument("target")
    p.add_argument("--profile", default="quick", choices=sorted(PROFILES))
    p.add_argument("--json", action="store_true")

    sub.add_parser("kev-update", help="download CISA KEV and load it into the database")

    p = sub.add_parser("kev-check", help="check whether a CVE is known exploited")
    p.add_argument("cve_id")

    p = sub.add_parser("nvd-sync", help="fetch CVEs from NVD into the local database")
    p.add_argument("--product", help="vendor:product, e.g. openbsd:openssh")
    p.add_argument("--from-scan", help="sync every product identified in this Nmap XML")

    sub.add_parser("db-status", help="show what the local database contains")

    p = sub.add_parser("learn", help="predict-then-reveal practice on a saved scan")
    p.add_argument("file")
    p.add_argument("--limit", type=int, default=None,
                   help="practise on at most N findings (a real scan can have many)")

    p = sub.add_parser("analyze", help="run the full pipeline on saved Nmap XML")
    p.add_argument("file")
    p.add_argument("--save", action="store_true",
                   help="record this scan in the local history for later diffing")
    p.add_argument("--explain", action="store_true",
                   help="add AI explanations (requires: pip install -e '.[llm]')")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("history", help="list saved scans")
    p.add_argument("--limit", type=int, default=20)

    p = sub.add_parser("diff", help="show what changed between two saved scans")
    p.add_argument("old", nargs="?", type=int, default=None)
    p.add_argument("new", nargs="?", type=int, default=None)

    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s",
                        stream=sys.stderr)

    # Every expected failure is caught here and turned into a one-line message
    # plus exit code 1. A stack trace is a bug report; this is a user error.
    try:
        if args.command == "profiles":
            for prof in PROFILES.values():
                raw = " (needs raw sockets)" if prof.needs_raw_sockets else ""
                print(f"{prof.id:<8} {prof.description}{raw}")

        elif args.command == "parse":
            _emit_scan(parse_nmap_xml_file(args.file), args.json)

        elif args.command == "scan":
            _emit_scan(run_scan(args.profile, args.target), args.json)

        elif args.command == "kev-update":
            path = download_kev()
            with VulnStore(args.db) as store:
                n = store.load_kev(KEVCatalog.from_file(path))
            print(f"KEV catalog saved to {path} and loaded into {args.db} ({n} entries)")

        elif args.command == "kev-check":
            entry = KEVCatalog.from_file(DEFAULT_KEV_PATH).get(args.cve_id)
            if entry is None:
                print(f"{args.cve_id.upper()} is not in the KEV catalog.")
            else:
                print(f"{entry.cve_id}: KNOWN EXPLOITED -- {entry.name}")
                print(f"  Added: {entry.date_added}  Ransomware use: {entry.ransomware_use}")
                print(f"  Required action: {entry.required_action}")

        elif args.command == "nvd-sync":
            return cmd_nvd_sync(args)

        elif args.command == "db-status":
            with VulnStore(args.db) as store:
                for table, n in store.counts().items():
                    print(f"{table:<10} {n}")
                print(f"kev loaded: {store.get_meta('kev_loaded_at') or 'never'}")

        elif args.command == "analyze":
            return cmd_analyze(args)

        elif args.command == "learn":
            return cmd_learn(args)

        elif args.command == "history":
            return cmd_history(args)

        elif args.command == "diff":
            return cmd_diff(args)

    except BrokenPipeError:
        # The reader closed the pipe before we finished writing, e.g.
        #     sage analyze scan.xml --json | head -40
        # head exits after 40 lines, the kernel sends SIGPIPE, and our next
        # write raises. This is normal shell usage, not an error.
        #
        # Redirecting stdout to /dev/null is required, not optional: Python
        # flushes stdout during interpreter shutdown, and that flush would
        # raise a SECOND BrokenPipeError which prints
        # "Exception ignored in: <_io.TextIOWrapper name='<stdout>'...>"
        # after we have already returned cleanly.
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        # 128 + SIGPIPE(13), the shell convention for dying to a signal.
        # grep, jq and nmap all exit this way under the same conditions.
        return 141

    except (TargetNotAllowedError, ScanError, NmapParseError, NVDError,
            FileNotFoundError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
