# Backlog

Ideas worth doing, recorded when noticed rather than when scheduled. Each
entry says what prompted it, so the reasoning survives even if the idea sits
here for months.

Not a roadmap. Nothing here is committed to.

---

## Progressive disclosure for findings with many matches

**Status:** open · **Raised:** 2026-12-28 · **Priority:** medium

### What prompted it

Running `sage analyze` against a real synced database (519 CVEs) instead of
the test fixtures produced 87 matches on a single Apache 2.4.49 port and 40
on an OpenSSH 8.9p1 port. The output is correct, and it is also a wall of
text:

```
  ... and 82 more
  [R-KEV] CVE-2021-41773, CVE-2021-42013, CVE-2024-38474, CVE-2024-38475 are in CISA's ...
  [R-CRIT-CONFIRMED] Confirmed match to critical-severity (CVSS >= 9.0) CVE-2021-44790, CVE-2022-22720, CVE-2022-23943, CVE-2022-31813, CVE-2023-25690 and others.
  [R-HIGH] Confirmed or probable match to high-severity (CVSS 7.0-8.9) CVE-2026-24072, CVE-2026-93546, ...
  [R-MEDIUM] ...
  [R-LOW] ...
```

Five rules fire, each naming five CVE IDs. For the beginner this tool is
built for, that is overwhelming in exactly the way raw Nmap output is
overwhelming -- which defeats the purpose.

Old software accumulates CVEs. A five-year-old Apache build matching 87 of
them is the normal case, not an outlier.

### The underlying tension

The non-overlapping severity bands are working correctly: each CVE is cited
by exactly one rule, so there is no duplication. The problem is volume, not
correctness. Hiding matches would be wrong; presenting all of them flat is
unhelpful.

### Possible directions

Not yet decided. In rough order of effort:

1. **Count-first phrasing in rule explanations.** Lead with the number,
   name a few, summarise the rest:
   `12 confirmed critical-severity matches, including CVE-2021-44790,
   CVE-2022-22720 (and 10 more).`
   Cheap, helps immediately, no new flags.

2. **`--top N` / `--all` flags on `analyze`.** Default to a short view,
   with a full listing on request. The data is already there; this is
   presentation only.

3. **Group matches by severity band in the finding body**, not just in the
   rule explanations, so the CVE list itself is structured rather than a
   flat run of 87 entries.

4. **Collapsible sections in the future dashboard** -- the original phrasing
   of this idea. "Show 10 more" per severity band. Only applies once Phase D
   exists, but the CLI shaping above should inform it.

5. **Prioritisation rather than truncation.** Most of those 87 matches are
   historically interesting but operationally irrelevant. Surfacing "the 4
   actively exploited ones first, everything else on request" is closer to
   how an analyst actually triages.

### Why it is not fixed yet

Only one real data point so far: Apache 2.4.49, a deliberately ancient
build. Unknown what `dc01` (Windows, mostly unidentified services) or a
current Ubuntu box produces. Redesigning presentation around one outlier
risks optimising for the wrong shape.

**Revisit after** running `sage analyze` against three or four real lab
hosts and seeing the actual distribution of match counts.

---

## Nmap flag explainer

**Status:** open · **Raised:** 2026-12-24 · **Priority:** medium

A `sage explain "nmap -sS -sV -O -T4 10.10.10.10"` command that parses a
command line and explains each flag -- security-aware rather than generic.
Not "`-sS` is a SYN scan" but "`-sS` crafts raw packets by hand, which is
why it needs CAP_NET_RAW, and here is what the target's IDS records."

Was section 4 of the original project concept. Belongs in SAGE rather than a
separate project because SAGE already runs Nmap with specific flag sets, and
`sage profiles` currently prints a one-line description that explains
nothing.

**Hard constraint: parse, never execute.** `explain` and `scanner.py` must
have no code path between them. A command explainer that accepts arbitrary
strings and then runs them would be precisely the injection hole
`scanner.py` exists to prevent. Worth a test asserting the module does not
import `subprocess`.

Scope to Nmap only. The eleven-tool list in the original concept is where
this balloons. Roughly 40 flags covers everything realistically met.

Useful side effect: `validate_target()` can run in advisory mode, so the
explainer can say "this command would be refused -- 192.168.0.50 is outside
your allowlist" without running anything.

---

## Authenticated checks to resolve PROBABLE tiers

**Status:** open · **Raised:** 2026-09 · **Priority:** high (post-1.0)

The largest accuracy gap in the project. An SSH connection plus
`apt changelog` / `rpm -q --changelog` would turn a PROBABLE match into a
definite patched-or-not answer, which is exactly how commercial scanners
solve the backport problem.

Changes the threat model substantially (SAGE would hold credentials), so it
needs its own design pass and a THREAT_MODEL.md revision before any code.
