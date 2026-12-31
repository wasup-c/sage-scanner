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

## Local LLM provider

**Status:** DONE 2026-12-28 · shipped as `OllamaProvider` in
`src/sagesec/llm/providers.py`. Free, offline, no API key, no new
dependency (stdlib urllib). Six tests in `test_llm.py` cover the request
shape, JSON mode, error paths, and that local output goes through the same
validator as cloud output.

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

## Validator does not check fabricated version numbers

**Status:** open · **Raised:** 2026-12-28 · **Priority:** low

`llm/explainer.py` validates two things about a model response: that every
CVE ID it mentions was in the supplied set, and that it states the risk
level the pipeline assigned. It does **not** check version numbers.

The system prompt says "Do not add CVEs, **versions**, exploits, or
statistics from your own knowledge", so a fabricated version would violate
the contract and pass validation silently.

### Why it is not fixed

Zero observed instances. It was suspected once -- a local model recommended
upgrading Apache to "2.4.68 or later" -- and checking the facts block showed
2.4.68 came straight from an NVD description in the supplied matches. The
model was correctly grounded.

Building a version check is also fiddly in a way CVE checking is not. CVE
IDs have one canonical form and a closed set; version strings appear in many
legitimate shapes ("2.4.x", "the 2.4 series", "2.4.60 or later"), so a naive
regex would produce false rejections and push good explanations into the
fallback path.

### What would trigger acting on it

An actual fabricated version appearing in `data/explanation_metrics.jsonl`
or in reviewed output. Until then this is a hypothetical, and fixing
hypotheses is how validators acquire false positives.

### Likely approach when it happens

Extract version-like tokens from the response, then accept any that appear
anywhere in the serialized facts block (match reasons and CVE descriptions
both legitimately contain them). Reject only tokens with no source at all.
Log rather than reject at first, to measure the false-positive rate before
making it a hard check.

---

## Lab clients point at the MacBook's Ollama over Tailscale

**Status:** open · **Raised:** 2026-12-28 · **Priority:** medium

### The idea

Run the Ollama server on the MacBook (M1 Pro, Metal-accelerated) and have
SAGE instances inside the lab reach it over the existing Tailscale tailnet,
rather than running a second model on the Proxmox box.

```bash
# MacBook
OLLAMA_HOST=0.0.0.0:11434 ollama serve

# Kali (10.10.10.30)
export SAGE_OLLAMA_HOST=http://<mac-tailscale-ip>:11434
sage analyze ~/dc01.xml --explain
```

### Why this shape

The Proxmox host has 32 GB shared across `ubuntu-server`, `dc01`,
`win11-endpoint`, the Tailscale LXC, `kali`, and Security Onion still to
come -- which alone wants 16 GB. An 8B model needs 6-8 GB resident, and
with no GPU passthrough it would run CPU-only at a few tokens per second.
The M1 Pro does the same work an order of magnitude faster and costs the
lab nothing.

It also demonstrates that `OllamaProvider` is network-transparent: the only
thing that changes is one environment variable. Good evidence that the
provider seam is real rather than decorative.

### Before making it permanent

`OLLAMA_HOST=0.0.0.0` exposes an **unauthenticated** API on every interface
the Mac has. Acceptable over a Tailscale-only path; not something to leave
running on a public network.

If this becomes the standing setup:

- Bind to the Tailscale interface specifically rather than `0.0.0.0`
- Add an entry to THREAT_MODEL.md under TB4 (the LLM boundary) covering an
  unauthenticated inference endpoint reachable from the lab segment
- Consider whether scan data crossing `vmbr1` -> tailnet -> Mac changes the
  data-handling story (it should not -- it never leaves equipment C owns --
  but it is worth stating rather than assuming)

### Related

Pairs with the existing split where `sage.db` is synced on the Mac and
copied into the lab because `vmbr1` has no internet. Same principle: scan
where the targets are, compute where the capacity is.

---

## Authenticated checks to resolve PROBABLE tiers

**Status:** open · **Raised:** 2026-09 · **Priority:** high (post-1.0)

The largest accuracy gap in the project. An SSH connection plus
`apt changelog` / `rpm -q --changelog` would turn a PROBABLE match into a
definite patched-or-not answer, which is exactly how commercial scanners
solve the backport problem.

Changes the threat model substantially (SAGE would hold credentials), so it
needs its own design pass and a THREAT_MODEL.md revision before any code.

---

## Run the dashboard's XSS test in CI, in a real DOM

**Status:** open · **Raised:** 2026-12 · **Priority:** medium

`tests/test_web.py` enforces the no-markup rule *statically*: it asserts
`innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval` and
`new Function` appear nowhere in `index.html`. That is cheap, runs in the
existing Python CI, and catches the realistic regression (someone reaching
for `innerHTML` during a refactor).

What it does not do is prove the page is actually safe when loaded. That was
verified once by hand with jsdom — feeding `<script>alert(1)</script>` as a
product string and `"><img src=x onerror=alert(2)>` as a version through a
stubbed `fetch`, then asserting no `alert` fired, no `<script>` or `<img>`
element existed, and the hostile cell was a single text node (`nodeType 3`).

Making that part of CI means a Node toolchain and a jsdom dependency in a
project that is otherwise pure Python, and a second `setup-node` job. Worth
doing if the dashboard grows past one file; over-engineering while it is
still 270 lines guarded by a static test.
