# SAGE

**Security Analysis with Grounded Explanations**

[![CI](https://github.com/wasup-c/sage-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/wasup-c/sage-scanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/)

An AI-assisted network security assessment and education tool, for people who find raw scan output overwhelming.

> **Core principle: security tools and trusted vulnerability databases determine the facts. The AI only explains them.**

The language model never decides whether a host is vulnerable, never assigns risk, and never runs a command. Nmap observes. NVD and CISA KEV supply vulnerability intelligence. Deterministic code scores risk. The model translates the result into plain language — and is then checked against the facts it was given.

If the model is unavailable, misconfigured, or caught fabricating, SAGE still produces complete and correct findings. The AI is additive, never load-bearing.

---

## What makes it different

Most scanners report a version match as settled fact. SAGE reports **how much that match can be trusted**, and says why.

```
22/tcp  ssh  ->  HIGH
  Identity: openbsd:openssh 8.9p1 [ubuntu package]
  CVE-2023-38408   probable   CVSS 9.8
    8.9p1 is within affected range (-inf, 9.3p2); banner indicates a ubuntu
    package, which may include a backported fix
  CVE-2024-6387    probable   CVSS 8.1
    8.9p1 is within affected range [8.5, 9.8); banner indicates a ubuntu
    package, which may include a backported fix
  [R-CRIT-PROBABLE] Probable match to critical-severity CVE-2023-38408. Rated
    high rather than critical because a distro package may already contain a
    backported fix.
```

Ubuntu, Debian and RHEL backport security fixes **without changing the upstream version number**, so this host may already be patched. A scanner that reported this as critical would be wrong, and the reader would have no way to know.

SAGE calls it **probable**, explains the uncertainty, and tells you the exact command to settle it.

---

## Status

**v0.2.0** — the full pipeline works end to end from the command line.

- [x] Versioned finding schema shared by every pipeline stage
- [x] Nmap XML parser with defenses against hostile input
- [x] Safe scan execution: fixed profiles, scope allowlist, argument-injection-proof targets, no shell
- [x] Local SQLite mirror of NVD (targeted per-product sync) and CISA KEV
- [x] CPE resolution and CVE matching with confidence tiers
- [x] Deterministic risk decision table with citable rule IDs
- [x] LLM explanation layer: data-isolated prompts, output validation, deterministic fallback
- [x] Local model support via Ollama — free, offline, no API key
- [x] Fabricated-CVE metric logged for every explanation
- [x] Predict-then-reveal learning mode
- [ ] Scan history and change detection
- [ ] Read-only HTTP API and dashboard
- [ ] User evaluation

172 tests, no network access required.

---

## Pipeline

```
Nmap (-oX) ─► parser ─► finding schema ─► CPE resolution ─► NVD + KEV lookup
                                                                   │
                                                                   ▼
                                                         confidence tiers
                                                                   │
                                                                   ▼
output ◄── validator ◄── LLM explanation ◄── risk decision table
```

---

## Quickstart

```bash
python3.12 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest

cp .env.example .env          # add your NVD API key
set -a; source .env; set +a

sage kev-update                                             # CISA KEV → local DB
sage nvd-sync --from-scan tests/fixtures/sample_scan.xml    # CVEs for observed products
sage analyze tests/fixtures/sample_scan.xml                 # full pipeline
sage learn   tests/fixtures/sample_scan.xml                 # practice mode
```

### Explanations

Optional — the pipeline is complete without them.

**Local (free, offline, no key):**

```bash
brew install ollama && brew services start ollama
ollama pull llama3.1:8b
echo "SAGE_LLM_PROVIDER=ollama" >> .env
sage analyze tests/fixtures/sample_scan.xml --explain
```

**Cloud:**

```bash
pip install -e ".[llm]"
# set ANTHROPIC_API_KEY and SAGE_LLM_PROVIDER=anthropic in .env
```

### Scanning a live host

```bash
sage scan 10.10.10.10 --profile service
```

The `os` profile needs raw sockets. Grant the capability to Nmap rather than running SAGE as root:

```bash
sudo setcap cap_net_raw,cap_net_admin,cap_net_bind_service+eip "$(which nmap)"
```

---

## Commands

| Command | Purpose |
|---|---|
| `sage profiles` | List scan profiles |
| `sage scan TARGET --profile P` | Run an in-scope scan |
| `sage parse FILE [--json]` | Parse saved Nmap XML |
| `sage kev-update` | Download CISA KEV into the local database |
| `sage kev-check CVE-ID` | Is this CVE known to be exploited? |
| `sage nvd-sync --from-scan FILE` | Fetch CVEs for every product in a scan |
| `sage db-status` | Show what the local database contains |
| `sage analyze FILE [--explain] [--json]` | Full pipeline on saved Nmap XML |
| `sage learn FILE` | Predict-then-reveal practice |

---

## Confidence tiers

| Tier | Meaning | What to do |
|---|---|---|
| **confirmed** | Version unambiguously in the affected range, no distro packaging detected | Treat as present |
| **probable** | In range, but a distro package may carry a backported fix | Verify: `apt changelog <pkg>` |
| **possible** | Could not decide — odd version format, or the record lists all versions | Review manually |

A rule that definitely does not apply produces no finding at all.

Version comparison is permitted to answer *"I cannot tell."* `compare()` returns `None` rather than guessing, and that becomes a **possible** match — the same instinct as fail-closed access control.

---

## Risk rules

Risk is a decision table, not a weighted formula. A formula needs every coefficient defended; a rule like *"a vulnerability CISA lists as actively exploited is critical"* is defensible in one sentence.

Every rule is evaluated, the highest fired level wins, and **all** fired reasons are kept.

| Rule | Level | Fires when |
|---|---|---|
| `R-KEV` | critical | a confirmed/probable match is in CISA KEV |
| `R-CRIT-CONFIRMED` | critical | confirmed match, CVSS ≥ 9.0 |
| `R-CRIT-PROBABLE` | high | probable match, CVSS ≥ 9.0 (capped — may be backported) |
| `R-HIGH` | high | confirmed/probable match, CVSS 7.0–8.9 |
| `R-KEV-POSSIBLE` | medium | unverified match to a KEV entry |
| `R-CLEARTEXT` | medium | telnet, FTP, SNMP and other unencrypted protocols |
| `R-EXPOSED-SENSITIVE` | medium | database or remote desktop reachable |
| `R-MEDIUM` | medium | confirmed/probable match, CVSS 4.0–6.9 |
| `R-LOW` | low | remaining low-severity or unverified matches |
| `R-INFO` | info | open port, nothing else found |

Two judgments are encoded deliberately. **KEV outranks CVSS**, because evidence of exploitation beats a severity model. **A probable critical is capped at high**, because a finding that may already be patched should not outrank a confirmed one.

---

## Scope and authorization

**Only scan systems you own or are explicitly authorized to assess.**

Enforced in code, not just stated here. By default the scanner refuses any target outside `10.10.10.0/24` — an isolated lab network.

```bash
export SAGE_ALLOWED_NETWORKS="10.10.10.0/24,10.20.0.0/24"
```

Targets must parse as a single literal IP. Hostnames and ranges are rejected, which also blocks argument injection (`-iL /etc/passwd`) and DNS rebinding.

---

## Security design

The scan target is untrusted. Service banners are written by the remote host, so a hostile service can embed an XSS payload, a prompt injection, or forged log lines in its version string. See `tests/fixtures/malicious_banner.xml` — a permanent adversarial fixture.

| Threat | Where it is handled |
|---|---|
| XML entity expansion | `defusedxml` in `parser.py` |
| Log injection via newlines | Control characters replaced in `parser.py` |
| Command / argument injection | Single in-scope IP required; argv list, no shell (`scanner.py`) |
| SQL injection via scan-derived values | Parameterized queries only (`db.py`) |
| Prompt injection via banner text | Instructions confined to the system prompt; banner data JSON-escaped inside a labeled block (`llm/prompts.py`) |
| Fabricated CVEs or altered risk in AI output | Output validated against the facts; two failures → deterministic template (`llm/explainer.py`) |
| Excessive agency | The model receives text and returns text — no tools, no shell, no database |
| XSS via banner text | Escaped on render (planned dashboard) |

### A measurable hallucination rate

The model is only ever shown CVEs the pipeline retrieved, so any CVE in its output that is not in that set is fabricated **by definition**. Every attempt — pass or fail — is appended to `data/explanation_metrics.jsonl`, which doubles as the project's evaluation dataset and needs no human grader.

---

## Limitations

Stated plainly, because knowing them is part of the point.

- **Unauthenticated scanning only.** SAGE sees what the network sees. Credentialed checks would resolve PROBABLE matches definitively. This is the largest accuracy gap, and it is why commercial scanners use credentials.
- **Windows coverage is thin.** Windows vulnerabilities are tracked by patch level (KB numbers), which a network scan cannot observe. Scanning a domain controller yields many identified services and few CVE matches — correct behavior, not a bug.
- **Conditional CVE configurations are unresolvable.** NVD's "vulnerable only when running on platform Y" cannot be confirmed remotely; those matches carry a caveat.
- **Version comparison is heuristic.** Real-world version strings follow no single standard, so the comparator answers "unknown" rather than guessing.
- **The product alias table is hand-curated.** Unknown services resolve to nothing, with an explicit note. It fails closed.
- **No exploitability validation.** A version match means a vulnerable version is present, not that it is reachable or exploitable in this configuration.

---

## Documentation

| Document | Contents |
|---|---|
| [docs/BACKLOG.md](docs/BACKLOG.md) | Ideas recorded when noticed, with the reasoning preserved |

Architecture notes, threat model and decision records are maintained separately.

---

## License

MIT
