"""Multiple-choice questions generated from a finding.

WHY MULTIPLE CHOICE
-------------------
The first version of learning mode asked open questions: "what would you
check or do first?". A beginner has no vocabulary of possible actions, so
they type something generic, learn nothing, and the question becomes noise.

Multiple choice supplies the vocabulary. You cannot recall an option you
have never seen, but you can recognise it, and recognition is where learning
starts.

WHY THE OPTIONS ARE GENERATED, NOT HARDCODED
--------------------------------------------
The right answer is already in the analysis. R-EXPOSED-SENSITIVE literally
says databases should only accept connections from application servers. The
pipeline notes literally say "run a service scan (-sV) to identify it". The
confidence tier literally says whether a backport might apply.

So the questions read the FindingAnalysis and build options from it. The
same four-option shape teaches a different lesson on every finding, and the
answers stay correct automatically when the risk rules change.

THE THREE SKILLS
----------------
1. What is this service?        -- vocabulary, especially on odd ports
2. What does the version mean?  -- THE skill the whole project rests on
3. What should I do?            -- turning a finding into an action

Risk level is asked separately in learn.py, because it is the one that gets
scored.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import ConfidenceTier, FindingAnalysis

# ---------------------------------------------------------------------------
# What services are. Plain language, no jargon that needs its own glossary.
#
# GROW THIS as you meet services in your lab -- same as PRODUCT_ALIASES in
# cpe.py. The Windows entries matter most: those are the ones nobody can
# name from the port number, and they are all over a domain controller.
# ---------------------------------------------------------------------------
SERVICE_DESCRIPTIONS: dict[str, str] = {
    # remote access
    "ssh": "Encrypted remote shell — log in and run commands on the host",
    "telnet": "Remote shell with NO encryption — credentials travel in clear text",
    "ms-wbt-server": "Windows Remote Desktop (RDP) — full graphical login",
    "vnc": "Remote desktop sharing — often weakly authenticated",
    # web
    "http": "Web server, unencrypted",
    "https": "Web server over TLS",
    "http-proxy": "Forwards web requests on behalf of other machines",
    "ajp13": "Apache JServ Protocol — back channel to a Java application server",
    # file transfer and sharing
    "ftp": "File transfer with NO encryption — credentials in clear text",
    "microsoft-ds": "Windows SMB — file and printer sharing, and much of AD",
    "netbios-ssn": "Legacy Windows file sharing, predates SMB over TCP",
    "nfs": "Unix network file system",
    # directory and auth (your AD lab)
    "ldap": "Directory lookups — in Active Directory, the domain database itself",
    "ldapssl": "Directory lookups over TLS",
    "kerberos-sec": "Kerberos — issues the tickets that authenticate domain users",
    "kpasswd5": "Kerberos password changes",
    "globalcatLDAP": "Active Directory Global Catalog — forest-wide directory search",
    # infrastructure
    "domain": "DNS — translates names into IP addresses",
    "msrpc": "Windows RPC endpoint mapper — tells clients which port a service is on",
    "rpcbind": "Unix RPC port mapper — same idea, Unix side",
    "ntp": "Clock synchronisation",
    "snmp": "Device monitoring — often left on a default password called a "
            "'community string'",
    # databases
    "mysql": "MySQL database",
    "ms-sql-s": "Microsoft SQL Server database",
    "postgresql": "PostgreSQL database",
    "oracle-tns": "Oracle database listener",
    "mongodb": "MongoDB database",
    "redis": "In-memory data store — unauthenticated by default in older versions",
    "memcached": "In-memory cache — no authentication at all",
    "elasticsearch": "Search and analytics store",
    # mail
    "smtp": "Sends mail between servers",
    "pop3": "Retrieves mail, unencrypted",
    "imap": "Reads mail on the server, unencrypted",
}

# Plausible wrong answers, drawn from the same pool so distractors are real
# services rather than nonsense. Grouped so a distractor is from a different
# family than the answer -- "is it a database or a mail server?" is a more
# useful question than "which of these four databases is it?".
_FAMILIES = {
    "remote": ["ssh", "telnet", "ms-wbt-server", "vnc"],
    "web": ["http", "https", "http-proxy", "ajp13"],
    "files": ["ftp", "microsoft-ds", "netbios-ssn", "nfs"],
    "auth": ["ldap", "kerberos-sec", "globalcatLDAP", "kpasswd5"],
    "infra": ["domain", "msrpc", "rpcbind", "ntp", "snmp"],
    "db": ["mysql", "ms-sql-s", "postgresql", "redis", "mongodb"],
    "mail": ["smtp", "pop3", "imap"],
}


def _family_of(service: str) -> str | None:
    for family, members in _FAMILIES.items():
        if service in members:
            return family
    return None


@dataclass(frozen=True)
class Choice:
    text: str
    correct: bool
    feedback: str = ""      # shown after answering, right or wrong


@dataclass(frozen=True)
class Question:
    prompt: str
    choices: tuple[Choice, ...]
    teaches: str            # short label: what skill this exercises
    # True for questions that teach a one-off concept (what KEV is, what
    # CVSS measures). A session asks each of those once. Without this, a
    # fifteen-port scan of a domain controller would ask "what does CVSS
    # measure?" fifteen times, which is how practice turns into tedium.
    once_per_session: bool = False

    @property
    def answer(self) -> Choice:
        return next(c for c in self.choices if c.correct)


# ---------------------------------------------------------------------------
# 1. What is this service?
# ---------------------------------------------------------------------------

def service_question(a: FindingAnalysis) -> Question | None:
    """Only asked when we can name the service. Skipped otherwise -- there is
    no lesson in guessing about something nobody identified."""
    svc = a.finding.service
    name = (svc.name or "").lower() if svc else ""
    if name not in SERVICE_DESCRIPTIONS:
        return None

    correct = SERVICE_DESCRIPTIONS[name]
    family = _family_of(name)

    # Distractors from OTHER families, so the question is "what kind of thing
    # is this?" rather than a coin flip between two databases.
    pool = [
        SERVICE_DESCRIPTIONS[s]
        for fam, members in _FAMILIES.items() if fam != family
        for s in members
        if s in SERVICE_DESCRIPTIONS and SERVICE_DESCRIPTIONS[s] != correct
    ]
    distractors = pool[:: max(1, len(pool) // 3)][:3]

    guessed = svc.is_port_table_guess if svc else False
    note = (" (Nmap guessed this from the port number, so treat it as a hypothesis)"
            if guessed else "")

    return Question(
        prompt=f"Nmap reports this service as '{name}'. What does it do?{note}",
        choices=tuple(
            [Choice(correct, True, f"'{name}' is: {correct}")]
            + [Choice(d, False, f"That describes a different service. '{name}' is: {correct}")
               for d in distractors]
        ),
        teaches="service vocabulary",
    )


# ---------------------------------------------------------------------------
# 2. What does the version string tell you?
#
# THE most important question in the file. Every confidence tier in SAGE
# comes down to reading this string, so a learner who cannot read it cannot
# understand why a finding is PROBABLE rather than CONFIRMED.
# ---------------------------------------------------------------------------

def version_question(a: FindingAnalysis) -> Question | None:
    svc = a.finding.service
    ident = a.identity
    raw = svc.version if svc else None

    # Case A: no version at all.
    if not raw:
        if svc is None or not svc.product:
            return None
        return Question(
            prompt=f"Nmap identified '{svc.product}' but reported no version. "
                   f"What does that mean for finding vulnerabilities?",
            choices=(
                Choice("CVEs cannot be matched — but unknown is not the same as safe",
                       True,
                       "Right. CVE records are indexed by version. With no version there "
                       "is nothing to compare, so SAGE reports no matches AND says why. "
                       "The service could still be badly out of date."),
                Choice("The service is up to date, since there is nothing to report", False,
                       "No — a blank result means 'not checked', not 'clean'. That is "
                       "exactly why SAGE prints a note instead of staying silent."),
                Choice("The service has no known vulnerabilities", False,
                       "No — we never looked. Without a version there is nothing to look "
                       "up."),
                Choice("Nmap failed and the scan should be re-run", False,
                       "Not necessarily. Plenty of daemons simply do not advertise a "
                       "version, and no amount of rescanning changes that."),
            ),
            teaches="unknown is not safe",
        once_per_session=True,
        )

    upstream = ident.version if ident else None

    # Case B: distro package. The PROBABLE tier in one question.
    if ident and ident.distro:
        extra = raw.split(maxsplit=1)[1] if " " in raw else raw
        return Question(
            prompt=f"This host reports: '{raw}'.\n"
                   f"  The '{extra}' part means {ident.distro.title()} packaged this build. "
                   f"Why does that matter?",
            choices=(
                Choice(f"{ident.distro.title()} copies security fixes back into this "
                       f"older release without changing the {upstream} number, so it may "
                       f"already be patched",
                       True,
                       f"Exactly. This is why SAGE rates the match PROBABLE rather than "
                       f"CONFIRMED. NVD says {upstream} is affected; the host may disagree. "
                       f"Settle it on the box: apt changelog <package> | grep CVE-"),
                Choice(f"It confirms the host is running {upstream} and is definitely "
                       f"vulnerable", False,
                       "The opposite. The distro suffix is the reason we CANNOT say "
                       f"'definitely' — a copied-back fix leaves the {upstream} number "
                       f"exactly as it was."),
                Choice("It is build metadata with no security meaning", False,
                       "It is the single most important part of this string. It decides "
                       "whether a CVE match is confirmed or merely probable."),
                Choice("It means the package is unofficial and should be removed", False,
                       "No — a distro-packaged build is the normal, supported way to run "
                       "this software."),
            ),
            teaches="distro backporting (the PROBABLE tier)",
        once_per_session=True,
        )

    # Case C: upstream build, no distro marker.
    if ident and upstream:
        return Question(
            prompt=f"This host reports: '{raw}'.\n"
                   f"  Some hosts report a Linux distribution's name as well, like "
                   f"'8.9p1 Ubuntu 3ubuntu0.10'. This one does not — it looks like the "
                   f"software exactly as its original authors released it.\n"
                   f"  What does that tell you about a CVE match?",
            choices=(
                Choice(f"No distribution repackaged it, so there is no hidden backported "
                       f"fix — a match on {upstream} can be stated plainly",
                       True,
                       "Right. A distribution can patch a security bug without changing "
                       "the version number, which is why those matches are only "
                       "PROBABLE. Nothing is hiding here, so SAGE marks it CONFIRMED."),
                Choice("It means the software is newer and therefore safer", False,
                       "No. A missing distribution name says nothing about age — "
                       f"{upstream} could be years old. It only removes the uncertainty "
                       "about hidden patches."),
                Choice("CVEs cannot be matched without knowing the distribution", False,
                       "The opposite. Vulnerability records are indexed by the original "
                       "project's version number, and that is exactly what this string "
                       "gives us. A distribution name makes matching HARDER, not easier."),
                Choice("The banner is probably fake", False,
                       "Banners can be faked, but 'no distribution name' is not evidence "
                       "of it — plenty of software is installed straight from the "
                       "project's own release."),
            ),
            teaches="original releases vs distribution packages (the CONFIRMED tier)",
        once_per_session=True,
        )
    return None


# ---------------------------------------------------------------------------
# 3. What is CISA KEV?
#
# Added after a learner reported that an action option naming "CISA's
# actively-exploited list" was both a giveaway (the only option that sounded
# like a real concept) and useless (it named a term it never defined).
#
# KEV is one of the two judgments the risk table is built on, so it earns a
# question of its own rather than a mention inside another answer.
# ---------------------------------------------------------------------------

KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def kev_question(a: FindingAnalysis) -> Question | None:
    """Only asked when this finding actually has a KEV match."""
    hits = [m for m in a.matches if m.in_kev]
    if not hits:
        return None

    cve = hits[0].cve_id
    score = f" (CVSS {hits[0].cvss.score})" if hits[0].cvss else ""

    return Question(
        prompt=f"{cve}{score} appears in CISA's Known Exploited Vulnerabilities "
               f"catalog, usually shortened to KEV.\n"
               f"  What does a place on that list tell you?",
        choices=(
            Choice("Someone has been caught using it in a real attack",
                   True,
                   f"Right. KEV is a list of vulnerabilities with confirmed "
                   f"exploitation in the wild — evidence, not prediction. That is why "
                   f"SAGE's R-KEV rule outranks any CVSS score: a 5.0 attackers are "
                   f"actually using beats a 9.8 nobody has touched. "
                   f"Look one up yourself: sage kev-check {cve}  —  or browse the "
                   f"catalog at {KEV_CATALOG_URL}"),
            Choice("It scored above 9.0 on the CVSS severity scale", False,
                   "No — the two are independent. CVSS models how bad exploitation "
                   "WOULD be; KEV records that exploitation IS happening. Plenty of "
                   "KEV entries score below 9.0, and plenty of 9.8s never make the "
                   "list."),
            Choice("CISA found the vulnerability and reported it", False,
                   "No — KEV says nothing about who discovered it. It records only "
                   "that exploitation has been observed."),
            Choice("It only affects US federal government systems", False,
                   "No. The remediation deadlines are binding on US federal agencies, "
                   "but the vulnerability itself affects everyone running the "
                   "software."),
        ),
        teaches="KEV: evidence of exploitation, not severity",
        once_per_session=True,
    )


# ---------------------------------------------------------------------------
# 4. What does a CVSS score measure?
#
# CVSS appears in nearly every line of SAGE's output and had never been
# explained. Same gap that KEV had: a number the learner sees constantly and
# has no model for.
#
# The lesson that matters is the contrast with KEV. CVSS scores the FLAW;
# KEV records ACTIVITY. Confusing the two is why people patch a 9.8 nobody
# is using before a 5.0 that is in every exploit kit.
# ---------------------------------------------------------------------------

def cvss_question(a: FindingAnalysis) -> Question | None:
    scored = [m for m in a.matches if m.cvss]
    if not scored:
        return None

    m = max(scored, key=lambda x: x.cvss.score)
    sev = m.cvss.severity.lower()

    return Question(
        prompt=f"{m.cve_id} carries a CVSS score of {m.cvss.score} ({sev}).\n"
               f"  What does that number actually measure?",
        choices=(
            Choice("How much damage exploitation would do, and how hard it would be "
                   "to pull off",
                   True,
                   "Right. CVSS rates the flaw itself on a 0-10 scale: can it be "
                   "reached over the network, does the attacker need an account, what "
                   "does a successful attack compromise. It says NOTHING about whether "
                   "anyone is actually doing it — that is what the KEV catalog is for. "
                   "Severity and activity are separate questions, which is why SAGE "
                   "checks both."),
            Choice("How likely the vulnerability is to be exploited this year", False,
                   "No — CVSS is not a forecast. It describes the characteristics of "
                   "the flaw, not attacker behaviour. For evidence of real-world "
                   "exploitation, SAGE checks CISA's KEV catalog instead."),
            Choice("How many systems worldwide are affected", False,
                   "No. A bug in software running on millions of hosts and one running "
                   "on ten can score identically. CVSS rates the flaw, not its reach."),
            Choice("How long the vulnerability has been publicly known", False,
                   "No — age is a separate field entirely. A CVE published yesterday "
                   "and one from 2015 can both score 9.8."),
        ),
        teaches="CVSS: severity of the flaw, not evidence of attack",
        once_per_session=True,
    )


# ---------------------------------------------------------------------------
# 5. What would you do first?
#
# Options come from the fired risk rules and pipeline notes, so the correct
# answer stays correct when the decision table changes.
# ---------------------------------------------------------------------------

# Distractors are deliberately PLAUSIBLE. An earlier version offered only
# obviously-wrong options ("report it as a breach"), which meant the correct
# answer stood out as the single reasonable choice -- gettable without
# understanding anything. These are real actions that are simply wrong for
# this particular finding.
_PLAUSIBLE_WRONG = {
    "patch": Choice(
        "Apply vendor updates for the matched CVEs", False,
        "Reasonable in general, wrong here. Read the finding again: something "
        "earlier in the chain has to be settled first."),
    "firewall": Choice(
        "Restrict the service with a firewall rule", False,
        "Not wrong as hardening, but it does not address what this finding is "
        "actually telling you."),
    "rescan": Choice(
        "Rescan the host with -sV to fingerprint the service", False,
        "Nmap already fingerprinted this one — rescanning would return the same "
        "answer."),
    "offline": Choice(
        "Take the host offline immediately", False,
        "Rarely the first move. Confirm the finding is real before causing an "
        "outage — that is what the confidence tier is for."),
    "nothing": Choice(
        "Nothing — the scanner would have flagged it harder if it mattered", False,
        "The scanner reports what it can see; acting on it is the analyst's job. "
        "An unverified match still needs checking."),
    "breach": Choice(
        "Report it to the incident response team as a confirmed breach", False,
        "A vulnerable version is not a compromise. Conflating those two claims "
        "destroys your credibility fast."),
}


def _distractors(exclude: str) -> list[Choice]:
    """Three wrong answers, skipping the one that would actually be correct
    for this finding."""
    return [c for key, c in _PLAUSIBLE_WRONG.items() if key != exclude][:3]


def action_question(a: FindingAnalysis) -> Question | None:
    svc = a.finding.service
    rule_ids = {r.rule_id for r in a.risk.fired_rules}

    # Ordered most to least specific: the first match wins, so a port-table
    # guess asks about rescanning rather than about patching.
    wrong_key = "rescan"
    if svc is not None and svc.is_port_table_guess:
        wrong_key = "rescan"
        right = Choice(
            f"Rescan with -sV to find out what is really listening on "
            f"{a.finding.port}", True,
            "Right. Nmap guessed from the port number alone, so nothing here is "
            "confirmed. Everything else has to wait on identifying the service.")
    elif "R-CLEARTEXT" in rule_ids:
        wrong_key = "patch"
        right = Choice(
            f"Replace {svc.name if svc else 'it'} with an encrypted equivalent and "
            f"disable the plain-text service", True,
            "Right. There is no patch for a protocol that was designed without "
            "encryption — the fix is to stop using it.")
    elif "R-KEV" in rule_ids:
        wrong_key = "patch"
        right = Choice(
            "Patch or isolate it today, ahead of anything else on this host", True,
            "Right. Exploitation is already happening in the wild, so this one does "
            "not wait for the next maintenance window.")
    elif any(m.tier is ConfidenceTier.PROBABLE for m in a.matches):
        wrong_key = "patch"
        pkg = a.identity.distro if a.identity else "distro"
        right = Choice(
            f"Check on the host whether the {pkg} package already carries a "
            f"backported fix", True,
            "Right. PROBABLE means exactly this: verify before you act. "
            "apt changelog <package> | grep CVE- settles it in one command.")
    elif "R-EXPOSED-SENSITIVE" in rule_ids:
        wrong_key = "firewall"
        right = Choice(
            "Check whether this service needs to be reachable from the network at "
            "all, and firewall it if not", True,
            "Right. Attack-surface management: the cheapest fix for an exposed "
            "service is often to stop exposing it.")
    elif not a.matches:
        right = Choice(
            "Confirm the service is actually needed, and disable it if not", True,
            "Right. No known vulnerability still means one more thing listening, "
            "and one more thing to keep patched.")
    else:
        right = Choice(
            "Review the matched CVEs and apply vendor updates", True,
            "Right — with the tiers in mind: confirmed matches first, probable ones "
            "after you have verified them.")

    return Question(
        prompt="What would you do first?",
        choices=(right, *_distractors(wrong_key)),
        teaches="turning a finding into an action",
    )


def questions_for(a: FindingAnalysis,
                  already_taught: set[str] | None = None) -> list[Question]:
    """Pick the questions this particular finding can actually teach.

    Adaptive on purpose. A port-table guess has no version to read, so asking
    about version strings there would be busywork.

    `already_taught` holds the `teaches` labels a session has covered. Any
    question marked once_per_session is dropped if its concept is in there,
    so a learner meets each idea once and then practises applying it.
    """
    taught = already_taught or set()
    built = [service_question(a), version_question(a), kev_question(a),
             cvss_question(a), action_question(a)]
    return [
        q for q in built
        if q is not None and not (q.once_per_session and q.teaches in taught)
    ]
