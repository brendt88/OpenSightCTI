"""What the alert itself says happened: its own severity, and the attack it reports (stolen passwords, ransomware...).

An alert about DCSync has no public address to look up, but it is one of the worst alerts there is. Verdicts from
blocklists cannot see that, so these findings choose the playbook, keep the severity up and set the headline.
Rules only: the words are looked for in the pasted text, nothing leaves the computer.
"""
import re
from bisect import bisect

SEVERITIES = ["Informational", "Low", "Medium", "High", "Critical"]
_SEVERITY = re.compile(r"""(?im)(?:^|[\s{,;(|])["']?(?:alert_?|risk_?|event_?|threat_?)?(?:severity|sev|priority|criticality|level|urgency)(?:_?(?:name|label|level))?["']?"""
                       r"""\s*[:=]\s*["']?(critical|crit|very high|high|medium|moderate|low|informational|information|info|p[1-4]|sev-?[1-4])\b""")
_SEV_WORDS = {"critical": 4, "crit": 4, "very high": 4, "high": 3, "medium": 2, "moderate": 2, "low": 1, "informational": 0, "information": 0, "info": 0,
              "p1": 4, "p2": 3, "p3": 2, "p4": 1, "sev1": 4, "sev2": 3, "sev3": 2, "sev4": 1}

# (kind, what it means, ATT&CK id, ATT&CK name, pattern). The kind picks the playbook: "signal:<kind>" in /playbooks.
REPORTS = [
    ("credential", "Copies passwords from a domain controller (DCSync)", "T1003.006", "OS Credential Dumping: DCSync",
     r"\bdc ?sync\b|directory (?:service )?replication (?:from|by|request)|drsuapi|(?:ds)?getncchanges"),
    ("credential", "Steals the domain password database (NTDS)", "T1003.003", "OS Credential Dumping: NTDS", r"\bntds(?:\.dit|util)\b"),
    ("credential", "Requests service tickets to crack passwords (Kerberoasting)", "T1558.003", "Steal or Forge Kerberos Tickets: Kerberoasting", r"\bkerberoast\w*"),
    ("credential", "Requests login tickets to crack passwords (AS-REP roasting)", "T1558.004", "Steal or Forge Kerberos Tickets: AS-REP Roasting", r"\bas-?rep[ -]?roast\w*"),
    ("credential", "Uses forged Kerberos tickets", "T1558", "Steal or Forge Kerberos Tickets", r"\b(?:golden|silver) ticket\b"),
    ("credential", "Logs in with a stolen password hash or ticket", "T1550", "Use Alternate Authentication Material", r"\bpass[- ]the[- ](?:hash|ticket)\b"),
    ("credential", "Reads passwords from memory (LSASS)", "T1003.001", "OS Credential Dumping: LSASS Memory",
     r"\bmimikatz\b|\blsass\b[^\n]{0,60}\b(?:access\w*|dump\w*|memory|read|\.dmp)|\b(?:dump\w*|access(?:ed|ing)?|read)\b[^\n]{0,60}\blsass\b|\bcomsvcs(?:\.dll)?\b[^\n]{0,40}(?:minidump|#[+-]?24)"),
    ("credential", "Steals saved passwords", "T1003", "OS Credential Dumping", r"\bcredential (?:dump\w*|theft|stealing|harvest\w*)\b|\bpassword dump\w*"),
    ("ransomware", "Encrypts or renames files (ransomware)", "T1486", "Data Encrypted for Impact",
     r"\bransomware\b|\bransom note\b|\blockbit\b|\bmass (?:file )?(?:renam\w+|encrypt\w+|modif\w+)|\bfiles? (?:were |was |being )?(?:renamed|encrypted)\b|"
     r"\w?\.(?:lockbit|akira|blackcat|conti|ryuk|locked|encrypted|crypt)\b"),
    ("ransomware", "Deletes backups so files cannot be restored", "T1490", "Inhibit System Recovery",
     r"\bshadow ?cop(?:y|ies) (?:were |was )?(?:delet\w+|remov\w+)|\bdelet\w+ (?:of )?(?:volume )?shadow ?cop(?:y|ies)|\bdelete shadows\b"),
    ("exfil", "Sends data out of the company", "TA0010", "Exfiltration",
     r"\bexfiltrat\w+|\bdata (?:theft|leak(?:age)?|loss prevention)\b|\bdlp (?:alert|policy|rule|incident)\b|\brclone\b|\bmega(?:sync|cmd)\b|"
     r"\b(?:large|unusual|abnormal|anomalous|excessive|mass|massive|suspicious) (?:(?!process|script|file|executable|binary|program|macro)\w+ ){0,2}"
     r"(?:uploads?\b|outbound (?:data |traffic |transfer)|data transfers?\b)|"
     r"\b(?:mass|massive|bulk|excessive|(?:large|unusual|abnormal|anomalous) (?:volume|number|amount) of) (?:\w+ ){0,2}downloads?\b|\bdownloaded (?:an? )?(?:large|unusual) (?:volume|number|amount) of\b"),
    ("login", "Someone tries many passwords", "T1110", "Brute Force", r"\bbrute[- ]?forc\w+|\bpassword spray\w*|\bcredential stuffing\b"),
    ("login", "Sign-in that the user may not have done", "T1078", "Valid Accounts",
     r"\bimpossible travel\b|\batypical travel\b|\bunfamiliar sign-?in\b|\brisky sign-?in\b|\btoken (?:theft|replay)\b"),
    ("login", "Floods the user with login approvals (MFA fatigue)", "T1621", "Multi-Factor Authentication Request Generation", r"\bmfa (?:fatigue|bombing|spam\w*|push (?:spam|bombing))\b|\b(?:\d{1,3}|multiple|repeated|several|many) (?:denied|declined|rejected|unanswered) mfa\b|"
     r"\bmfa (?:prompts|requests|pushes) (?:were )?(?:denied|declined|rejected|unanswered)\b"),
    ("phish", "Asks for a login or password under time pressure (phishing)", "T1566.002", "Phishing: Spearphishing Link", r"(?!)"),      # see _pressure
    ("script", "A command window opened by itself", "T1204.002", "User Execution: Malicious File",
     r"\b(?:black|command|cmd|powershell|terminal) (?:command )?(?:window|box|prompt|screen)\b[^\n]{0,50}\b(?:flash\w*|popp?(?:ed|ing)|appear\w*|opened by itself)"),
    ("exfil", "Copies files to a USB drive or a personal account", "T1052.001", "Exfiltration over USB",
     r"\b(?:cop(?:y|ied|ying)|download(?:ed|ing|s)?|mov(?:ed|ing)|upload(?:ed|ing|s)?|sent|transferr(?:ed|ing)|sav(?:ed|ing))\b[^\n]{0,90}\b(?:usb|thumb|flash|external|removable) (?:\w+ )?(?:drive|disk|stick|device)\b|"
     r"\b(?:cop(?:y|ied|ying)|upload(?:ed|ing|s)?|sent|forward(?:ed|ing)|transferr(?:ed|ing))\b[^\n]{0,90}\bpersonal (?:e-?mail|gmail|account|drive|dropbox|onedrive|cloud)\b"),
    ("mailbox", "Hides or forwards mail with a mailbox rule", "T1564.008", "Hide Artifacts: Email Hiding Rules",
     r"\b(?:suspicious|new|malicious) inbox (?:\w+ )?rule|\bnew-inboxrule\b|\bmail forwarding\b"),
    ("privilege", "Gives an account administrator rights", "T1098", "Account Manipulation",
     r"\badded to (?:the )?[\"']?(?:domain|enterprise|local|global)? ?admin\w*|\bprivilege escalation\b"),
    ("malware", "Malware or its control server", "TA0011", "Command and Control",
     r"\bc2 (?:beacon\w*|traffic|server|callback|communication)|\bcommand[- ]and[- ]control\b|\bbeacon(?:ing)?\b|\bcobalt ?strike\b|\b(?:malware|trojan|backdoor) (?:was )?(?:detected|found|blocked|execut\w+)"),
    ("lateral", "Moves from one computer to another", "TA0008", "Lateral Movement", r"\blateral movement\b|\bpsexec\b"),
    ("evasion", "Turns off security tools or clears logs", "T1562", "Impair Defenses",
     r"\b(?:defender|antivirus|edr|security (?:tool|agent|software))\b[^\n]{0,20}\b(?:disabled|stopped|tamper\w*|uninstalled)|\b(?:audit|event|security) logs? (?:was |were )?cleared\b"),
]
# The same attacks when an alert gives only the event: the event number and a detail that is rare in normal use.
# (label as in REPORTS, event number, detail that has to stand near it)
_REPLICATION = r"1131f6a[ad]-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c|ds-replication-get-changes"
EVENTS = [
    ("T1003.006", "4662", _REPLICATION),
    ("T1558.003", "4769", r"(?:encryption|enc)[ _]?type\W{1,6}(?:0x0*17|0x0*18(?!\d)|23|rc4[\w-]*)\b"),
    ("T1558.004", "4768", r"pre-?auth(?:entication)?[ _]?type\W{1,6}(?:0x)?0+\b"),
    ("T1003.001", "10", r"target_?image\W{1,6}[^\n\"]{0,60}\blsass\.exe\b"),
    ("T1562", "1102", r"(?:event|record)[ _.]?(?:id|code)\W{1,6}1102\b"),
    ("T1098", "47(?:28|32|56)", r"\b(?:domain|enterprise|schema)? ?admin(?:istrator)?s\b"),
]
_EVENTS = [(t, re.compile(r"(?i)(?:\bevent[ _.]?(?:id|code)|\bevtid|\beid|\bevent|\bwineventlog\W{0,3}\w*)\W{1,6}(?:%s)\b" % no), re.compile(rx, re.I)) for t, no, rx in EVENTS]
EVENT_REACH = 1500
_BLANK_LINE = re.compile(r"\n[ \t]{0,20}\n")

_REPORTS = [(k, w, t, n, re.compile(rx, re.I)) for k, w, t, n, rx in REPORTS]
_NOT = re.compile(r"(?i)\b(?:no|not|without|never|ruled out|isn't|wasn't|0)\s+(?:\w+\s+){0,3}$|\b(?:prevent|protect)\w*\s+(?:\w+\s+){0,2}$")
MAX_READ = 500_000
# "signatures_checked=ransomware,trojan" lists what a scan looks for, and "threats_found=0" says it found nothing
_CHECKLIST = re.compile(r"""(?i)[\w.-]*(?:signature|check|scan|categor|module|definition|capabilit|coverage|enabled)[\w.-]*["']?\s*[:=]\s*(?:"[^"\n]*|'[^'\n]*|\[[^\]\n]*|[^\s"'\[]*)$""")
_NOTHING_FOUND = re.compile(r"""(?i)\b(?:threats?|infect\w*|malware|detections?|viruses)(?:[_ ](?:found|detected|count))?["']?\s*[:=]\s*["']?(?:0|none|no|false)\b|"""
                            r"""\b(?:0|no) (?:threats|infections|malware|viruses|detections)\b|\b(?:scan_?)?(?:status|result|verdict)["']?\s*[:=]\s*["']?clean\b""")
_ASKS = re.compile(r"(?i)\b(?:confirm|verify|validate|update|enter|provide|re-?activate) your (?:[\w-]+ ){0,3}(?:login|log-?in|password|credentials|account|mailbox|identity|code)\b")
_HURRY = re.compile(r"(?i)\b(?:with)?in (?:the next )?\d{1,2} (?:hours?|hrs?|minutes?|days?)\b|\bexpir(?:e|es|ed|ing)\b|\bimmediate(?:ly)? (?:action|attention)|\burgent|\bsuspended\b|"
                    r"\b(?:avoid|prevent) (?:losing|loss of|suspension|interruption)|\bwill be (?:closed|deleted|deactivated|suspended|locked)")
_LINK = re.compile(r"(?i)\bh(?:tt|xx)ps?(?::|\[:\])//")
_BYTES_OUT = re.compile(r"""(?i)(?<![\w])(?:bytes_?out|bytes_?sent|sent_?bytes?|out_?bytes|outbound_?bytes|upload(?:ed)?_?bytes)["']?\s*[:=]\s*["']?(\d[\d,]*(?:\.\d+)?)\s?(GB|TB|MB|GiB)?""")
_TO = re.compile(r"""(?i)(?<![\w])(?:dst|dest|destination|remote)(?:_?(?:ip|addr|address))?["']?\s*[:=]\s*["']?(\d{1,3}(?:\.\d{1,3}){3})\b""")
MUCH_DATA = 1_000_000_000


def severity(text: str) -> str:
    """The alert's own severity ("" if it gives none). The highest one when several are named."""
    found = [_SEV_WORDS[m.group(1).lower().replace("-", "")] for m in _SEVERITY.finditer((text or "")[:MAX_READ])]
    return SEVERITIES[max(found)] if found else ""


def reports(text: str) -> list:
    """[{kind, label, technique, name, words}] for each attack the alert says it saw. "No ransomware found" does not count."""
    text, out = (text or "")[:MAX_READ].replace("\r\n", "\n"), []
    # Alerts pasted under each other: a clean scan says nothing about the alert after it
    clean, at = [], 0
    for block in re.split(r"(\n[ \t\r]{0,20}\n)", text):
        if _NOTHING_FOUND.search(block):
            clean.append((at, at + len(block)))
        at += len(block)
    for kind, label, technique, name, rx in _REPORTS:
        for m in rx.finditer(text):
            before = text[max(0, m.start() - 300):m.start()].rsplit("\n", 1)[-1]
            bare_name = not re.search(r"[\s.]", m.group(0).strip())        # "ransomware", not "files renamed"
            if not _NOT.search(before[-45:]) and not _CHECKLIST.search(before) \
                    and not (bare_name and any(a <= m.start() < b for a, b in clean)):
                out.append({"kind": kind, "label": label, "technique": technique, "name": name,
                            "words": re.sub(r"\s+", " ", m.group(0))[:80]})
                break
    for technique, number, detail in _EVENTS:
        m = None if any(r["technique"] == technique for r in out) else _event(text, number, detail)
        if m:
            kind, label, _, name, _ = next(r for r in _REPORTS if r[2] == technique)
            out.append({"kind": kind, "label": label, "technique": technique, "name": name, "words": m})
    asks, hurry = _ASKS.search(text), _HURRY.search(text)
    if asks and hurry and _LINK.search(text):
        out.append({"kind": "phish", "label": "Asks for a login or password under time pressure (phishing)", "technique": "T1566.002",
                    "name": "Phishing: Spearphishing Link", "words": asks.group(0)[:80]})
    sent = _much_data(text)
    if sent and not any(r["kind"] == "exfil" for r in out):
        out.append({"kind": "exfil", "label": "Sends out a large amount of data", "technique": "TA0010", "name": "Exfiltration", "words": sent})
    return out


def _event(text, number, detail):
    """"EventID=4769 ... TicketEncryptionType: 0x17" -> those words. Both have to be in one alert: no blank line between them."""
    details = list(detail.finditer(text))
    if not details:
        return ""
    blanks = [m.start() for m in _BLANK_LINE.finditer(text)]
    starts = [d.start() for d in details]
    for m in number.finditer(text):
        for i in (bisect(starts, m.start()) - 1, bisect(starts, m.start())):      # the nearest one on each side
            if 0 <= i < len(starts) and abs(starts[i] - m.start()) <= EVENT_REACH \
                    and bisect(blanks, starts[i]) == bisect(blanks, m.start()):
                words = details[i].group(0)
                return re.sub(r"\s+", " ", m.group(0) if words in m.group(0) else f"{m.group(0)}, {words}")[:80]
    return ""


def _much_data(text):
    """"bytes_out=4892104400" -> "4.9 GB sent out". Not for traffic that stays inside the company."""
    for m in _BYTES_OUT.finditer(text):
        try:
            size = float(m.group(1).replace(",", "")) * {"MB": 1e6, "GB": 1e9, "GIB": 1.074e9, "TB": 1e12}.get((m.group(2) or "").upper(), 1)
        except ValueError:
            continue
        if size < MUCH_DATA:
            continue
        around = text[max(0, m.start() - 1500):m.end() + 1500]
        start = around.rfind("\n\n", 0, min(1500, m.start())) + 1
        to = _TO.search(around[start:])
        if not (to and re.match(r"10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|127\.", to.group(1))):
            return f"{size / 1e9:,.1f} GB sent out"
    return ""


def described(found: list) -> bool:
    """True when the attack is described in a phrase. One word such as "ransomware" is in many texts that are no alert."""
    return any(" " in r["words"] for r in found)


def lines(found: list) -> list:
    """For the ticket: "T1003.006  Copies passwords from a domain controller (DCSync)"."""
    return [f"{r['technique']}  {r['label']}" for r in found]


def highest(*names) -> str:
    known = [n for n in names if n in SEVERITIES]
    return max(known, key=SEVERITIES.index) if known else ""


def apply(result: dict, text: str) -> dict:
    """Adds "reports" and "severity" to triage.triage()'s answer, and corrects a headline that only looked at addresses."""
    found, sev = reports(text), severity(text)
    result["reports"], result["severity"] = found, sev
    level, words = result["headline"]
    if level not in ("UNKNOWN", "CLEAN"):
        return result
    if found:
        what = found[0]["label"][0].lower() + found[0]["label"][1:]
        more = f" and {len(found) - 1} more" if len(found) > 1 else ""
        text_ = f"The alert reports an attack: {what}{more}. No address in it is known-bad, so check what happened on the computer and account"
        result["headline"] = ("SUSPICIOUS", text_)
        result["behaviour_text"] = result["behaviour_text"] or text_    # live lookups cannot lower it (static/js/triage.js)
    elif sev in ("High", "Critical"):
        result["headline"] = ("UNKNOWN", f"The alert is marked {sev}, and nothing here explains it. Check what happened before closing")
        result["base"] = result["headline"]
    return result
