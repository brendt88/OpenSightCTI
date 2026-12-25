"""Is the pasted text something to investigate? Alert Triage asks this before it suggests a playbook or a ticket.

Three answers:
  "alert"  something needs a verdict or a response, or the text is written like an alert
  "weak"   only harmless or skipped items, and nothing that reads like an alert: show them, but no playbook
  "none"   nothing at all
A real alert must never be blocked by this guess, so the page always offers to continue anyway.
"""
import re

from .alertread import described, reports

# Field names found in alerts and logs (key: value, key=value, JSON). Everyday ones (title, date, time, name) are left out.
_FIELD = re.compile(
    r"""(?i)(?<![\w.])["']?(alert(?:_?(?:id|name|title|type))?|rule(?:_?(?:id|name))?|signature|severity|risk_?(?:level|score)|"""
    r"""(?:agent[._])?host_?name|host(?:\.name)?|computer(?:_?name)?|device(?:_?name)?|endpoint|workstation|"""
    r"""user(?:_?name)?|account(?:_?name)?|logon_?type|event_?id|event_?type|event_?code|"""
    r"""(?:src|dst|source|destination|dest|client|remote|local|internal|external)[._]?(?:ip|port|address|host)|ip_?address|"""
    r"""proto(?:col)?|dpt|spt|process(?:_?(?:name|id|path))?|parent_?(?:image|process(?:_?name)?)|image|command_?line|cmd_?line|"""
    r"""file_?(?:name|path|hash)|sha256|sha1|md5|user_?agent|tactics?|techniques?|threat_?(?:name|type)|detection(?:_?name)?|"""
    r"""quarantine\w*|disposition|sensor|siem|edr)["']?[ \t]{0,3}[:=]""")
_LOG_LINE = re.compile(r"(?m)^(?:<\d{1,3}>|CEF:\d|LEEF:\d|[\[\"']?\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d|"
                       r"[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:\d\d:\d\d )")
_PATH = re.compile(r"(?i)\b[a-z]:\\{1,2}\w|\bHK(?:LM|CU|EY_\w{4,20})\\|\b[\w-]{1,60}\.(?:exe|dll|ps1|vbs|bat|hta|scr|lnk|docm|xlsm)\b|"
                   r"(?<![\w/.])/(?:etc|tmp|var|usr|bin|opt|dev)/\w")
_WORDS = re.compile(
    r"(?i)\b(ransom\w*|malware|trojan|phish\w*|spyware|keylogger|botnet|backdoor|rootkit|brute.?forc\w*|exfiltrat\w*|"
    r"lateral movement|privilege escalation|unauthori[sz]ed|suspicious|malicious|quarantined?|compromised?|"
    r"failed (?:log ?ons?|logins?|sign-?ins?)|locked out|mfa|credentials?|exploit\w*|vulnerabilit\w+|powershell|firewall|"
    r"antivirus|defender|crowdstrike|sentinel|splunk|encrypted|ddos|port ?scan\w*|hacked|hackers?|beacon\w*|payload|"
    r"data (?:leak|breach)|intrusion|incident|endpoint|c2)\b")


def _security_words(text: str) -> bool:
    """Two different security words, and in long texts more: a few turn up by chance in any essay."""
    hits = [m.group(1).lower() for m in _WORDS.finditer(text)]
    return len(set(hits)) >= 2 and len(hits) >= len(text.split()) / 150


MAX_MESSAGE = 400      # words: longer texts that describe an attack are articles


def assess(text: str, result: dict, signals=()) -> str:
    """`result` is triage.triage()'s answer for the same text, `signals` is playbooks.text_signals()."""
    if (any(r["level"] != "CLEAN" or r["victim"] for r in result["rows"]) or result["cves"] or result["internal"]
            or result["decoded"]["behaviours"] or signals
            or any(f["type"] == "hash" for f in result["filtered"])
            or len({m.group(1).lower() for m in _FIELD.finditer(text)}) >= 2
            or _LOG_LINE.search(text) or _PATH.search(text) or _security_words(text)
            or len(text.split()) <= MAX_MESSAGE and described(reports(text))):     # a colleague's message in plain words
        return "alert"
    return "weak" if result["rows"] or result.get("known") or result["decoded"]["layers"] or result["filtered"] else "none"
