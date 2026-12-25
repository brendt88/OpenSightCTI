"""Ticket summary and hunting exports for SOC pages (Alert Triage, Email Analyser).

Everything here is deterministic templating: the indicators are copied exactly from the verdict table, the
table / field names come from the products' documented schemas, and nothing is guessed. That matters because a
hunting query with a wrong field name runs fine and silently finds nothing.

Formats
  - Ticket text (plain text, ready to paste into a ticketing system)
  - KQL: Microsoft Defender XDR advanced hunting / Microsoft Sentinel
  - SPL: Splunk, using Common Information Model field names
  - Sigma: vendor-neutral detection rules (one rule per log source)
  - CSV and a defanged list for sharing
"""
import csv
import io
import ipaddress
import re
import uuid
from datetime import datetime, timezone

from .extract import defang
from .feeds import url_host
from .noise import platform_of

LEVELS = ("MALICIOUS", "SUSPICIOUS", "UNKNOWN", "CLEAN")
VERDICTS = {
    "undecided": "Not decided yet",
    "true_positive": "True positive (malicious activity confirmed)",
    "benign_true_positive": "Benign true positive (real activity, authorised / expected)",
    "false_positive": "False positive (detection was wrong)",
    "escalate": "Escalated for further investigation",
}
LOOKBACKS = {"24h": ("1d", "-24h"), "7d": ("7d", "-7d"), "30d": ("30d", "-30d"), "90d": ("90d", "-90d")}
MAX_ROWS = 300


# ---------------------------------------------------------------- indicator selection

def _clean_rows(rows):
    out = []
    for r in (rows or [])[:MAX_ROWS]:
        t, v = str(r.get("type", "")).lower(), str(r.get("value", "")).strip()
        if t in ("ip", "domain", "url", "hash") and v:
            out.append({**r, "type": t, "value": v, "level": str(r.get("level", "UNKNOWN")).upper()})
    return out


def _implicated(r):
    """An UNKNOWN indicator the surrounding evidence already implicates: found inside decoded attacker commands,
    or a link / attachment of an email judged phishing. (Never a sender's free-mail domain.)"""
    roles = " ".join(r.get("roles") or [])
    return bool(r.get("hidden")) or "attachment" in roles or "link in the email" in roles


def select(rows, include_unknown=False, page_level=None):
    """Indicators worth hunting / blocking: MALICIOUS + SUSPICIOUS, UNKNOWN ones the evidence implicates when the
    page itself is MALICIOUS / SUSPICIOUS, and every UNKNOWN on request. Never CLEAN."""
    bad_page = page_level in ("MALICIOUS", "SUSPICIOUS")
    picked = [r for r in _clean_rows(rows)
              if r["level"] in ("MALICIOUS", "SUSPICIOUS")
              or (r["level"] == "UNKNOWN" and (include_unknown or (bad_page and _implicated(r))))]
    for r in picked:
        r["implicated"] = r["level"] == "UNKNOWN" and not include_unknown
    ips, domains, urls, hashes = [], [], [], {"md5": [], "sha1": [], "sha256": []}
    for r in picked:
        v = r["value"]
        if r["type"] == "ip":
            ips.append(v)
        elif r["type"] == "domain":
            domains.append(v.lower())
        elif r["type"] == "url":
            urls.append(v)
            host = url_host(v) or ""
            # Hunt the URL's host too, unless it is a shared platform (github.com, drive.google.com...)
            if host and not platform_of(host):
                if host.replace(".", "").isdigit() or ":" in host:
                    ips.append(host)
                else:
                    domains.append(host)
        elif r["type"] == "hash":
            h = v.lower()
            hashes.get({32: "md5", 40: "sha1", 64: "sha256"}.get(len(h), ""), []).append(h)
    uniq = lambda xs: list(dict.fromkeys(xs))
    return {"rows": picked, "ips": uniq(ips), "domains": uniq(domains), "urls": uniq(urls),
            "hashes": {k: uniq(v) for k, v in hashes.items()}}


def _empty(sel):
    return not (sel["ips"] or sel["domains"] or sel["urls"] or any(sel["hashes"].values()))


# ---------------------------------------------------------------- quoting

def _kql(values):
    return ", ".join('"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values)


def _spl(values):
    return ", ".join('"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"' for v in values)


def _yaml(v):
    return "'" + str(v).replace("'", "''") + "'"


# ---------------------------------------------------------------- KQL (Defender XDR / Sentinel)

def kql(sel, lookback="7d", email=None, asset=None, files=None):
    ago = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[0]
    parts = [f"// OpenSightCTI hunting queries. Generated {_now()}. Lookback: {ago}.",
             "// Microsoft Defender XDR advanced hunting tables; the Sentinel firewall query uses CommonSecurityLog.",
             "// Run each block separately."]
    if sel["ips"]:
        parts.append(f"""
// Devices that connected to the suspicious IPs
let iocIPs = dynamic([{_kql(sel["ips"])}]);
DeviceNetworkEvents
| where Timestamp > ago({ago})
| where RemoteIP in (iocIPs)
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Processes = make_set(InitiatingProcessFileName, 10), Users = make_set(InitiatingProcessAccountName, 10)
            by DeviceName, RemoteIP, RemotePort
| order by LastSeen desc

// Sentinel: firewall / proxy logs (CEF)
let iocIPs = dynamic([{_kql(sel["ips"])}]);
CommonSecurityLog
| where TimeGenerated > ago({ago})
| where DestinationIP in (iocIPs) or SourceIP in (iocIPs)
| summarize Events = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Actions = make_set(DeviceAction, 5)
            by SourceIP, DestinationIP, DestinationPort, DeviceVendor""")
    if sel["domains"]:
        parts.append(f"""
// Devices that contacted the suspicious domains (matches subdomains too)
let iocDomains = dynamic([{_kql(sel["domains"])}]);
DeviceNetworkEvents
| where Timestamp > ago({ago})
| where RemoteUrl has_any (iocDomains)
| summarize Connections = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),
            Processes = make_set(InitiatingProcessFileName, 10) by DeviceName, RemoteUrl, RemoteIP
| order by LastSeen desc""")
    if sel["urls"] or sel["domains"]:
        parts.append(f"""
// Users who clicked the links (Defender for Office 365 Safe Links)
let iocUrls = dynamic([{_kql(sel["urls"])}]);
let iocDomains = dynamic([{_kql(sel["domains"])}]);
UrlClickEvents
| where Timestamp > ago({ago})
| where Url in~ (iocUrls) or Url has_any (iocDomains)
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough, NetworkMessageId""")
    for algo, col in (("sha256", "SHA256"), ("sha1", "SHA1"), ("md5", "MD5")):
        if sel["hashes"][algo]:
            # Microsoft's own column notes: "This field is usually not populated: use the SHA1 column when available"
            note = ". Defender often leaves SHA256 empty, so no result is not proof: search the SHA1 or file name too" if algo == "sha256" else ""
            parts.append(f"""
// Files and processes matching the {algo.upper()} hashes{note}
let iocHashes = dynamic([{_kql(sel["hashes"][algo])}]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago({ago})
| where {col} in~ (iocHashes)
| extend Account = coalesce(AccountName, InitiatingProcessAccountName)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, {col}, ProcessCommandLine, InitiatingProcessFileName, Account
| order by Timestamp desc""")
    if email and (email.get("sender_domains") or email.get("sender_addresses") or email.get("subject")):
        conds = []
        if email.get("sender_domains"):
            doms = _kql(email["sender_domains"])
            conds.append(f"SenderFromDomain in~ ({doms}) or SenderMailFromDomain in~ ({doms})")
        if email.get("sender_addresses"):
            addrs = _kql(email["sender_addresses"])
            conds.append(f"SenderFromAddress in~ ({addrs}) or SenderMailFromAddress in~ ({addrs})")
        if email.get("subject"):
            conds.append(f'Subject == {_kql([email["subject"]])}')
        parts.append(f"""
// Other recipients of this email campaign (same sender domain, free-mail sender address, or same subject)
EmailEvents
| where Timestamp > ago({ago})
| where {" or ".join(conds)}
| project Timestamp, RecipientEmailAddress, SenderFromAddress, SenderIPv4, Subject, DeliveryAction, DeliveryLocation, NetworkMessageId
| order by Timestamp desc""")
    if len(parts) == 3:
        parts.append("\n// No malicious or suspicious indicators selected. Tick 'include unknown' to hunt the unknowns too.")
    parts += kql_files(files, ago)
    parts += kql_asset(asset, lookback) if asset else []
    return "\n".join(parts).strip() + "\n"


# ---------------------------------------------------------------- SPL (Splunk, CIM field names)

# Splunk's "stats ... by X" silently drops every event that has no X, and many log sources only fill in some of these
SPL_DEST = "| eval dest=coalesce(dest, dvc, ComputerName, Computer, host)"
SPL_SRC = "| eval src=coalesce(src, src_ip, ComputerName, Computer, host)"


# The comment that names a search goes after its first line: Splunk warns that a comment in front of the command that
# starts a search can make it fail.
def spl(sel, lookback="7d", email=None, asset=None, files=None):
    earliest = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[1]
    parts = [f"``` OpenSightCTI hunting searches. Generated {_now()}. Splunk 8.1 or newer. ```",
             "``` Run each block separately. Fields follow the Splunk CIM add-ons. Replace index=* with your own indexes: it is slow. ```"]
    if sel["ips"]:
        parts.append(f"""
index=* earliest={earliest} (dest_ip IN ({_spl(sel["ips"])}) OR src_ip IN ({_spl(sel["ips"])}))
``` Network traffic to or from the suspicious IPs ```
| fillnull value="unknown" src_ip dest_ip
| stats count min(_time) as first_seen max(_time) as last_seen values(action) as action values(dest_port) as dest_port by src_ip dest_ip
| convert ctime(first_seen) ctime(last_seen)""")
    if sel["domains"]:
        wild = sel["domains"] + ["*." + d for d in sel["domains"]]
        parts.append(f"""
index=* earliest={earliest} (query IN ({_spl(wild)}) OR url_domain IN ({_spl(wild)}) OR dest_host IN ({_spl(wild)}))
``` DNS lookups and web requests for the suspicious domains (subdomains included) ```
{SPL_SRC}
| stats count min(_time) as first_seen max(_time) as last_seen values(query) as query values(url) as url by src
| convert ctime(first_seen) ctime(last_seen)""")
    if sel["urls"]:
        parts.append(f"""
index=* earliest={earliest} url IN ({_spl(sel["urls"])})
``` Web requests for the exact URLs ```
{SPL_SRC}
| stats count min(_time) as first_seen max(_time) as last_seen values(user) as user by src url
| convert ctime(first_seen) ctime(last_seen)""")
    all_hashes = [h for v in sel["hashes"].values() for h in v]
    if all_hashes:
        sysmon = " OR ".join(f'Hashes="*{h}*"' for h in all_hashes)
        parts.append(f"""
index=* earliest={earliest} (file_hash IN ({_spl(all_hashes)}) OR {sysmon})
``` Files / processes with the suspicious hashes (CIM file_hash, plus Sysmon's Hashes field) ```
{SPL_DEST}
| stats count min(_time) as first_seen max(_time) as last_seen values(file_name) as file_name values(process) as process by dest
| convert ctime(first_seen) ctime(last_seen)""")
    if email and (email.get("sender_domains") or email.get("sender_addresses")):
        senders = ['"*@' + d + '"' for d in email.get("sender_domains") or []] + \
                  ['"' + a.replace('"', '') + '"' for a in email.get("sender_addresses") or []]
        parts.append(f"""
index=* earliest={earliest} (src_user IN ({", ".join(senders)}){(' OR subject=' + _spl([email["subject"]])) if email.get("subject") else ""})
``` Other recipients of this email campaign (CIM Email data model fields) ```
| fillnull value="unknown" src_user
| stats count values(recipient) as recipient values(subject) as subject by src_user""")
    if len(parts) == 2:
        parts.append("\n``` No malicious or suspicious indicators selected. Tick 'include unknown' to hunt the unknowns too. ```")
    parts += spl_files(files, earliest)
    parts += spl_asset(asset, lookback) if asset else []
    return "\n".join(parts).strip() + "\n"


# ---------------------------------------------------------------- files named in the alert (cti/files.py)

def _file_names(files):
    """(names to search, names of Windows programs seen in the wrong folder)"""
    ok = [f for f in files or [] if re.fullmatch(r"[^\\/:*?\"<>|\r\n`]{1,200}", f.get("name") or "")]
    uniq = lambda xs: list(dict.fromkeys(xs))
    return uniq([f["name"] for f in ok if f.get("mark") != "bad"]), uniq([f["name"] for f in ok if f.get("mark") == "bad"])


def kql_files(files, ago):
    names, disguised = _file_names(files)
    parts = []
    if names:
        parts.append(f"""
// Devices with the file names from the alert, or a command that mentions them (a name proves nothing: check hash and folder)
let fileNames = dynamic([{_kql(names)}]);
union DeviceProcessEvents, DeviceFileEvents, DeviceImageLoadEvents
| where Timestamp > ago({ago})
| where FileName in~ (fileNames) or ProcessCommandLine has_any (fileNames)
| summarize Events = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Folders = make_set(FolderPath, 10),
            Commands = make_set(ProcessCommandLine, 5), Hashes = make_set(coalesce(SHA1, SHA256), 10) by DeviceName, FileName
| order by LastSeen desc""")
    if disguised:
        parts.append(f"""
// Windows program names running from outside the Windows folder
let fileNames = dynamic([{_kql(disguised)}]);
union DeviceProcessEvents, DeviceFileEvents
| where Timestamp > ago({ago})
| where FileName in~ (fileNames) and not(FolderPath startswith "C:\\\\Windows\\\\")
| extend Account = coalesce(AccountName, InitiatingProcessAccountName)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA1, SHA256, ProcessCommandLine, Account
| order by Timestamp desc""")
    return parts


def spl_files(files, earliest):
    names, disguised = _file_names(files)
    parts = []
    if names:
        # A DLL or script is started by another program, so its name is in the command line (process), not in process_name
        inside = _spl([f"*{n}*" for n in names])
        parts.append(f"""
index=* earliest={earliest} (file_name IN ({_spl(names)}) OR process_name IN ({_spl(names)}) OR process IN ({inside}) OR CommandLine IN ({inside}) OR ImageLoaded IN ({inside}) OR TargetFilename IN ({inside}))
``` Computers with the file names from the alert, or a command that mentions them (a name proves nothing: check hash and folder) ```
{SPL_DEST}
| eval process=coalesce(process, CommandLine), file_path=coalesce(file_path, TargetFilename, ImageLoaded)
| stats count min(_time) as first_seen max(_time) as last_seen values(process) as process values(file_path) as file_path values(process_path) as process_path values(file_hash) as file_hash by dest
| convert ctime(first_seen) ctime(last_seen)""")
    if disguised:
        parts.append(f"""
index=* earliest={earliest} process_name IN ({_spl(disguised)}) process_path=* NOT process_path="C:\\\\Windows\\\\*"
``` Windows program names running from outside the Windows folder ```
{SPL_DEST}
| stats count min(_time) as first_seen max(_time) as last_seen values(process) as process by dest process_path
| convert ctime(first_seen) ctime(last_seen)""")
    return parts


# ---------------------------------------------------------------- Sigma

def sigma(sel, title="", behaviours=None, level="high"):
    """One Sigma rule per log source, separated by '---'."""
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    tags = sorted({"attack." + b["technique"].lower() for b in (behaviours or []) if b.get("technique")})
    base = (title or "OpenSightCTI triage").strip()[:80]
    level = level if level in ("informational", "low", "medium", "high", "critical") else "high"

    def rule(suffix, description, logsource, selections, condition, fps):
        lines = [f"title: {_yaml(base + ' - ' + suffix)}", f"id: {uuid.uuid4()}", "status: experimental",
                 f"description: {_yaml(description)}", "author: OpenSightCTI analyst", f"date: {today}"]
        if tags:
            lines.append("tags:")
            lines += [f"    - {t}" for t in tags]
        lines.append("logsource:")
        lines += [f"    {k}: {v}" for k, v in logsource.items()]
        lines.append("detection:")
        for name, fields in selections.items():
            lines.append(f"    {name}:")
            for field, values in fields.items():
                lines.append(f"        {field}:")
                lines += [f"            - {_yaml(v)}" for v in values]
        lines += [f"    condition: {condition}", "falsepositives:"] + [f"    - {_yaml(f)}" for f in fps] + [f"level: {level}"]
        return "\n".join(lines)

    rules = []
    if sel["ips"]:
        rules.append(rule("network connection to IOC IPs", "Outbound connection to IP addresses identified during triage.",
                          {"category": "network_connection", "product": "windows"},
                          {"selection": {"DestinationIp": sel["ips"]}}, "selection",
                          ["Shared hosting or CDN addresses reused by legitimate sites"]))
    if sel["domains"]:
        rules.append(rule("DNS query for IOC domains", "DNS lookup of domains (or their subdomains) identified during triage.",
                          {"category": "dns_query", "product": "windows"},
                          {"selection_exact": {"QueryName": sel["domains"]},
                           "selection_sub": {"QueryName|endswith": ["." + d for d in sel["domains"]]}},
                          "1 of selection_*", ["Domains re-registered by a new, legitimate owner"]))
        rules.append(rule("proxy request to IOC domains", "Web proxy request to domains identified during triage.",
                          {"category": "proxy"},
                          {"selection_exact": {"cs-host": sel["domains"]},
                           "selection_sub": {"cs-host|endswith": ["." + d for d in sel["domains"]]}},
                          "1 of selection_*", ["Domains re-registered by a new, legitimate owner"]))
    hash_values = [f"{algo.upper()}={h.upper()}" for algo in ("sha256", "sha1", "md5") for h in sel["hashes"][algo]]
    if hash_values:
        rules.append(rule("process with IOC hash", "Process started from a file whose hash was identified during triage (Sysmon Hashes field).",
                          {"category": "process_creation", "product": "windows"},
                          {"selection": {"Hashes|contains": hash_values}}, "selection", ["Unlikely"]))
    if not rules:
        return "# No malicious or suspicious IPs, domains or hashes selected. Tick 'include unknown' to include the unknowns.\n"
    note = ("# Sigma rules generated by OpenSightCTI. Convert with sigma-cli, e.g.:\n"
            "#   sigma convert -t splunk -p sysmon rules.yml\n"
            "# URLs are hunted through their hosts (proxy / DNS rules); exact-URL matching varies too much between proxies.\n")
    return note + "\n---\n".join(rules) + "\n"


# ---------------------------------------------------------------- CSV / defanged

def _cell(v):
    """Spreadsheets run cells that start with = + - @ as formulas; a leading apostrophe keeps them text."""
    v = str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


def to_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "defanged", "verdict", "score", "basis", "reasons", "role"])
    for r in _clean_rows(rows):
        w.writerow([r["type"], _cell(r["value"]), _cell(defang(r["value"], r["type"])), r["level"], r.get("score") if r.get("score") is not None else "",
                    _cell(r.get("basis") or ""), _cell(" | ".join(r.get("reasons") or [])), _cell(", ".join(r.get("roles") or []))])
    return buf.getvalue()


def defanged_list(rows, include_unknown=False, page_level=None):
    picked = select(rows, include_unknown, page_level)["rows"]
    if not picked:
        return "No malicious or suspicious indicators.\n"
    out = []
    for level in LEVELS:
        group = [r for r in picked if r["level"] == level]
        if group:
            out.append(f"{level}:")
            out += [f"  {r['type']:6} {defang(r['value'], r['type'])}" for r in group]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- affected asset (host / user / time)
# Read from common alert field names. These are the VICTIM's details: used only for the local host / user
# queries and the ticket, never sent to any outside service (the Gemini draft strips them).

# key must start a field (not "?user=" inside a URL); quoted values run to the quote, bare values to whitespace
_FIELD = (r'(?im)(?:^|[\s{{,;(])["\']?(?:{keys})["\']?\s*[:=]\s*'
          r'(?:"([^"\r\n]{{1,120}})"|\'([^\'\r\n]{{1,120}})\'|([^\s"\',{{}}\]]{{1,120}}))')
_TIME_VALUE = r'(\d{{4}}-\d{{2}}-\d{{2}}[T ]\d{{2}}:\d{{2}}(?::\d{{2}})?(?:\.\d+)?(?:Z|[+-]\d{{2}}:?\d{{2}})?)'
STRONG_HOST_KEYS = (r"host_?name|computer_?name|computer|device_?name|endpoint|workstation|machine_?name|"
                    r"agent\.hostname|host\.name|dvc_host")
WEAK_HOST_KEYS = r"host|device|dvc"   # also used for web hosts in proxy / firewall logs: internal names only
USER_KEYS = (r"user_?name|user\.name|user|account_?name|account|target_?user_?name|subject_?user_?name|"
             r"logon_?user|initiating_?process_?account_?name")
IP_KEYS = r"internal_?ip|src_?ip|source_?ip|source\.ip|local_?ip|client_?ip|host[._]?ip|device_?ip|ip_?address"
TIME_KEYS = (r"@timestamp|timestamp|_time|utc_?time|event_?time|time_?generated|detect(?:ed|ion)_?(?:at|time)|"
             r"created_?at|created[ _]utc|alert_?time|first_?seen|time")
INTERNAL_SUFFIXES = (".local", ".internal", ".lan", ".corp", ".home", ".intranet", ".localdomain", ".ad")


def _first(keys, text, ok):
    for m in re.finditer(_FIELD.format(keys=keys), text or ""):
        value = next(g for g in m.groups() if g is not None).strip().rstrip(".;")
        if value and ok(value):
            return value
    return ""


def _hostname(v):
    return re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,99}", v.lower()) is not None and not _is_ip(v)


def _is_internal_host(v):
    # "host=www.google.com" in a firewall log is the destination, not the affected machine
    return _hostname(v) and ("." not in v or v.lower().endswith(INTERNAL_SUFFIXES))


def _is_ip(v):
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


def _is_private_ip(v):
    try:
        return ipaddress.ip_address(v).is_private
    except ValueError:
        return False


def parse_time(value):
    """ISO-8601-ish alert time -> aware UTC datetime, or None."""
    v = (value or "").strip().replace(" ", "T", 1)
    if not re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}", v):
        return None
    v = re.sub(r"Z$", "+00:00", v)
    v = re.sub(r"(\.\d{6})\d+", r"\1", v)  # trim nanoseconds
    try:
        t = datetime.fromisoformat(v)
    except ValueError:
        return None
    if not 1990 <= t.year <= 2100:      # "0001-01-01" is how some products write "no time"
        return None
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def alert_asset(text):
    """Best-effort affected host / user / internal IP / alert time from a pasted alert. Empty strings if absent."""
    user = _first(USER_KEYS, text, lambda v: re.fullmatch(r"[\w.\\@$ -]{1,100}", v.replace("\\\\", "\\")) is not None)
    m = re.search(r'(?im)(?:^|[\s{,;(])["\']?(?:' + TIME_KEYS + r')["\']?\s*[:=]\s*["\']?' + _TIME_VALUE.replace("{{", "{").replace("}}", "}"), text or "")
    when = m.group(1) if m and parse_time(m.group(1)) else ""
    host = _first(STRONG_HOST_KEYS, text, _hostname) or _first(WEAK_HOST_KEYS, text, _is_internal_host)
    return {"host": host,
            "user": user.replace("\\\\", "\\"),
            "ip": _first(IP_KEYS, text, _is_private_ip),
            "time": parse_time(when).strftime("%Y-%m-%dT%H:%M:%SZ") if when else ""}


def clean_asset(asset):
    """Validate the (analyst-editable) asset fields before they go into queries."""
    asset = asset if isinstance(asset, dict) else {}
    out = {k: str(asset.get(k) or "").strip()[:6000] for k in ("host", "user", "ip", "time")}
    # An incident has several, separated by commas. Quotes or line breaks could change what the hunting query does
    out["host"] = ", ".join(h for h in split_names(out["host"]) if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", h))
    out["user"] = ", ".join(u for u in split_names(out["user"]) if re.fullmatch(r"[\w.\\@$ '-]{1,120}", u))
    out["ip"] = ", ".join(str(ipaddress.ip_address(i)) for i in split_names(out["ip"]) if _is_ip(i))
    times = [t.strftime("%Y-%m-%dT%H:%M:%SZ") for t in alert_span(out["time"])]
    out["time"] = " to ".join(dict.fromkeys(times))
    return out


def split_names(value):
    """"WKS-044, FS01" -> both names, each once."""
    return list(dict.fromkeys(v.strip() for v in re.split(r"[,;]", value or "") if v.strip()))[:60]


def alert_span(value):
    """"time" or "first to last" -> [first, last] in UTC, or [] when it is not a time."""
    times = [t for t in (parse_time(v) for v in re.split(r"\s+to\s+", (value or "").strip(), maxsplit=1)) if t]
    return [min(times), max(times)] if times else []


def _account(user):
    """CORP\\j.tan or j.tan@corp.com -> j.tan (the form EDR / Windows logs use)."""
    return user.split("\\")[-1].split("@")[0].strip()


def _short_host(host):
    return host.split(".")[0]


WINDOW_HOURS = 1


def kql_asset(asset, lookback="7d"):
    hosts, users, ips = ([_short_host(h) for h in split_names(asset["host"])], [_account(u) for u in split_names(asset["user"])], split_names(asset["ip"]))
    host, user, ip, span_ = asset["host"], ", ".join(users), asset["ip"], alert_span(asset["time"])
    if not (host or user or ip):
        return []
    ago = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[0]
    when = span_[0] if span_ else None
    if when and span_[1] > when:
        tdef = f"let first = datetime({when.strftime('%Y-%m-%dT%H:%M:%SZ')});\nlet last = datetime({span_[1].strftime('%Y-%m-%dT%H:%M:%SZ')});\n"
        window = f"Timestamp between ((first - {WINDOW_HOURS}h) .. (last + {WINDOW_HOURS}h))"
        span = f"from {WINDOW_HOURS} hour before the first alert to {WINDOW_HOURS} hour after the last"
    elif when:
        tdef = f"let t = datetime({when.strftime('%Y-%m-%dT%H:%M:%SZ')});\n"
        window = f"Timestamp between ((t - {WINDOW_HOURS}h) .. (t + {WINDOW_HOURS}h))"
        span = f"{WINDOW_HOURS} hour before and after the alert"
    else:
        tdef, window, span = "", "Timestamp > ago(1d)", "last 24 hours (no alert time given)"
    parts = ["\n// ===== Affected host and user (from the alert) ====="]
    if len(hosts) > 1:
        host_line = f'| where tostring(split(DeviceName, ".")[0]) in~ ({_kql(hosts)})'
    elif host:
        host_line = f"| where DeviceName =~ {_kql(hosts)} or DeviceName startswith {_kql([hosts[0] + '.'])}"
    if host:
        parts.append(f"""
// What {', '.join(hosts)} did around the alert (programs, files, DLLs, network, registry, logons): {span}
{tdef}union DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceImageLoadEvents, DeviceLogonEvents
| where {window}
{host_line}
| extend Account = coalesce(AccountName, InitiatingProcessAccountName)
| project Timestamp, ActionType, FileName, ProcessCommandLine, RemoteIP, RemoteUrl, FolderPath, RegistryKey, RegistryValueName,
          RegistryValueData, LogonType, InitiatingProcessFileName, InitiatingProcessCommandLine, Account
| order by Timestamp asc""")
    if user:
        parts.append(f"""
// Where else {user} logged on (spot lateral movement or a stolen account)
DeviceLogonEvents
| where Timestamp > ago({ago})
| where AccountName {'=~ ' + _kql(users) if len(users) == 1 else 'in~ (' + _kql(users) + ')'}
| summarize Logons = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), LogonTypes = make_set(LogonType, 5),
            FromIPs = make_set(RemoteIP, 10) by DeviceName, ActionType
| order by LastSeen desc""")
    if ip:
        parts.append(f"""
// Sentinel: firewall view of {ip} around the alert: {span}
{tdef.replace("Timestamp", "TimeGenerated")}CommonSecurityLog
| where {window.replace("Timestamp", "TimeGenerated")}
| where {f'SourceIP == {_kql(ips)} or DestinationIP == {_kql(ips)}' if len(ips) == 1 else f'SourceIP in ({_kql(ips)}) or DestinationIP in ({_kql(ips)})'}
| summarize Events = count(), Ports = make_set(DestinationPort, 10), Actions = make_set(DeviceAction, 5) by SourceIP, DestinationIP, DeviceVendor
| order by Events desc""")
    return parts


BACKSLASHES = "\\" * 2


def _spl_value(v):
    return f'"{v}"'


def spl_asset(asset, lookback="7d"):
    hosts, users, ips = ([_short_host(h) for h in split_names(asset["host"])], [_account(u) for u in split_names(asset["user"])], split_names(asset["ip"]))
    host, user, ip, span_ = asset["host"], ", ".join(users), asset["ip"], alert_span(asset["time"])
    if not (host or user or ip):
        return []
    earliest = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[1]
    if span_:
        first, last = span_
        e, l = int(first.timestamp()) - WINDOW_HOURS * 3600, int(last.timestamp()) + WINDOW_HOURS * 3600
        window = f"earliest={e} latest={l}"
        when = first.strftime("%Y-%m-%d %H:%M UTC")
        span = (f"{WINDOW_HOURS} hour before and after {when}" if first == last else
                f"from {WINDOW_HOURS} hour before {when} to {WINDOW_HOURS} hour after {last.strftime('%Y-%m-%d %H:%M UTC')}") + " (epoch times)"
    else:
        window, span = "earliest=-24h", "last 24 hours (no alert time given)"
    parts = ["\n``` ===== Affected host and user (from the alert) ===== ```"]
    if host or ip:
        h = ", ".join(hosts)
        names = ", ".join(f'"{x}", "{x}.*"' for x in hosts)
        conds = [f'{f} IN ({names})' for f in ("host", "dest", "src", "dvc", "ComputerName")] if host else []
        conds += [f'{f}="{ip}"' if len(ips) == 1 else f'{f} IN ({", ".join(_spl_value(i) for i in ips)})' for f in ("src_ip", "src", "dest_ip", "dest")] if ip else []
        parts.append(f"""
index=* {window} ({" OR ".join(conds)})
``` Everything logged about {h or ip} around the alert: {span} ```
| eval process=coalesce(process, CommandLine), dest_ip=coalesce(dest_ip, dest)
| table _time sourcetype host src dest_ip dest_port user process file_path query url action
| sort 0 _time""")
    if user:
        parts.append(f"""
index=* earliest={earliest} ({" OR ".join(f'user="{u}" OR user="*{BACKSLASHES}{u}" OR user="{u}@*"' for u in users)}) (tag=authentication OR EventCode=4624 OR EventCode=4625)
``` Where else {user} logged on (CIM Authentication fields) ```
{SPL_DEST}
| stats count min(_time) as first_seen max(_time) as last_seen values(action) as action values(src) as src by dest
| convert ctime(first_seen) ctime(last_seen)""")
    return parts


def asset_lines(asset):
    rows = [("Host", asset["host"]), ("User", asset["user"]), ("Internal IP", asset["ip"]), ("Alert time", asset["time"])]
    return [f"  {k + ':':16}{v}" for k, v in rows if v]


# ---------------------------------------------------------------- ticket

def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _actions(ctx, sel):
    acts = []
    verdict = ctx.get("verdict", "undecided")
    if verdict == "false_positive":
        acts.append("Close as false positive. If it keeps firing, tune the detection or allowlist the specific benign indicator.")
        return acts
    if verdict == "benign_true_positive":
        acts.append("Close as benign true positive; record who authorised the activity.")
        return acts
    techniques = {b.get("technique") for b in ctx.get("behaviours", [])}
    if ctx.get("kind") == "email" and ctx.get("level") in ("MALICIOUS", "SUSPICIOUS"):
        email = ctx.get("email") or {}
        links, files = bool(sel["urls"]), bool(email.get("attachments"))
        acts.append("Search for and purge this message from every mailbox (same sender / subject: see the KQL / SPL export).")
        if email.get("sender_domains") or links:
            acts.append("Block " + " and ".join(["the sender domain(s)"] * bool(email.get("sender_domains"))
                                                + ["the link domains"] * links) + " at the mail gateway.")
        if email.get("sender_addresses"):
            acts.append("Block the exact free-mail address(es), not the whole mail service: "
                        + ", ".join(defang(a, "email") for a in email["sender_addresses"][:5]) + ".")
        if links or files:
            acts.append("Check who " + " or ".join(["clicked the links (UrlClickEvents query)"] * links + ["opened the attachment"] * files)
                        + "; reset credentials for anyone who entered them.")
        else:
            acts.append("Ask the recipients whether anyone replied or acted on it, for example by sending money or details.")
    from . import blocking
    block = blocking.split(sel)
    if block["ips"] or block["domains"]:
        some = [defang(v, "ip") for v in block["ips"]] + [defang(v, "domain") for v in block["domains"]]
        acts.append(f"Block at the firewall / proxy / DNS: {', '.join(some[:6])}{f' and {len(some) - 6} more' if len(some) > 6 else ''}.")
    if block["shared"]:
        acts.append(blocking.advice(block["shared"]))
    if any(sel["hashes"].values()):
        acts.append("Search EDR for the file hash(es) on all devices and quarantine any copies.")
    if "T1204.002" in techniques:
        acts.append("Isolate the affected host and collect the malicious document for analysis.")
    if techniques & {"T1053.005", "T1547.001"}:
        acts.append("Look for and remove persistence (scheduled tasks / Run keys) created by the commands.")
    if techniques & {"T1562.001"}:
        acts.append("Verify Microsoft Defender / AMSI are back in a healthy state on the host.")
    if techniques & {"T1003.001"}:
        acts.append("Assume credentials on the host are compromised: reset passwords for users who logged on to it.")
    if "T1490" in techniques:
        acts.append("Treat as possible ransomware precursor: isolate the host and check backups.")
    asset = clean_asset(ctx.get("asset"))
    if asset["host"] and verdict in ("true_positive", "escalate"):
        acts.append(f"Isolate {asset['host']} in EDR while the investigation runs.")
    if asset["host"] or asset["user"]:
        acts.append("Review the host timeline / user logon queries (KQL / SPL export) for what happened before and after the alert.")
    if not _empty(sel):
        acts.append("Hunt for other hosts that contacted these indicators (queries in the KQL / SPL / Sigma export).")
    if any(r["level"] == "UNKNOWN" for r in _clean_rows(ctx.get("rows"))):
        acts.append("Enrich the remaining unknown indicators before closing.")
    if not acts:
        acts.append("No action needed beyond documenting the review.")
    return acts


def ticket(ctx):
    rows = _clean_rows(ctx.get("rows"))
    sel = select(rows, ctx.get("include_unknown"), ctx.get("level"))
    kind = {"email": "Email analysis", "incident": "Incident"}.get(ctx.get("kind"), "Alert triage")
    level = ctx.get("level") or "UNKNOWN"
    email = ctx.get("email") or {}
    title = ctx.get("title") or (email.get("subject") if kind == "Email analysis" else "") or "Untitled alert"
    lines = [f"[{kind}] {title}", "=" * min(80, len(title) + len(kind) + 3),
             f"Tool verdict:     {level}",
             f"Analyst verdict:  {VERDICTS.get(ctx.get('verdict', 'undecided'), VERDICTS['undecided'])}",
             f"Severity:         {ctx.get('severity') or '-'}",
             f"Reviewed:         {_now()}", "", "SUMMARY", ctx.get("headline") or "-"]
    asset = clean_asset(ctx.get("asset"))
    if any(asset.values()):
        lines += ["", "AFFECTED ASSET"] + asset_lines(asset)
    if email:
        lines += ["", "EMAIL"]
        for label, key in (("From", "from"), ("Reply-To", "reply_to"), ("Subject", "subject"), ("Date", "date"),
                           ("Originating IP", "origin_ip"), ("Attachments", "attachments")):
            if email.get(key):
                value = email[key] if isinstance(email[key], str) else ", ".join(email[key])
                lines.append(f"  {label + ':':16}{value}")
    if ctx.get("findings"):
        lines += ["", "RED FLAGS"]
        lines += [f"  [{f.get('severity', '').upper()}] {f.get('title')}: {f.get('detail')}" for f in ctx["findings"][:15]]
    if ctx.get("timeline"):
        lines += ["", "TIMELINE (UTC)"] + [f"  {x}" for x in ctx["timeline"]]
    if ctx.get("reported"):
        lines += ["", "WHAT THE ALERT REPORTS" if kind != "Incident" else "WHAT THE ALERTS REPORT"] + [f"  {x}" for x in ctx["reported"]]
    if ctx.get("behaviours"):
        lines += ["", "ATTACKER BEHAVIOUR (MITRE ATT&CK)"]
        lines += [f"  {b.get('technique')}  {b.get('label')}" for b in ctx["behaviours"]]
    lines += ["", "INDICATORS (defanged)"]
    shown = sel["rows"]
    if shown:
        for r in shown[:40]:
            why = (r.get("reasons") or [r.get("basis") or ""])[0]
            if r.get("implicated"):
                why = "Not known yet, included because " + ("it was hidden inside the encoded commands" if r.get("hidden")
                                                            else "it is part of this phishing email")
            role = f" [{', '.join(r['roles'])}]" if r.get("roles") else ""
            lines.append(f"  {r['level']:10} {r['type']:6} {defang(r['value'], r['type'])}{role}")
            if why:
                lines.append(f"             {why[:160]}")
        if len(shown) > 40:
            lines.append(f"  ... and {len(shown) - 40} more (see CSV export)")
    else:
        lines.append("  None malicious or suspicious.")
    counts = {lvl: sum(1 for r in rows if r["level"] == lvl) for lvl in LEVELS}
    lines.append(f"  Totals: {counts['MALICIOUS']} malicious, {counts['SUSPICIOUS']} suspicious, {counts['UNKNOWN']} unknown, "
                 f"{counts['CLEAN']} clean / known infrastructure")
    if ctx.get("files"):
        lines += ["", "FILES TO CHECK"]
        for f in ctx["files"]:
            lines += [f"  {f.get('path') or f.get('name')}", f"             {f.get('note')}"]
    lines += ["", "RECOMMENDED ACTIONS"] + [f"  {i}. {a}" for i, a in enumerate(_actions({**ctx, "rows": rows}, sel), 1)]
    from .playbooks import ticket_lines
    lines += ticket_lines(ctx.get("playbook"))
    if (ctx.get("notes") or "").strip():
        lines += ["", "ANALYST NOTES", "  " + ctx["notes"].strip().replace("\n", "\n  ")]
    lines += ["", "Generated with OpenSightCTI. Verdicts combine local blocklists, collected threat reports and live lookups."]
    return "\n".join(lines) + "\n"


def _md(v, limit=300):
    """Text from the alert, made safe for a Markdown file: no links to click, no formatting or HTML of its own."""
    v = re.sub(r"\s+", " ", str(v or ""))[:limit].strip()
    v = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", v).replace("](", "] (")
    return re.sub(r"([*`<])", r"\\\1", v)


def playbook_file(ctx):
    """The checklist as a Markdown file: readable in any text editor, tickable boxes in GitHub, GitLab, Obsidian..."""
    pb = ctx.get("playbook")
    if not isinstance(pb, dict) or not isinstance(pb.get("steps"), list):
        return ""
    steps = [s for s in pb["steps"] if isinstance(s, dict)][:60]
    asset = clean_asset(ctx.get("asset"))
    title = ctx.get("title") or (ctx.get("email") or {}).get("subject") or "Untitled alert"
    facts = [("Alert", title), ("Tool verdict", ctx.get("level") or "UNKNOWN"),
             ("Analyst verdict", VERDICTS.get(ctx.get("verdict", "undecided"), VERDICTS["undecided"])),
             ("Severity", ctx.get("severity")), ("Host", asset["host"]), ("User", asset["user"]),
             ("Internal IP", asset["ip"]), ("Alert time", asset["time"]), ("Exported", _now())]
    lines = [f"# Response playbook: {_md(pb.get('title'), 80)}", ""]
    lines += [f"- **{k}:** {_md(v)}" for k, v in facts if v]
    lines += ["", f"{sum(1 for s in steps if s.get('done'))} of {len(steps)} steps done."]
    phase, n = None, 0
    for s in steps:
        if s.get("phase") != phase:
            phase, n = s.get("phase"), n + 1
            lines += ["", f"## {n}. {_md(phase, 40)}", ""]
        extra = (" **(do first)**" if s.get("critical") else "") + (" (AI-suggested)" if s.get("ai") else "") \
            + (" (search below)" if s.get("query") in ("kql", "spl") else "")
        lines.append(f"- [{'x' if s.get('done') else ' '}] {_md(s.get('text'), 600)}{extra}")
    if (ctx.get("notes") or "").strip():
        lines += ["", "## Analyst notes", ""] + [_md(l, 2000) + "  " for l in ctx["notes"].strip().splitlines()]
    sel = select(ctx.get("rows"), ctx.get("include_unknown"), ctx.get("level"))
    args = (sel, ctx.get("lookback", "7d"), ctx.get("email") or None, asset)
    wanted = {s.get("query") for s in steps}
    for key, name, make in (("kql", "KQL (Defender / Sentinel)", kql), ("spl", "Splunk SPL", spl)):
        if key in wanted:   # four backquotes around it, because Splunk comments use three
            lines += ["", f"## Searches: {name}", "", f"````{key}", make(*args, files=ctx.get("files")).strip(), "````"]
    return "\n".join(lines) + "\n"


SEVERITY_TO_SIGMA = {"Critical": "critical", "High": "high", "Medium": "medium", "Low": "low", "Informational": "informational"}


def build_all(ctx):
    """ctx: kind, title, level, headline, rows, behaviours, findings, email, verdict, severity, notes,
    include_unknown, lookback. Returns every export format as text."""
    sel = select(ctx.get("rows"), ctx.get("include_unknown"), ctx.get("level"))
    email = ctx.get("email") or None
    asset = clean_asset(ctx.get("asset"))
    return {
        "ticket": ticket(ctx),
        "playbook": playbook_file(ctx),
        "kql": kql(sel, ctx.get("lookback", "7d"), email, asset, files=ctx.get("files")),
        "spl": spl(sel, ctx.get("lookback", "7d"), email, asset, files=ctx.get("files")),
        "sigma": sigma(sel, ctx.get("title") or (email or {}).get("subject") or "", ctx.get("behaviours"),
                       SEVERITY_TO_SIGMA.get(ctx.get("severity"), "high")),
        "csv": to_csv(ctx.get("rows")),
        "defanged": defanged_list(ctx.get("rows"), ctx.get("include_unknown"), ctx.get("level")),
        "asset": any(asset.values()),
        "counts": {"ips": len(sel["ips"]), "domains": len(sel["domains"]), "urls": len(sel["urls"]),
                   "hashes": sum(len(v) for v in sel["hashes"].values())},
    }
