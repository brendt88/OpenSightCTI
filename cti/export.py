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
from urllib.parse import urlsplit

from .extract import defang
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
            host = (urlsplit(v).hostname or "").lower()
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

def kql(sel, lookback="7d", email=None, asset=None):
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
            parts.append(f"""
// Files and processes matching the {algo.upper()} hashes
let iocHashes = dynamic([{_kql(sel["hashes"][algo])}]);
union DeviceFileEvents, DeviceProcessEvents, DeviceImageLoadEvents
| where Timestamp > ago({ago})
| where {col} in (iocHashes)
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, {col}, ProcessCommandLine, InitiatingProcessFileName, AccountName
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
    parts += kql_asset(asset, lookback) if asset else []
    return "\n".join(parts).strip() + "\n"


# ---------------------------------------------------------------- SPL (Splunk, CIM field names)

def spl(sel, lookback="7d", email=None, asset=None):
    earliest = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[1]
    parts = [f"``` OpenSightCTI hunting searches. Generated {_now()}. Uses Splunk CIM field names: set index / sourcetype for your environment. ```"]
    if sel["ips"]:
        parts.append(f"""
``` Network traffic to or from the suspicious IPs ```
index=* earliest={earliest} (dest_ip IN ({_spl(sel["ips"])}) OR src_ip IN ({_spl(sel["ips"])}))
| stats count min(_time) as first_seen max(_time) as last_seen values(action) as action values(dest_port) as dest_port by src_ip dest_ip
| convert ctime(first_seen) ctime(last_seen)""")
    if sel["domains"]:
        wild = sel["domains"] + ["*." + d for d in sel["domains"]]
        parts.append(f"""
``` DNS lookups and web requests for the suspicious domains (subdomains included) ```
index=* earliest={earliest} (query IN ({_spl(wild)}) OR url_domain IN ({_spl(wild)}) OR dest_host IN ({_spl(wild)}))
| stats count min(_time) as first_seen max(_time) as last_seen values(query) as query values(url) as url by src
| convert ctime(first_seen) ctime(last_seen)""")
    if sel["urls"]:
        parts.append(f"""
``` Web requests for the exact URLs ```
index=* earliest={earliest} url IN ({_spl(sel["urls"])})
| stats count min(_time) as first_seen max(_time) as last_seen values(user) as user by src url
| convert ctime(first_seen) ctime(last_seen)""")
    all_hashes = [h for v in sel["hashes"].values() for h in v]
    if all_hashes:
        sysmon = " OR ".join(f'Hashes="*{h}*"' for h in all_hashes)
        parts.append(f"""
``` Files / processes with the suspicious hashes (CIM file_hash, plus Sysmon's Hashes field) ```
index=* earliest={earliest} (file_hash IN ({_spl(all_hashes)}) OR {sysmon})
| stats count min(_time) as first_seen max(_time) as last_seen values(file_name) as file_name values(process) as process by dest
| convert ctime(first_seen) ctime(last_seen)""")
    if email and (email.get("sender_domains") or email.get("sender_addresses")):
        senders = ['"*@' + d + '"' for d in email.get("sender_domains") or []] + \
                  ['"' + a.replace('"', '') + '"' for a in email.get("sender_addresses") or []]
        parts.append(f"""
``` Other recipients of this email campaign (CIM Email data model fields) ```
index=* earliest={earliest} (src_user IN ({", ".join(senders)}){(' OR subject=' + _spl([email["subject"]])) if email.get("subject") else ""})
| stats count values(recipient) as recipient values(subject) as subject by src_user""")
    if len(parts) == 1:
        parts.append("\n``` No malicious or suspicious indicators selected. Tick 'include unknown' to hunt the unknowns too. ```")
    parts += spl_asset(asset, lookback) if asset else []
    return "\n".join(parts).strip() + "\n"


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

def to_csv(rows):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["type", "value", "defanged", "verdict", "score", "basis", "reasons", "role"])
    for r in _clean_rows(rows):
        w.writerow([r["type"], r["value"], defang(r["value"], r["type"]), r["level"], r.get("score") if r.get("score") is not None else "",
                    r.get("basis") or "", " | ".join(r.get("reasons") or []), ", ".join(r.get("roles") or [])])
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
IP_KEYS = r"internal_?ip|src_?ip|source_?ip|source\.ip|local_?ip|client_?ip|host_?ip|device_?ip|ip_?address"
TIME_KEYS = (r"@timestamp|timestamp|_time|utc_?time|event_?time|time_?generated|detect(?:ed|ion)_?(?:at|time)|"
             r"created_?at|alert_?time|first_?seen|time")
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
    out = {k: str(asset.get(k) or "").strip()[:120] for k in ("host", "user", "ip", "time")}
    if out["host"] and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", out["host"]):
        out["host"] = ""
    if out["ip"]:
        try:
            out["ip"] = str(ipaddress.ip_address(out["ip"]))
        except ValueError:
            out["ip"] = ""
    t = parse_time(out["time"])
    out["time"] = t.strftime("%Y-%m-%dT%H:%M:%SZ") if t else ""
    return out


def _account(user):
    """CORP\\j.tan or j.tan@corp.com -> j.tan (the form EDR / Windows logs use)."""
    return user.split("\\")[-1].split("@")[0].strip()


def _short_host(host):
    return host.split(".")[0]


WINDOW_HOURS = 1


def kql_asset(asset, lookback="7d"):
    host, user, ip, when = asset["host"], _account(asset["user"]), asset["ip"], parse_time(asset["time"])
    if not (host or user or ip):
        return []
    ago = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[0]
    if when:
        tdef = f"let t = datetime({when.strftime('%Y-%m-%dT%H:%M:%SZ')});\n"
        window = f"Timestamp between ((t - {WINDOW_HOURS}h) .. (t + {WINDOW_HOURS}h))"
        span = f"{WINDOW_HOURS} hour before and after the alert"
    else:
        tdef, window, span = "", "Timestamp > ago(1d)", "last 24 hours (no alert time given)"
    parts = ["\n// ===== Affected host and user (from the alert) ====="]
    if host:
        parts.append(f"""
// Everything {_short_host(host)} did around the alert: {span}
{tdef}union DeviceProcessEvents, DeviceNetworkEvents, DeviceFileEvents, DeviceRegistryEvents
| where {window}
| where DeviceName startswith {_kql([_short_host(host)])}
| project Timestamp, ActionType, FileName, ProcessCommandLine, RemoteIP, RemoteUrl, FolderPath, RegistryKey,
          InitiatingProcessFileName, InitiatingProcessCommandLine, AccountName
| order by Timestamp asc""")
    if user:
        parts.append(f"""
// Where else {user} logged on (spot lateral movement or a stolen account)
DeviceLogonEvents
| where Timestamp > ago({ago})
| where AccountName =~ {_kql([user])}
| summarize Logons = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), LogonTypes = make_set(LogonType, 5),
            FromIPs = make_set(RemoteIP, 10) by DeviceName, ActionType
| order by LastSeen desc""")
    if ip:
        parts.append(f"""
// Sentinel: firewall view of {ip} around the alert: {span}
{tdef.replace("Timestamp", "TimeGenerated")}CommonSecurityLog
| where {window.replace("Timestamp", "TimeGenerated")}
| where SourceIP == {_kql([ip])}
| summarize Events = count(), Ports = make_set(DestinationPort, 10), Actions = make_set(DeviceAction, 5) by DestinationIP, DeviceVendor
| order by Events desc""")
    return parts


def spl_asset(asset, lookback="7d"):
    host, user, ip, when = asset["host"], _account(asset["user"]), asset["ip"], parse_time(asset["time"])
    if not (host or user or ip):
        return []
    earliest = LOOKBACKS.get(lookback, LOOKBACKS["7d"])[1]
    if when:
        e, l = int(when.timestamp()) - WINDOW_HOURS * 3600, int(when.timestamp()) + WINDOW_HOURS * 3600
        window = f"earliest={e} latest={l}"
        span = f"{WINDOW_HOURS} hour before and after {when.strftime('%Y-%m-%d %H:%M UTC')} (epoch times)"
    else:
        window, span = "earliest=-24h", "last 24 hours (no alert time given)"
    parts = ["\n``` ===== Affected host and user (from the alert) ===== ```"]
    if host or ip:
        h = _short_host(host)
        conds = [f'{f}="{h}*"' for f in ("host", "dest", "src", "dvc", "ComputerName")] if host else []
        conds += [f'{f}="{ip}"' for f in ("src_ip", "src", "dest_ip")] if ip else []
        parts.append(f"""
``` Everything seen from {h or ip} around the alert: {span} ```
index=* {window} ({" OR ".join(conds)})
| table _time sourcetype host src dest user process CommandLine url action
| sort _time""")
    if user:
        parts.append(f"""
``` Where else {user} logged on (CIM Authentication fields) ```
index=* earliest={earliest} (user="{user}" OR user="*\\\\{user}" OR user="{user}@*") (tag=authentication OR EventCode=4624 OR EventCode=4625)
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
        acts.append("Search for and purge this message from every mailbox (same sender domain / subject: see the KQL / SPL export).")
        acts.append("Block the sender domain(s) and the link domains at the mail gateway.")
        acts.append("Check who clicked the links or opened the attachment (UrlClickEvents query); reset credentials for anyone who entered them.")
    if sel["ips"] or sel["domains"]:
        acts.append(f"Block at the firewall / proxy / DNS: {len(sel['ips'])} IP(s), {len(sel['domains'])} domain(s) (lists in the export).")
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
    kind = "Email analysis" if ctx.get("kind") == "email" else "Alert triage"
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
    lines += ["", "RECOMMENDED ACTIONS"] + [f"  {i}. {a}" for i, a in enumerate(_actions({**ctx, "rows": rows}, sel), 1)]
    from .playbooks import ticket_lines
    lines += ticket_lines(ctx.get("playbook"))
    if (ctx.get("notes") or "").strip():
        lines += ["", "ANALYST NOTES", "  " + ctx["notes"].strip().replace("\n", "\n  ")]
    lines += ["", "Generated with OpenSightCTI. Verdicts combine local blocklists, collected threat reports and live lookups."]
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
        "kql": kql(sel, ctx.get("lookback", "7d"), email, asset),
        "spl": spl(sel, ctx.get("lookback", "7d"), email, asset),
        "sigma": sigma(sel, ctx.get("title") or (email or {}).get("subject") or "", ctx.get("behaviours"),
                       SEVERITY_TO_SIGMA.get(ctx.get("severity"), "high")),
        "csv": to_csv(ctx.get("rows")),
        "defanged": defanged_list(ctx.get("rows"), ctx.get("include_unknown"), ctx.get("level")),
        "asset": any(asset.values()),
        "counts": {"ips": len(sel["ips"]), "domains": len(sel["domains"]), "urls": len(sel["urls"]),
                   "hashes": sum(len(v) for v in sel["hashes"].values())},
    }
