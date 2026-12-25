"""Reads many alerts at once: a SIEM export (JSON, JSON lines, CSV) or several alerts pasted under each other.

read(text) gives a list of alerts, each with a title, severity, time, the computers, users and internal addresses in it,
and its text. Field names differ per product, so they are recognised by a list of common names (FIELDS).
Nothing is stored and nothing leaves this computer.
"""
import csv
import io
import itertools
import json
import re
from datetime import datetime, timedelta, timezone

from .alertread import SEVERITIES, highest
from .export import INTERNAL_SUFFIXES, _is_ip, _is_private_ip, parse_time

MAX_ALERTS = 2000
MAX_ALERT_TEXT = 20_000
MAX_VALUES = 400          # fields read from one alert
MAX_DEPTH = 12

# Field names, written without case, spaces, dots and underscores. The first one that is present wins (title, time)
FIELDS = {
    "title": "alertname alertdisplayname alerttitle title rulename ruletitle rule signature alertsignature searchname detectionname "
             "displayname ruledescription threatname alert eventname activity shortdescription summary description message msg",
    "severity": "severity alertseverity severityname severitylabel maxseveritydisplayname maxseverity sev urgency priority risklevel "
                "criticality threatseverity eventseverity rulelevel level",
    "time": "timestamp eventtime time utctime timegenerated timecreated firstactivitydatetime firstactivity createddatetime createdtime createdtimestamp "
            "createdat created detectedat detectiontime detecttime alerttime reported opened starttime starttimeutc activitydatetime firstseen eventdate date",
    "host": "hostname computername computer devicename devicednsname computerdnsname endpoint endpointname workstation workstationname machinename "
            "agentname agenthostname dvchost srchost desthost sourcehost destinationhost sourcehostname destinationhostname affectedhost compromisedhost host.name",
    "weakhost": "host device dvc src dest dst source destination compromisedentity asset server",   # may also be a website or an address
    "user": "username user accountname account targetusername subjectusername targetaccountname logonuser srcuser destuser sourceuser suser duser "
            "initiatingprocessaccountname userprincipalname accountupn upn samaccountname useremail recipient recipients recipientaddress "
            "recipientemailaddress mailbox affecteduser",
    "ip": "ip ipaddress srcip sourceip clientip localip internalip hostip deviceip destip dstip destinationip remoteip address saddr daddr",
}
FIELD_OF = {name.replace(".", ""): field for field, names in FIELDS.items() for name in names.split()}
_TITLES, _TIMES = (FIELDS[k].split() for k in ("title", "time"))
# Lists of alerts are often wrapped: {"value": [...]} (Microsoft), {"hits": {"hits": [...]}} (Elastic), {"Records": [...]} (AWS)
_WRAPPERS = ("alerts", "value", "hits", "results", "records", "incidents", "events", "items", "rows", "data", "detections", "resources", "offenses")
# Links back to the console and general advice: the same in every alert, so they say nothing about this one
_SKIP = re.compile(r"weburl|alerturl|incidenturl|ruleurl|resultslink|searchlink|permalink|helplink|falconhostlink|(?:^|rule)references?$|"
                   r"recommendedactions|remediationsteps|falsepositives|odatatype|odatacontext|schemaversion|^(?:tenant|workspace|subscription)id$")
_NOBODY = {"", "-", "n/a", "na", "none", "null", "unknown", "undefined", "(null)", "localhost", "true", "false", "empty"}
_SEV_NAMES = {"critical": 4, "crit": 4, "fatal": 4, "emergency": 4, "very high": 4, "veryhigh": 4, "high": 3, "major": 3, "error": 3, "medium": 2,
              "moderate": 2, "warning": 2, "low": 1, "minor": 1, "informational": 0, "information": 0, "info": 0, "p1": 4, "p2": 3, "p3": 2, "p4": 1,
              "sev1": 4, "sev2": 3, "sev3": 2, "sev4": 1}
_TIME_FORMATS = ("%m/%d/%Y, %I:%M:%S.%f %p", "%m/%d/%Y, %I:%M:%S %p", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y %I:%M %p", "%b %d, %Y %I:%M:%S %p", "%b %d, %Y @ %H:%M:%S.%f",
                 "%b %d, %Y %H:%M:%S", "%d %b %Y %H:%M:%S", "%d %b %Y %H:%M", "%a %b %d %H:%M:%S %Y", "%Y/%m/%d %H:%M:%S")


def _norm(key):
    return re.sub(r"\[[^\]]*\]|[^a-z0-9]", "", str(key).lower())


def clean(text):
    """Without zero bytes and broken characters: a JSON export can hold both, and neither can be saved or shown."""
    return text.replace("\x00", "").encode("utf-8", "replace").decode("utf-8")


def when(value):
    """A time in any of the usual spellings -> aware UTC datetime, or None. Day/month order is only guessed with AM or PM."""
    v = str(value if value is not None else "").strip().strip("\"'")
    if re.fullmatch(r"\d{10}(?:\.\d+)?|\d{13}|\d{16}", v):
        n = float(v)
        n = n / 1e6 if n > 1e15 else n / 1e3 if n > 1e12 else n
        return datetime.fromtimestamp(n, timezone.utc) if 9e8 < n < 4.1e9 else None
    if len(v) < 10 or len(v) > 60:
        return None
    t = parse_time(re.sub(r"\s*UTC$", "Z", v))
    if t:
        return t
    v = re.sub(r"\s*(?:UTC|GMT|Z)$", "", v)
    v = re.sub(r"(\.\d{6})\d+", r"\1", v)
    for f in _TIME_FORMATS:
        try:
            return datetime.strptime(v, f).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _severity(key, value):
    v = str(value).strip().lower()
    if key == "level" and v in ("error", "warning", "major", "minor"):      # how a program logs, not how serious an alert is
        return ""
    if v in _SEV_NAMES:
        return SEVERITIES[_SEV_NAMES[v]]
    if not re.fullmatch(r"\d{1,3}", v):
        return ""
    n = int(v)
    if key == "rulelevel" and n <= 16:                      # Wazuh: 0 to 15
        return "Critical" if n >= 15 else "High" if n >= 12 else "Medium" if n >= 7 else "Low"
    if key == "alertseverity" and n in (1, 2, 3):           # Suricata: 1 is the worst
        return ("High", "Medium", "Low")[n - 1]
    if key == "severity" and 10 < n <= 100:                 # CrowdStrike: 1 to 100
        return "Critical" if n >= 80 else "High" if n >= 60 else "Medium" if n >= 40 else "Low"
    return ""                                               # other scales run either way: better none than a wrong one


def _host(value, weak):
    m = re.match(r"\\{0,4}([A-Za-z0-9][A-Za-z0-9._-]{0,99})(?![\w@\\:/])", str(value).strip())
    if not m or _is_ip(m[1]) or m[1].isdigit() or m[1].lower() in _NOBODY:
        return ""
    h = m[1].rstrip(".")
    if weak and ("." in h and not h.lower().endswith(INTERNAL_SUFFIXES) or not re.search(r"[\d-]", h)):
        return ""       # "dest: www.example.com" is a website, "source: firewall" is a product
    return h


def account(user):
    """CORP\\A.Lim and a.lim@corp.com are the same person: a.lim"""
    return re.split(r"\\+", user)[-1].split("@")[0].strip().lower()


def _user(value):
    v = re.sub(r"\\{2,}", r"\\", re.split(r"[,;(<\n\t]", str(value).strip(), maxsplit=1)[0]).strip().strip("\"'")
    if account(v) in _NOBODY or not re.fullmatch(r"[\w.\\@$ '+-]{1,100}", v) or re.match(r"S-1-\d", v) or v.isdigit():
        return ""
    return v


def _pairs(obj, path=(), depth=0, out=None):
    """Every (path, value) in a JSON object. Text that is itself JSON (Sentinel's Entities column) is opened too."""
    out = [] if out is None else out
    if depth > MAX_DEPTH or len(out) >= MAX_VALUES:
        return out
    if isinstance(obj, dict):
        kind = str(obj.get("Type") or obj.get("type") or "").lower() if path else ""
        for k, v in obj.items():
            if not _SKIP.search(_norm(k)):
                key = {"host": "hostname", "account": "username", "user": "username"}.get(kind, k) if str(k).lower() == "name" else str(k)
                _pairs(v, path + (key,), depth + 1, out)
    elif isinstance(obj, list):
        for v in obj[:200]:
            _pairs(v, path, depth + 1, out)
    elif isinstance(obj, str):
        s = clean(obj).strip()
        if s[:1] in "[{" and s[-1:] in "]}" and len(s) < 200_000:
            try:
                inner = json.loads(s)
            except (ValueError, RecursionError):
                inner = None
            if isinstance(inner, (dict, list)):
                return _pairs(inner, path, depth + 1, out)
        if s:
            out.append((path, s))
    elif obj is not None and not isinstance(obj, bool):
        out.append((path, str(obj)))
    return out


_KEY = re.compile(r"""(?:^|(?<=[\s,;|({\[]))["']?([A-Za-z_@][\w@.\-]{0,48})["']?[ \t]{0,3}(?:=|:(?=[\s"'\[]|\d{4}-|$))[ \t]*""", re.M)
_NEXT_KEY = re.compile(r"\s[\w.@-]{1,40}=")        # also stops at a field that is not in the list
_LINE_KEY = re.compile(r"""^[ \t]*["']?([A-Za-z_@][\w@.\-]{0,30}(?: [\w()\[\]]{1,20}){1,3})["']?[ \t]{0,3}[:=][ \t]*(\S.*)$""", re.M)


def _text_pairs(text):
    """(key, value) for known fields in plain text. An unquoted value runs to the next known field or the end of the line."""
    out = [((m[1],), m[2].strip().strip("\"',")) for m in _LINE_KEY.finditer(text) if _norm(m[1]) in FIELD_OF]
    keys = list(itertools.islice((m for m in _KEY.finditer(text) if _field((m[1],))[0]), MAX_VALUES))
    for m, following in zip(keys, keys[1:] + [None]):
        line_end = text.find("\n", m.end())
        end = min(x for x in (len(text), line_end if line_end >= 0 else len(text), following.start() if following else len(text)))
        value = text[m.end():max(end, m.end())].strip()
        if "=" in m[0] and value[:1] not in "\"'[" and _field((m[1],))[0] != "title":      # user=root Upgrade completed: only "root"
            value = value.split(None, 1)[0] if value else ""
        quoted = re.match(r"""\[?\s*(["'])(.*?)\1""", value)
        out.append(((m[1],), (quoted[2] if quoted else _NEXT_KEY.split(value, maxsplit=1)[0].rstrip(" ,;|}])")).strip()))
    for m in re.finditer(r"""Name=["'](\w{2,40})["']>([^<]{1,2000})<""", text):    # Windows event XML
        out.append(((m[1],), m[2].strip()))
    return out[:MAX_VALUES]


def _field(path):
    """Which FIELDS entry a key is, from its last part or its last two: "name" in rule.name, "hostname" in device.hostname."""
    last = _norm(path[-1])
    two = _norm(re.split(r"[.]", str(path[-2]))[-1]) + last if len(path) > 1 else ""
    dotted = [_norm(p) for p in str(path[-1]).split(".")]
    if len(dotted) > 1:
        last, two = dotted[-1], dotted[-2] + dotted[-1]
    for name in (two, last):
        if name in FIELD_OF:
            field = FIELD_OF[name]
            if field == "title" and name == last and two and name not in ("title", "rulename", "alertname", "displayname"):
                continue        # process.description, file.message...
            return field, name
    if last == "name" and len(path) == 1 and len(dotted) == 1:
        return "title", "name"
    return "", last


class Alert(dict):
    """A finished alert, as opposed to a JSON object that still has to be read."""


def make(pairs, text):
    """One alert from its fields. `text` is what the analyst would have pasted for it."""
    a = Alert({"title": "", "severity": "", "time": None, "hosts": [], "users": [], "ips": [], "techniques": [], "text": text[:MAX_ALERT_TEXT]})
    titles, times, seen = {}, {}, set()
    for path, value in pairs:
        field, name = _field(path)
        if re.search(r"technique|mitre|attack", _norm("".join(path))):
            a["techniques"] += [t for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", value) if t not in a["techniques"]]
        if field == "title":
            titles.setdefault(name, value)
        elif field == "time":
            t = when(value)
            if t:
                times.setdefault(name, t)
        elif field == "severity":
            a["severity"] = highest(a["severity"], _severity(name, value))
        elif field:
            ip = re.match(r"[\d.]{7,15}(?![\w.])|[0-9a-fA-F:]{6,39}(?![\w:])", value)
            if field != "user" and ip and _is_ip(ip[0]):
                if _is_private_ip(ip[0]) and not ip[0].startswith(("127.", "0.", "169.254.", "192.0.2.", "198.51.100.", "203.0.113.")) and ip[0] not in a["ips"]:
                    a["ips"].append(ip[0])
            elif field == "user":
                u = _user(value)
                if u.endswith("$"):                 # a computer's own account
                    h = _host(account(u)[:-1].upper(), False)
                    if h and ("h", h.lower()) not in seen:
                        seen.add(("h", h.lower()))
                        a["hosts"].append(h)
                elif u and ("u", account(u)) not in seen:
                    seen.add(("u", account(u)))
                    a["users"].append(u)
            elif field in ("host", "weakhost"):
                h = _host(value, field == "weakhost")
                if h and ("h", h.split(".")[0].lower()) not in seen:
                    seen.add(("h", h.split(".")[0].lower()))
                    a["hosts"].append(h)
    title = next((titles[k] for k in _TITLES + ["name"] if titles.get(k)), "")
    a["title"] = re.sub(r"\s+", " ", title)[:150]
    if len(a["title"]) > 90 and not any(titles.get(k) for k in _TITLES[:13]):       # a description used as the title
        a["title"] = a["title"][:90].rsplit(" ", 1)[0].rstrip(" ,.;") + "…"
    a["time"] = next((times[k] for k in _TIMES if k in times), None)
    for k in ("hosts", "users", "ips"):
        del a[k][60:]
    return a


_GENERIC = {"name", "id", "value", "type", "address", "domain", "text", "key", "status"}


def from_object(obj):
    """An alert from one JSON object or CSV row, rewritten as "field: value" lines that the other checks can read."""
    pairs = _pairs(obj)
    raw = next((v for p, v in pairs if _norm(p[-1]) in ("raw", "rawevent", "originalevent", "fulllog") and len(v) > 20), "")
    if raw:
        pairs += _text_pairs(raw)
    a = make(pairs, "")
    head = [f"{k}: {a[k]}" for k in ("title", "severity") if a[k]]
    if a["time"]:
        head.append(f"time: {a['time']:%Y-%m-%dT%H:%M:%SZ}")
    head += [f"host: {h}" for h in a["hosts"]] + [f"user: {u}" for u in a["users"]]
    lines = []
    for path, value in pairs:
        field, name = _field(path)
        if field in ("host", "user", "time", "severity") or value == a["title"]:
            continue
        label = str(path[-1])
        if label.lower() in _GENERIC and len(path) > 1:
            label = f"{path[-2]}.{label}"
        line = f"{label}: {value}"
        if line not in lines[-40:]:
            lines.append(line)
    a["text"] = "\n".join(head + lines)[:MAX_ALERT_TEXT]
    return a


_SYSLOG = re.compile(r"(?:<\d{1,3}>)?([A-Z][a-z]{2}) {1,2}(\d{1,2}) (\d\d:\d\d:\d\d) (\S{1,100}) ")
_LEADING_TIME = re.compile(r"[\[(<]?(\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:\.\d+)?)?(?:Z|[+-]\d\d:?\d\d)?)")
_HOST_IN_PROSE = re.compile(r"\b(?:laptop|pc|computer|workstation|server|host)\b[ \t]*:?[ \t]*([A-Z0-9]{2,15}(?:-[A-Z0-9]{1,15}){1,4})\b", re.I)


def from_text(text):
    a = make(_text_pairs(text), text.strip())
    m = _SYSLOG.match(text.strip())
    if m:                                              # "Dec 21 04:00:12 app-node-04 ...": no year, so the most recent one
        now = datetime.now(timezone.utc)
        for year in (now.year, now.year - 1):
            try:
                t = datetime.strptime(f"{year} {m[1]} {m[2]} {m[3]}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
            except ValueError:
                continue
            if t <= now + timedelta(days=2):
                a["time"] = a["time"] or t
                break
        host = _host(m[4], False)
        a["hosts"] = a["hosts"] or [host] * bool(host)
    if not a["time"]:                                  # a log line that simply starts with its time
        m = _LEADING_TIME.match(text.strip())
        a["time"] = when(m[1]) if m else None
    if not a["hosts"]:                                 # "her laptop SALES-LT-11"
        a["hosts"] = list(dict.fromkeys(m[1] for m in _HOST_IN_PROSE.finditer(text[:MAX_ALERT_TEXT]) if re.search(r"\d", m[1])))[:5]
    return a


def fill_asset(asset, alerts):
    """Alert Triage's host, user, address and time. Gaps are filled from the alert, and with several alerts in one paste
    only what they all share is kept: one alert's computer next to another alert's user would be wrong."""
    if len(alerts) == 1:
        a = alerts[0]
        found = {"host": a["hosts"][:1], "user": a["users"][:1], "ip": a["ips"][:1], "time": [f"{a['time']:%Y-%m-%dT%H:%M:%SZ}"] if a["time"] else []}
        return {k: v or (found[k][0] if found.get(k) else "") for k, v in asset.items()}
    if len(alerts) > 1:
        same = lambda key, value, norm: value if value and all(norm(value) in map(norm, a[key]) for a in alerts) else ""
        return {"host": same("hosts", asset["host"], lambda h: h.split(".")[0].lower()), "user": same("users", asset["user"], account),
                "ip": same("ips", asset["ip"], str), "time": ""}
    return asset


# ---------------------------------------------------------------- one file or paste -> alerts

def _named(obj):
    return any(_field((k,))[0] in ("title", "severity", "host", "user") for k in obj)


def _unwrap(obj, depth=0):
    """The alerts inside a JSON export, whatever it is wrapped in."""
    if depth > 6:
        return []
    if isinstance(obj, list):
        return [a for o in obj for a in _unwrap(o, depth + 1)] if any(isinstance(o, (dict, list)) for o in obj) else []
    if not isinstance(obj, dict):
        return []
    low = {str(k).lower(): v for k, v in obj.items()}
    for k in ("_source", "result"):                     # Elastic, Splunk
        if isinstance(low.get(k), dict):
            return [low[k]]
    for k in _WRAPPERS:
        inner = low.get(k)
        if isinstance(inner, dict) and k in ("hits", "data", "results"):
            found = _unwrap(inner, depth + 1)
            if found and found != [inner]:
                return found
        if isinstance(inner, list) and inner and all(isinstance(o, dict) for o in inner) and (k == "alerts" or not _named(obj)):
            return _unwrap(inner, depth + 1)
    return [obj]


def _json_alerts(text):
    """(alerts, unreadable pieces) for a JSON document, JSON lines, or objects pasted after each other. None if it is not JSON."""
    start = text.lstrip("\ufeff \t\r\n")
    if start[:1] not in ("{", "["):
        return None
    try:
        return _unwrap(json.loads(start)), 0
    except RecursionError:
        return None
    except ValueError:
        pass
    decoder, at, found, bad, between = json.JSONDecoder(), 0, [], 0, []
    while at < len(start):
        m = re.compile(r"[\s,;]*").match(start, at)
        at = m.end()
        if at >= len(start):
            break
        try:
            obj, at = decoder.raw_decode(start, at)
            found += _unwrap(obj)
        except (ValueError, RecursionError):
            nxt = re.compile(r"\n[ \t]*(?=\{|\[[ \t\r\n]*[{\[])").search(start, at + 1)     # carry on at the next line that starts an object
            piece = start[at:nxt.start() if nxt else len(start)]
            if piece[:1] == "{" or bad > 2000:
                bad += 1
            else:
                between.append(piece)           # alerts in another format, pasted after this one
            if not nxt or bad > 2000:
                break
            at = nxt.end()
        if len(found) > MAX_ALERTS * 5:
            break
    if not found:
        return None
    for alert in (a for piece in between for a in _read_text(piece)):
        if alert["hosts"] or alert["users"] or alert["ips"] or alert["time"] or alert["severity"]:
            found.append(alert)
        else:
            bad += 1
    return found, bad


def _unpacked(row, delimiter):
    """Excel with every line in column A puts quotes around the whole line: read that one cell as the line it was."""
    if row and delimiter in row[0] and not any(c.strip() for c in row[1:]):
        return next(csv.reader(io.StringIO(row[0]), delimiter=delimiter), row)
    return row


def _csv_alerts(text):
    text = text.lstrip("\ufeff\r\n ")
    first = text.split("\n", 1)[0]
    if first.lower().startswith("sep=") and "\n" in text:       # Excel's own first line
        text = text.split("\n", 1)[1]
        first = text.split("\n", 1)[0]
    delimiter = max(",;\t|", key=first.count)
    if not first.count(delimiter) or len(first) > 60_000:
        return None
    csv.field_size_limit(2_000_000)
    try:
        rows = csv.reader(io.StringIO(text), delimiter=delimiter)
        first = next(rows)
        head = _unpacked(first, delimiter)
        packed = head is not first
        head = [h.strip() for h in head]
        known = {_field((h,))[0] for h in head if h} - {""}
        # A header is a row of names: no "key: value" cells, no empty names in the middle
        if len(known) < 2 or any(re.search(r"[:=]\s*\S", h) for h in head) or len(set(head)) < len(head) - 2:
            return None
        out, bad = [], 0
        for row in rows:
            if not any(c.strip() for c in row):
                continue
            line = _unpacked(row, delimiter)
            if packed or len(line) == len(head):
                row = line
            if len(row) != len(head):
                bad += 1
            out.append({h: c for h, c in zip(head, row) if h and c.strip()})
            if len(out) > MAX_ALERTS * 5:
                break
        return (out, bad) if out else None
    except (csv.Error, StopIteration):
        return None


_LOG_START = re.compile(r"(?:<\d{1,3}>|CEF:\d|LEEF:\d|\[?\d{4}-\d\d-\d\d[T ]\d\d:\d\d|[A-Z][a-z]{2} {1,2}\d{1,2} \d\d:\d\d:\d\d )")
_NEW_ALERT = re.compile(r"""^[ \t]*["']?(?:alert[ _]?(?:name|title)?|rule(?:[ _]?name)?|title|signature|detection(?:[ _]?name)?)["']?[ \t]*[:=][ \t]*\S""", re.I | re.M)


_NUMBERED = re.compile(r"(?m)^[ \t]*(?:#{1,4}[ \t]*)?(?:\*\*)?(?:(?:alert|event|case|sample)[ \t]*#?)?(\d{1,4})[.):][ \t]*(\S[^\n]{0,100})?$", re.I)


# "...or something bad.10. Short message": the next number of the list, stuck to the end of a line
_GLUED = re.compile(r"(?m)(?<=[^\n\d])(?<!\d\.)(\d{1,4})[.)][ \t]+([A-Z][^\n]{2,100})$")


def _starts_alert(text):
    text = text.lstrip()[:600]
    return text[:1] in "{[" or bool(_LOG_START.match(text)) or bool({"host", "user", "ip", "time", "severity"} & {_field(p)[0] for p, _ in _text_pairs(text.split("\n\n")[0])})


def _numbered(text):
    """Alerts under numbered headings ("1. EDR alert", "2. Firewall log"), each in its own format. [] if it is not such a list."""
    heads, expected = [], None
    for m in sorted([*_NUMBERED.finditer(text), *_GLUED.finditer(text)], key=lambda m: m.start(1)):
        n = int(m[1])
        if m.re is _GLUED and (n != expected or n < 2 or not _starts_alert(text[m.end():m.end() + 1000])):
            continue
        if expected is None and n in (0, 1) or n == expected:
            heads.append(m)
            expected = n + 1
    if len(heads) < 2:
        return []
    parts = [(m[2] or "", text[m.end():nxt].strip()) for m, nxt in zip(heads, [x.start() for x in heads[1:]] + [len(text)])]
    # The steps of a ticket are numbered too, but have nothing under them
    if sum(1 for _, body in parts if body) < len(parts):
        return []
    known = sum(1 for _, body in parts if body[:1] in "{[" or _LOG_START.match(body) or {"host", "user", "ip", "time", "severity"} & {_field(p)[0] for p, _ in _text_pairs(body)})
    return [(re.sub(r"[*#`]+", "", title).strip(), body) for title, body in parts] if known >= max(2, len(parts) * 0.6) else []


_MAIL = re.compile(r"(?im)^(?:from|sender|subject|reported by)[ \t]*:[ \t]*\S")


def _heading(block):
    """("Syslog Line", "Dec 21 04:00:12 ...") when a paragraph has a short first line without any value in it."""
    first, _, rest = block.partition("\n")
    return (first.strip(" \r#*"), rest.strip()) if rest.strip() and len(first) < 80 and not re.search(r"[:=\[{]|\d{4}-\d\d", first) else ("", block)


def _text_alerts(text):
    """Pasted text: log lines, or alerts that each start with their title. Otherwise it is one alert."""
    text = text.strip()
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) > 1 and sum(1 for l in lines if _LOG_START.match(l.strip())) == len(lines) and \
            sum(1 for l in lines[:200] if len(_text_pairs(l)) >= 1) >= len(lines[:200]) * 0.8:
        return lines
    starts = [m for m in _NEW_ALERT.finditer(text)]
    if len(starts) > 1:
        key = _norm(re.split(r"[:=]", starts[0][0])[0])
        same = [m.start() for m in starts if _norm(re.split(r"[:=]", m[0])[0]) == key]
        if len(same) > 1:
            # Fields may come before the title ("time: ..., rule: ..."): cut at the blank line before it, if there is one
            cuts = [0]
            for at in same[1:]:
                gap = list(re.finditer(r"\n[ \t]*(?:[-=*_]{3,}[ \t]*)?\r?\n", text[cuts[-1]:at]))
                cuts.append(cuts[-1] + gap[-1].end() if gap else at)
            return [p for p in (text[a:b].strip(" \t\r\n-=*_") for a, b in zip(cuts, cuts[1:] + [len(text)])) if p]
    # Blocks of different kinds: a block with its own time starts a new alert
    apart = [_heading(b.strip()) for b in re.split(r"\n[ \t]*\r?\n(?:[ \t]*\r?\n)*", text) if b.strip()]
    timed = [bool(_LOG_START.match(b) or "time" in (f := {_field(p)[0] for p, _ in _text_pairs(b)}) and (f & {"host", "weakhost", "user", "ip", "severity"} or _MAIL.search(b))) for _, b in apart]
    if sum(timed) > 1 and timed[0]:
        joined = []
        for (title, b), new in zip(apart, timed):
            if new:
                joined.append((title, b))
            else:
                joined[-1] = (joined[-1][0], joined[-1][1] + "\n\n" + (title + "\n") * bool(title) + b)
        return joined
    blocks = [b for b in re.split(r"\n[ \t]*(?:[-=*_]{3,}[ \t]*)?\r?\n(?:[ \t]*\r?\n)*", text) if b.strip()]
    if 1 < len(blocks) and all({"host", "user", "ip"} & (f := {_field(p)[0] for p, _ in _text_pairs(b)}) and {"time", "severity", "title"} & f for b in blocks):
        return blocks
    return [text]


def decode_bytes(raw: bytes) -> str:
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return raw.decode("utf-16", "replace")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", "replace")


def _headless_csv(text):
    """A CSV whose first line (the column names) is missing: rows of the same width, starting with data."""
    try:
        rows = [r for r in csv.reader(io.StringIO(text[:20_000].rsplit("\n", 1)[0])) if r][:30]
    except csv.Error:
        return False
    return len(rows) >= 3 and len(rows[0]) >= 4 and len({len(r) for r in rows}) == 1 and not any("=" in c or ": " in c for c in rows[0][:3])


def read(text: str) -> dict:
    """{alerts, kind, total, bad}: kind is "JSON", "CSV" or "text", bad counts pieces that could not be read."""
    text = clean(text or "")
    if not text.strip():
        return {"alerts": [], "kind": "text", "total": 0, "bad": 0}
    for kind, reader in (("JSON", _json_alerts), ("CSV", _csv_alerts)):
        got = reader(text)
        if got and got[0]:
            return {"alerts": [o if isinstance(o, Alert) else from_object(o) for o in got[0][:MAX_ALERTS]], "kind": kind, "total": len(got[0]), "bad": got[1]}
    alerts = _read_text(text)
    return {"alerts": alerts[:MAX_ALERTS], "kind": "text", "total": len(alerts), "bad": 0, "no_names": _headless_csv(text)}


def _titled(title, body):
    a = from_text(body)
    a["title"] = a["title"] or title[:150]
    return a


def _read_text(text):
    numbered = _numbered(text)
    if numbered:
        # The last one may have lost its heading: a new paragraph that starts with a time is an alert of its own
        title, body = numbered[-1]
        m = re.search(r"\n[ \t]*\r?\n(?=" + _LOG_START.pattern + ")", body)
        if m and body[:1] not in "{[":
            numbered[-1:] = [(title, body[:m.start()]), ("", body[m.end():])]
        alerts = []
        for title, body in numbered:
            got = _json_alerts(body) if body[:1] in "{[" else None
            for a in [o if isinstance(o, Alert) else from_object(o) for o in got[0]] if got else [from_text(body)]:
                a["title"] = a["title"] or title[:150]
                alerts.append(a)
        return alerts
    return [from_text(p) if isinstance(p, str) else _titled(*p) for p in _text_alerts(text)[:MAX_ALERTS * 5]]
