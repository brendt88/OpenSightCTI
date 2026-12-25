"""Incident View: which of many alerts belong together, and why.

Rules, not guesses: alerts are joined when they share a computer, an account, an internal address, or a suspicious
address or file, close enough in time. Every join is shown with its reason, and the analyst can switch a reason off.
Left out as reasons: accounts every computer has (SYSTEM, root), well-known sites, and values seen in most alerts.
Nothing is stored on disk and nothing leaves this computer.
"""
import hashlib
import re
import threading
from collections import Counter, OrderedDict, defaultdict
from datetime import datetime, timedelta, timezone

from . import alertread, triage
from .alertfile import account
from .feeds import match_many, url_host
from .noise import platform_of

HOUR = timedelta(hours=1)
# How close in time two alerts must be to count as one story
WINDOW = {"host": 24 * HOUR, "user": 24 * HOUR, "ip": 24 * HOUR, "indicator": 7 * 24 * HOUR, "bad": 30 * 24 * HOUR}
BUSY_WINDOW = HOUR              # for a computer or account that is in very many alerts
BUSY = 20
COMMON_FROM = 20                # with fewer alerts than this, nothing can be called "in most of them"
SAME = {"host": "Same computer", "user": "Same account", "ip": "Same internal address", "indicator": "Same address or file", "bad": "Same known-bad address or file"}
# Every computer has these, so they join nothing
SHARED_ACCOUNTS = {"system", "local system", "localsystem", "local service", "network service", "localservice", "networkservice", "anonymous logon", "anonymous",
                   "administrator", "admin", "root", "guest", "nobody", "www-data", "daemon", "sshd", "user", "default", "iusr", "defaultaccount", "everyone"}
# Everybody passes through these, so two people on the same VPN server are not one story
GATEWAY = re.compile(r"(?:^|[-_\d])(?:vpn|gw|gateway|proxy|fw|firewall|nat|waf|citrix|rdgw|radius|jump|bastion)(?:$|[-_\d])", re.I)
SCANNER = re.compile(r"nessus|qualys|tenable|openvas|greenbone|insightvm|nexpose|vuln[-_]?scan|scanner|(?:^|[-_\\])scan(?:$|[-_\d])", re.I)
MAX_TEXT = 480_000              # Alert Triage reads 500,000 characters
MAX_SHARED = 400                # shared indicators that get a full verdict before they may join alerts
SHOWN_ROWS = 200

_read = OrderedDict()           # code -> alerts already read, so that switching between incidents is quick. Memory only
_lock = threading.Lock()


def _techniques(a):
    """The alert may name ATT&CK techniques instead of describing the attack: T1003.006 -> stolen passwords."""
    out = []
    for t in a["techniques"]:
        row = next((r for r in alertread.REPORTS if r[2] == t), None) or next((r for r in alertread.REPORTS if r[2].split(".")[0] == t.split(".")[0]), None)
        if row and row[0] not in {r["kind"] for r in out}:
            exact = row[2] == t
            out.append({"kind": row[0], "label": row[1] if exact else row[3].split(":")[0], "technique": t, "name": row[3] if exact else t, "words": t})
    return out


def prepare(alerts, ignore=()):
    """Adds what grouping needs to each alert: its indicators and the attack it reports."""
    same = {}
    for n, a in enumerate(alerts):
        a["n"] = n
        if a["text"] in same:                   # the same alert again: no need to read it twice
            a.update({k: same[a["text"]][k] for k in ("pairs", "reports", "found")})
            continue
        own = [h for h in a["hosts"] if "." in h]
        read = triage.find(a["text"], [*ignore, *own])
        pairs = set(read["pairs"])
        for t, v in list(pairs):                # a link and the bare address of the same server belong together
            host = (url_host(v) or "").lower() if t == "url" else ""
            if host:
                pairs.add(("ip" if triage.is_ip(host) else "domain", host))
        a["pairs"] = pairs
        a["reports"] = alertread.reports(a["text"])
        a["reports"] += [r for r in _techniques(a) if r["kind"] not in {x["kind"] for x in a["reports"]}]
        # What the list shows for this alert: the attack it describes, then what its commands do
        a["found"] = [r["label"] for r in a["reports"]]
        seen = {r["technique"].split(".")[0] for r in a["reports"]}
        a["found"] += [b["label"] for b in read["decoded"]["behaviours"] if b["severity"] == "high" and b["technique"].split(".")[0] not in seen]
        same[a["text"]] = a
    return alerts


def remembered(code, make):
    """The alerts behind a page, read once and kept in memory for the last few pages."""
    with _lock:
        if code in _read:
            _read.move_to_end(code)
            return _read[code]
    value = make()
    with _lock:
        _read[code] = value
        while len(_read) > 3:
            _read.popitem(last=False)
    return value


def scanner(a):
    """The company's own vulnerability scanner at work. It touches every computer, so an address in it proves nothing.
    Only when nothing in the alert points to an attack: a stolen scanner account is still treated like any other."""
    return bool(any(SCANNER.search(n.split(".")[0]) for n in a["hosts"] + a["users"]) and "scan" in (a["title"] + a["text"][:2000]).lower()
                and not a["found"] and _rank(a["severity"]) < _rank("High"))


def _passing(a):
    """Somebody using a VPN server or another gateway, as opposed to an alert about the gateway itself."""
    return any(account(u) not in SHARED_ACCOUNTS for u in a["users"]) and any(GATEWAY.search(h.split(".")[0]) for h in a["hosts"])


def _keys(a):
    users = {("user", account(u)) for u in a["users"] if account(u) not in SHARED_ACCOUNTS and len(account(u)) > 1}
    hosts = {h.split(".")[0].lower() for h in a["hosts"]}
    out = users | {("host", h) for h in hosts if not (_passing(a) and GATEWAY.search(h))}
    if scanner(a):
        return out
    out |= {("ip", ip) for ip in a["ips"]}
    return out | {("indicator", v.lower()) for _, v in a["pairs"]}


def _verdicts(alerts, ignore):
    """Which shared indicators are bad, and which are too ordinary to join alerts (well-known sites, cloud services)."""
    seen = Counter(p for a in alerts for p in a["pairs"])
    listed = match_many(list(seen))
    shared = [p for p, n in seen.most_common() if n > 1][:MAX_SHARED]
    # dropbox.com itself: thousands of strangers share it, malware too, so the site joins nothing. The exact link still can
    site = lambda v: (platform_of(v) or ("", ""))[1] == v.removeprefix("www.")
    bad = {v.lower() for (_, v), hits in listed.items() if any(x.get("verdict") == "MALICIOUS" for x in hits) and not site(v.lower())}
    ordinary = {v.lower() for p, n in seen.items() if n > 1 and p not in set(shared) for v in [p[1]]}
    for row in triage.rows_for(shared, listed, ignore):
        v = row["value"].lower()
        if row["level"] in triage.ASSESSED_BAD and not site(v):
            bad.add(v)
        elif row["about"] or row["noise"] or row["level"] == "CLEAN" or site(v) or any(label.endswith(" CDN") for _, label in row["tags"]):
            ordinary.add(v)
            bad.discard(v)
    return bad, ordinary - bad


def group(alerts, ignore=(), skip=()):
    """[{id, alerts, why}], worst first. `skip` holds (kind, value) reasons the analyst switched off."""
    bad, ordinary = _verdicts(alerts, ignore)
    parent = list(range(len(alerts)))

    def top(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    holders, not_used = defaultdict(list), []
    for a in alerts:
        for key in _keys(a):
            holders[key].append(a["n"])
    joins = []
    for (kind, value), members in holders.items():
        if len(members) < 2 or (kind, value) in skip or (kind == "indicator" and value in ordinary):
            continue
        if kind == "ip" and all(_passing(alerts[n]) for n in members):
            continue                # the VPN server's own address
        many = len(alerts) >= COMMON_FROM and len(members) > max(5, len(alerts) * 0.25)
        kind_ = "bad" if kind == "indicator" and value in bad else kind
        if many and kind_ in ("ip", "indicator"):
            not_used.append({"kind": kind, "value": value, "label": SAME[kind_], "count": len(members)})
            continue
        window = BUSY_WINDOW if kind_ in ("host", "user") and len(members) > BUSY else WINDOW[kind_]
        dated = sorted((n for n in members if alerts[n]["time"]), key=lambda n: alerts[n]["time"])
        undated = [n for n in members if not alerts[n]["time"]]
        runs, run = [], dated[:1]
        for x, y in zip(dated, dated[1:]):
            if alerts[y]["time"] - alerts[x]["time"] <= window:
                run.append(y)
            else:
                runs.append(run)
                run = [y]
        runs.append(run)
        if undated:                 # no time to go by: with everything if it is one story, otherwise only with each other
            runs = [runs[0] + undated] if len([r for r in runs if r]) <= 1 else runs + [undated]
        for r in runs:
            if len(r) > 1:
                joins.append((kind, value, kind_, r))
                for n in r[1:]:
                    parent[top(n)] = top(r[0])

    groups = defaultdict(list)
    for a in alerts:
        groups[top(a["n"])].append(a)
    why = defaultdict(dict)
    for kind, value, kind_, r in joins:
        w = why[top(r[0])].setdefault((kind, value), {"kind": kind, "value": _shown(kind, value, alerts[r[0]]), "key": value, "label": SAME[kind_], "alerts": set()})
        w["alerts"] |= set(r)
    out = [_summary(members, list(why[root].values()), bad) for root, members in groups.items()]
    out.sort(key=lambda g: (-g["rank"], -g["bad"], -len(g["found"]), -g["count"], g["first"] or g["last"] or _FAR))
    return {"groups": [g for g in out if g["count"] > 1], "singles": [g for g in out if g["count"] == 1], "not_used": not_used, "all": out}


_FAR = datetime.max.replace(tzinfo=timezone.utc)


def _shown(kind, value, a):
    """As the alert writes it (WKS-044, not wks-044)."""
    names = a["hosts"] if kind == "host" else a["users"] if kind == "user" else [v for _, v in a["pairs"]]
    return next((n for n in names if (n.split(".")[0].lower() if kind == "host" else account(n) if kind == "user" else n.lower()) == value), value)


def _summary(members, why, bad):
    members = sorted(members, key=lambda a: (a["time"] or _FAR, a["n"]))
    severity = alertread.highest(*(a["severity"] for a in members))
    worst = max(members, key=lambda a: (_rank(a["severity"]), len(a["reports"]), -a["n"]))
    times = [a["time"] for a in members if a["time"]]
    found = list(dict.fromkeys(label for a in sorted(members, key=lambda a: -_rank(a["severity"])) for label in a["found"]))
    bad_here = len({v.lower() for a in members for _, v in a["pairs"]} & bad)
    reports = OrderedDict((r["label"], r) for a in members for r in a["reports"])
    title = worst["title"] or (worst["reports"][0]["label"] if worst["reports"] else "") or worst["text"].strip().split("\n")[0][:80] or "Untitled alert"
    order = {"bad": 0, "indicator": 1, "user": 2, "host": 3, "ip": 4}
    return {"id": hashlib.sha256(",".join(str(a["n"]) for a in members).encode()).hexdigest()[:10],
            "alerts": members, "count": len(members), "title": title, "severity": severity,
            # An attack without a severity must not end up below a clean scan marked Low
            "rank": max(_rank(severity), _rank("Medium") + 0.5 if found or bad_here else -1), "found": found,
            "hosts": _names(members, "hosts"), "users": _names(members, "users"), "ips": _names(members, "ips"),
            "first": times[0] if times else None, "last": times[-1] if times else None, "undated": len(members) - len(times),
            "reports": list(reports.values()), "bad": bad_here, "scanner": all(scanner(a) for a in members),
            "why": sorted((dict(w, alerts=len(w["alerts"])) for w in why), key=lambda w: (order.get(w["kind"], 9), -w["alerts"]))}


def _rank(severity):
    return alertread.SEVERITIES.index(severity) if severity else -1


def _names(members, key):
    """Each name once with the number of alerts it is in, most first. FS01 and fs01.corp.local are one computer."""
    count, shown = Counter(), {}
    for a in members:
        for v in a[key]:
            k = v.split(".")[0].lower() if key == "hosts" else account(v) if key == "users" else v
            count[k] += 1
            if len(v) > len(shown.get(k, "")):
                shown[k] = v
    return [{"name": shown[k], "alerts": n} for k, n in count.most_common()]


def timeline(g):
    """The alerts in order of time. The same alert again and again becomes one row with a count."""
    rows, last = [], {}
    for a in g["alerts"]:
        key = (a["title"], a["severity"], tuple(a["hosts"]), tuple(a["users"]), tuple(r["label"] for r in a["reports"]), frozenset(a["pairs"]))
        if a["title"] and key in last:
            row = last[key]
            row["count"] += 1
            row["last"] = a["time"] or row["last"]
            continue
        last[key] = {"time": a["time"], "last": a["time"], "count": 1, "title": a["title"] or "Untitled alert", "severity": a["severity"],
                     "hosts": a["hosts"], "users": a["users"], "found": a["found"], "text": a["text"]}
        rows.append(last[key])
    return rows


def text_of(g):
    """The alerts of one incident as one text for Alert Triage's checks. Repeats are left out; says whether it had to be cut."""
    seen, size, cut = OrderedDict(), 0, False
    for a in sorted(g["alerts"], key=lambda a: -_rank(a["severity"])):      # if something has to go, the mildest
        if a["text"] in seen:
            continue
        if size + len(a["text"]) > MAX_TEXT:
            cut = True
            break
        seen[a["text"]] = a["n"]
        size += len(a["text"]) + 2
    return "\n\n".join(sorted(seen, key=seen.get)), cut


def view(g, ignore=()):
    """Everything the page shows about one incident."""
    text, cut = text_of(g)
    own = [h["name"] for h in g["hosts"] if "." in h["name"]]
    t = triage.triage(text, [*ignore, *own])
    alertread.apply(t, text)
    kinds = {(r["kind"], r["label"]) for r in t["reports"]}
    extra = [r for r in g["reports"] if (r["kind"], r["label"]) not in kinds and r["words"] == r["technique"]]
    if extra and not t["reports"]:
        t["reports"] = extra
        if t["headline"][0] in ("UNKNOWN", "CLEAN"):
            t["headline"] = ("SUSPICIOUS", f"The alerts report an attack: {extra[0]['label'][0].lower() + extra[0]['label'][1:]}. "
                             "No address in them is known-bad, so check what happened on the computers and accounts")
            t["behaviour_text"] = t["behaviour_text"] or t["headline"][1]
    else:
        t["reports"] += extra
    t["severity"] = alertread.highest(t["severity"], g["severity"])
    if cut:
        t["errors"].append("This incident is very large: the indicators come from the most serious alerts only")
    rows = timeline(g)
    return {"t": t, "text": text, "timeline": rows[:SHOWN_ROWS], "timeline_total": len(rows)}


def ticket_timeline(g):
    """The timeline as lines for the ticket."""
    rows = timeline(g)
    out = []
    for r in rows[:40]:
        who = ", ".join(r["hosts"][:3] + r["users"][:3])
        at = f"{r['time']:%Y-%m-%d %H:%M}" if r["time"] else "no time".ljust(16)
        out.append(f"{at}  {r['severity'] or '-':13}  {r['title']}" + (f" ({r['count']} times)" if r["count"] > 1 else "") + (f"  [{who}]" if who else ""))
    return out + ([f"... and {len(rows) - 40} more"] if len(rows) > 40 else [])


def asset(g):
    """All computers, accounts and addresses for the searches, the ticket and the name masking."""
    span = ""
    if g["first"]:
        span = f"{g['first']:%Y-%m-%dT%H:%M:%SZ}" + (f" to {g['last']:%Y-%m-%dT%H:%M:%SZ}" if g["last"] != g["first"] else "")
    return {"host": ", ".join(h["name"] for h in g["hosts"][:40]), "user": ", ".join(u["name"] for u in g["users"][:40]),
            "ip": ", ".join(i["name"] for i in g["ips"][:40]), "time": span}


def title(g):
    return g["title"][:110] + (f" and {g['count'] - 1} related alert{'s' if g['count'] > 2 else ''}" if g["count"] > 1 else "")
