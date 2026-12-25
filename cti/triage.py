"""SOC Alert Triage: paste anything (alert, log lines, email, SIEM export) -> a verdict for every indicator in it.

The first pass is free and instant: it only uses what the platform already has.
  1. A full Quick Lookup done earlier (cached 24 h)  -> that risk score is the verdict
  2. Local blocklists (ThreatFox, URLhaus, Feodo...)  -> listed as malicious
  3. Platform memory (sightings)                     -> published in a threat report, assessed earlier,
                                                        named as a victim, or just mentioned
  4. Nothing known                                   -> UNKNOWN, with a one-click live lookup
CVEs get KEV / EPSS / exploit maturity instead of a maliciousness verdict.

The pasted text is never stored. Live lookups (VirusTotal etc.) only happen when the analyst clicks.
"""
import ipaddress
import re
from urllib.parse import urlsplit

from . import ages, blocking
from .db import connect
from .linkprivacy import saved as saved_lookup
from .publishers import KIND_SQL, distinct
from .decoder import decode
from .exploits import exploits_for
from .export import USER_KEYS, _FIELD
from .extract import extract_iocs, defang, refang_text
from .feeds import match_many, describe as describe_feed_match
from .indicators import classify_and_validate_ioc
from .lookalike import lookalike
from . import noise as noise_mod
from .scoring import compute_risk_score
from .vulns import refresh_kev_if_stale, _kev_lookup, get_epss

MAX_INDICATORS = 300
# A popular site's address that programs post data to: malware uses these to send out what it stole
WEBHOOK = re.compile(r"(?i)^https?://(?:(?:\w+\.)?discord(?:app)?\.com/api/(?:v\d+/)?webhooks/|hooks\.slack\.com/|api\.telegram\.org/bot|"
                     r"[\w.-]+\.webhook\.office\.com/)")
POPULAR_URL_RANK = 1_000   # a URL on a top-1,000 site (not a free-hosting platform, not a file download) is noise
RISKY_DOWNLOAD = re.compile(r"(?i)\.(exe|dll|scr|msi|ps1|bat|cmd|vbs|js|hta|lnk|iso|img|zip|rar|7z|jar|apk|docm|xlsm|one)$")
# Well-known sites get a section of their own instead of a verdict row. Attackers do use these sites, so a link stays
# an indicator when it downloads a file, sends the visitor on to another address, or is used by a command.
REPO_SITES = {"github.com", "gitlab.com", "bitbucket.org"}
# The releases page is a page; /releases/download/... is a file and stays an indicator
REPO_PAGE = re.compile(r"(?i)^/[\w.-]+(?:/[\w.-]+(?:/(?:tree|issues|pulls?|wiki|commits?|discussions|security)(?:/[^?#]*)?|/releases(?:/latest|/tag/[^/?#]+)?)?)?/?$")
COMMAND_BEFORE = re.compile(r"(?i)\b(?:download(?:string|file|data)|invoke-(?:webrequest|restmethod|expression)|iwr|irm|iex|curl|wget|"
                            r"bitsadmin|start-bitstransfer|certutil|mshta|regsvr32|rundll32|msiexec|powershell|pwsh|cmd|wscript|"
                            r"cscript|git\s+clone|command_?line|openurl|winhttp|xmlhttp)\b")
# The same two sentences are in static/js/triage.js, which updates the headline after a live lookup
CLEAN_TEXT = "Every indicator is a known-good service or well-known site. Still check what the alert says happened"
NOTHING_FOUND_TEXT = "No source reports anything bad about these indicators. That is not proof they are safe: check what the alert says happened"
LEVEL_RANK = {"MALICIOUS": 0, "SUSPICIOUS": 1, "UNKNOWN": 2, "CLEAN": 3}
ASSESSED_BAD = {"MALICIOUS", "SUSPICIOUS"}
TYPE_LABELS = {"ip": "IP", "domain": "Domain", "url": "URL", "hash": "Hash"}

# Hashes of a 0-byte file: every empty file has them, so they say nothing about malware.
EMPTY_FILE_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",                                  # MD5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",                          # SHA1
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # SHA256
}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
RESERVED_TLDS = {"example", "invalid", "test", "localhost"}
INTERNAL_TLDS = {"local", "internal", "lan", "corp", "home", "intranet", "localdomain"}
FILE_EXTS = {"exe", "dll", "docm", "docx", "doc", "xlsm", "xlsx", "xls", "ps1", "bat", "cmd", "vbs", "js", "hta",
             "lnk", "msi", "scr", "zip", "rar", "iso", "pdf", "txt", "log", "sys", "tmp", "dat", "bin", "jar", "py"}


class _HostOnly:
    """Stand-in item to explain a URL by its host."""
    def __init__(self, value, suppressed):
        self.type, self.value, self.suppressed = "domain", value, suppressed


def _filter_reason(item):
    """Plain-language reason an extracted value was skipped."""
    if item.suppressed == USER_NAME:
        return "A user name in this alert, not a website"
    v = item.value.lower()
    if item.type == "url":
        host = (urlsplit(v).hostname or "") if "://" in v else ""
        if host:
            return _filter_reason(_HostOnly(host, item.suppressed))
    if item.type == "ip":
        try:
            ip = ipaddress.ip_address(v)
            if any(ip in n for n in DOC_NETS):
                return "Documentation-only example range (RFC 5737): a placeholder that never appears on the real internet"
            if ip.is_private or ip.is_loopback or ip.is_link_local:
                return "Internal / private address: only meaningful inside your own network"
        except ValueError:
            pass
    if item.type == "domain":
        labels = v.split(".")
        if labels[-1] in RESERVED_TLDS or (len(labels) >= 2 and labels[-2] == "example"):
            return "Reserved example name (RFC 2606): a placeholder, it can never be a real site"
        if labels[-1] in INTERNAL_TLDS:
            return "Internal network name: not resolvable on the internet"
        if labels[-1] in FILE_EXTS:
            return "File name, not a domain"
    return (item.suppressed or "filtered")[0].upper() + (item.suppressed or "filtered")[1:]


def _memory(pairs):
    """Sightings per indicator, split by kind, without any API call."""
    wanted = set(pairs)
    if not wanted:
        return {}
    out = {}
    values = sorted({v for _, v in wanted})
    with connect() as conn:
        for i in range(0, len(values), 500):
            chunk = values[i:i + 500]
            rows = conn.execute(
                f"""SELECT o.type, o.value, s.source, {KIND_SQL}, s.verdict, s.observed_at,
                           COALESCE(s.observed_at, date(s.recorded_at, 'unixepoch'))
                    FROM observables o JOIN sightings s ON s.observable_id = o.id
                    WHERE o.value IN ({','.join('?' * len(chunk))})""", chunk).fetchall()
            for otype, value, source, kind, verdict, observed, dated in rows:
                if (otype, value) not in wanted:
                    continue
                m = out.setdefault((otype, value), {"report": set(), "mention": set(), "claimed_target": set(),
                                                    "assessed_bad": set(), "old": {}, "latest": None})
                key = "assessed_bad" if kind == "assessment" and verdict in ASSESSED_BAD else kind
                if key in ("report", "assessed_bad") and ages.too_old(otype, dated):
                    m["old"][source] = max(m["old"].get(source, ""), str(dated)[:10])     # shown, but does not count
                elif key in ("report", "mention", "claimed_target", "assessed_bad"):
                    m[key].add(source)
                if observed and (not m["latest"] or observed > m["latest"]):
                    m["latest"] = observed
    return out


def _source_name(source: str) -> str:
    """'rss:talos' -> 'talos', 'bluesky:someone.bsky.social' -> '@someone.bsky.social'."""
    kind, _, name = source.partition(":")
    if kind in ("telegram", "bluesky"):
        return "@" + name
    return name or source


def _names(sources, limit=3):
    names = sorted(_source_name(s) for s in sources)
    return ", ".join(names[:limit]) + (f" +{len(names) - limit} more" if len(names) > limit else "")


def noise_for(ioc_type, value, own_domains=(), network=False):
    """'Is this noise?' context for one indicator: provider ranges for IPs; popularity, free-hosting platform,
    look-alike and registration age for domains and URL hosts. network=True allows the RDAP age lookup."""
    host = value if ioc_type in ("ip", "domain") else ((urlsplit(value).hostname or "") if ioc_type == "url" else "")
    host = host.lower().strip("[]")
    if not host:
        return {}
    try:
        ipaddress.ip_address(host)
        return {"host": host, "ranges": noise_mod.ip_context(host)}
    except ValueError:
        pass
    dctx = noise_mod.domain_context(host)
    out = {"host": host, "domain": dctx, "path": urlsplit(value).path if ioc_type == "url" else ""}
    if dctx["popular"]:
        return out   # top sites: no look-alike / age checks needed
    out["lookalike"] = lookalike(host, own_domains)
    if not dctx["user_content"]:   # a site ON a platform has the platform's age, which says nothing
        out["age"] = noise_mod.domain_age(host, network=network)
    return out


def _apply_noise(ioc_type, nz, level, basis, reasons, context, memory, listed, value="", looked_up=False):
    """Fold the noise context into a row. Returns (level, basis, tags)."""
    tags = []
    if not nz:
        return level, basis, tags
    blocklisted_bad = any(m.get("verdict") == "MALICIOUS" for m in (listed or []))
    ranges, dctx = nz.get("ranges") or [], nz.get("domain") or {}
    primary = ranges[0] if ranges else None
    known_good = None
    if ioc_type == "ip" and primary and primary["category"] == "service":
        known_good = ("Known infrastructure", f"{primary['service']}, in {primary['provider']}'s published IP ranges: {primary['meaning']}")
        tags.append(("ok", f"{primary['provider']} service"))
    elif ioc_type == "domain" and dctx.get("popular"):
        known_good = ("Popular site", f"Tranco rank #{dctx['rank']:,} among the world's most visited domains")
        tags.append(("ok", f"Tranco #{dctx['rank']:,}"))
    # Popularity explains stray mentions. It does not outweigh what a lookup found about this very address
    found_bad = level == "MALICIOUS" or (looked_up and level == "SUSPICIOUS")
    if known_good and not found_bad and not blocklisted_bad:
        if memory.get("report") or memory.get("assessed_bad"):
            context.append("Appears in threat reports, most likely as collateral (the site phishers imitate, or a service "
                           "malware contacts to test its connection), not as attacker infrastructure")
        level, basis = "CLEAN", known_good[0]
        reasons.insert(0, known_good[1])
    elif known_good:
        context.append(f"{known_good[1]}, but {'a blocklist lists it' if blocklisted_bad else 'the sources above report it'}, "
                       f"so it stays {level.lower()}. Popular sites get abused and hacked too")
    if primary and primary["category"] == "vpn" and any(m.get("feed") == "tor_exits" for m in (listed or [])):
        primary = None   # the Tor exit list is more precise than a generic VPN range
    if ioc_type == "url" and WEBHOOK.match(value):
        reasons.insert(0, "A webhook: programs use it to send messages into a chat. Malware uses them to send out stolen "
                          "data, so check which program contacted it")
        tags.append(("warn", "webhook"))
        dctx = {**dctx, "popular": False}
    elif ioc_type == "url" and not dctx.get("platform") and dctx.get("rank") and dctx["rank"] <= POPULAR_URL_RANK \
            and not RISKY_DOWNLOAD.search(nz.get("path", "")) and level in ("UNKNOWN", "CLEAN") and not listed:
        level, basis = "CLEAN", "Popular site"
        reasons.insert(0, f"On {nz['host']}, Tranco rank #{dctx['rank']:,}: a page on one of the world's most visited sites")
        tags.append(("ok", f"Tranco #{dctx['rank']:,}"))
    elif ioc_type == "url" and dctx.get("platform"):
        context.append(f"Hosted on {dctx['platform']}: anyone can publish there, so judge this exact address")
        tags.append(("warn", dctx["platform"]))
    if primary and primary["category"] != "service":
        context.append(f"{primary['provider']}, {primary['service']}: {primary['meaning']}")
        tags.append(("warn" if primary["category"] == "vpn" else "info",
                     {"cdn": f"{primary['provider']} CDN", "vpn": "VPN exit", "cloud": f"{primary['provider']} cloud",
                      "hosting": "datacenter"}[primary["category"]]))
    if ioc_type == "url" and dctx.get("popular") and basis != "Popular site":
        context.append(f"On a popular site (Tranco #{dctx['rank']:,}): judge the full address, popular sites host abuse too")
    if dctx.get("user_content") and ioc_type != "url":
        context.append(f"Hosted on {dctx['platform']}: anyone can publish there for free, so the platform's reputation "
                       f"says nothing about this site")
        tags.append(("warn", dctx["platform"]))
    elif dctx.get("rank") and not dctx.get("popular") and not dctx.get("platform"):
        context.append(f"Fairly popular site (Tranco #{dctx['rank']:,})")
    lk = nz.get("lookalike")
    if lk:
        reasons.insert(0, f"Look-alike of {lk[0]}: {nz['host']} {lk[1]}")
        tags.append(("bad", "look-alike"))
        if level in ("UNKNOWN", "CLEAN"):
            level, basis = "SUSPICIOUS", "Look-alike domain"
    age = nz.get("age")
    if age and age.get("created"):
        when = f"registered {age['created']}" + (f" via {age['registrar']}" if age.get("registrar") else "")
        if age["young"]:
            reasons.insert(0, f"Newly registered: {age['age_days']} day{'s' if age['age_days'] != 1 else ''} old "
                              f"({when}). Brand-new domains are a common phishing and malware signal")
            tags.append(("bad", f"{age['age_days']} days old"))
            if level in ("UNKNOWN", "CLEAN"):
                level, basis = "SUSPICIOUS", "Newly registered domain"
        elif age["recent"]:
            context.append(f"Recently registered: {age['age_days']} days old ({when})")
            tags.append(("warn", f"{age['age_days']} days old"))
        else:
            years = age["age_days"] // 365
            context.append(f"Domain {when}" + (f" ({years} year{'s' if years != 1 else ''} ago)" if years else ""))
    elif age and age.get("error", "").startswith("not found"):
        context.append("Not found in the domain registry: unregistered, suspended or taken down")
    return level, basis, tags


def row_for(ioc_type, value, *, report=None, listed=None, memory=None, count=1, defanged=None, noise=None):
    """One triage row. `report` is a full lookup (cached or just fetched); the rest is local context."""
    listed = listed or []
    memory = memory or {}
    reasons, basis = [], None
    level = "UNKNOWN"
    score = None
    old_note = None
    incomplete = False

    if report and report.get("stale"):
        # Offline with a lookup older than 24 h. Old bad news still counts; old good news is not proof, and a
        # blocklist that lists the indicator today beats it, so those fall through to the local evidence.
        old = compute_risk_score(report)["level"]
        listed_bad = any(m.get("verdict") == "MALICIOUS" for m in listed)
        if old != "MALICIOUS" and (old != "SUSPICIOUS" or listed_bad):
            old_note = f"Lookup from {report['cached_time'][:10]} said {old.lower()}, but it is over a day old: look it up again when online"
            report = None

    if report:
        risk = compute_risk_score(report)
        level, score = risk["level"], risk["score"]
        basis = f"Older lookup from {report['cached_time']} (offline: may be out of date)" if report.get("stale") else \
            ("Full lookup, cached " + report["cached_time"]) if report.get("from_cache") else "Full lookup, just now"
        pos = sorted((f for f in risk["factors"] if f["points"] > 0), key=lambda f: -f["points"])
        neg = sorted((f for f in risk["factors"] if f["points"] < 0), key=lambda f: f["points"])
        # Lead with the evidence that decided the verdict, then show one piece pointing the other way,
        # so a CLEAN 0/100 row never lists only "bad" reasons (or a MALICIOUS row only "good" ones).
        primary, counter = (neg, pos) if level == "CLEAN" else (pos, neg)
        shown = (primary[:2] + counter[:1]) if primary and counter else (primary or counter)[:3]
        for f in shown:
            reasons.append(f"{'+' if f['points'] > 0 else ''}{f['points']} {f['source']}: {f['reason']}")
        if risk.get("confidence_note") and primary and counter:
            reasons.append(f"{risk.get('confidence', 'Low')} confidence: {risk['confidence_note']}")
        cover = risk["coverage"]
        if risk["label"] == "INCOMPLETE":
            basis = f"Incomplete lookup: {cover['answered']} of {cover['asked']} sources answered"
            reasons.append(f"No answer from {', '.join(cover['failed'][:4])}{' and others' if len(cover['failed']) > 4 else ''}. Try again in a few minutes")
        elif risk["label"] == "NO DETECTIONS":
            reasons.append("No detections: no source reports anything bad, but none vouches for it either. New attacker addresses look like this too")
        elif not reasons:
            reasons.append("No source produced evidence either way")
        incomplete = risk["label"] == "INCOMPLETE"
    else:
        bad = [m for m in listed if m.get("verdict") == "MALICIOUS"]
        if bad:
            level, basis = "MALICIOUS", "Local blocklists"
            reasons += [describe_feed_match(m) for m in bad[:3]]
        elif listed:
            level, basis = "SUSPICIOUS", "Local blocklists"
            reasons += [describe_feed_match(m) for m in listed[:3]]
        if memory.get("assessed_bad"):
            if level == "UNKNOWN":
                level, basis = "SUSPICIOUS", "Earlier assessment"
            reasons.append(f"Assessed malicious/suspicious earlier by {_names(memory['assessed_bad'])}")
        if memory.get("report"):
            if level == "UNKNOWN":
                level, basis = "SUSPICIOUS", "Threat reports"
            published = distinct(memory["report"])
            reasons.append(f"Published as an indicator in {len(published)} threat report source{'s' if len(published) > 1 else ''}: "
                           f"{_names(published)}")
        if level == "UNKNOWN":
            basis = "Not in local intelligence" if not memory else "Local intelligence"

    context = [old_note] if old_note else []
    old = {s: d for s, d in (memory.get("old") or {}).items() if s not in memory.get("report", ()) and s not in memory.get("assessed_bad", ())}
    if old:
        years = sorted({d[:4] for d in old.values()})
        context.append(f"Reported in {years[0] if len(years) == 1 else years[0] + ' to ' + years[-1]} by {_names(distinct(old))}. "
                       f"Too long ago to count: {ages.WHY.get(ioc_type, 'things change')}")
    if memory.get("claimed_target"):
        context.append(f"Named as a VICTIM by {_names(memory['claimed_target'])}: if this is yours, check for "
                       f"DDoS, defacement or a leak")
    if memory.get("mention") and level == "UNKNOWN" and not report:
        strangers = {s for s in memory["mention"] if s.startswith("bluesky:")}
        if memory["mention"] - strangers:
            context.append(f"Mentioned (not as an indicator) by {_names(memory['mention'] - strangers)}")
        if strangers:
            context.append(f"Mentioned on Bluesky by {_names(strangers)}. Anybody can post there, so this alone proves nothing")
    if report and report.get("left_out"):
        context.append(f"Looked up without the {' and '.join(report['left_out'])} in the link, to keep it private")

    level, basis, tags = _apply_noise(ioc_type, noise, level, basis, reasons, context, memory, listed,
                                      value=value, looked_up=bool(report))
    seen_sources = distinct(set().union(*(memory.get(k, set()) for k in ("report", "mention", "claimed_target", "assessed_bad")))) \
        if memory else []
    return {
        "tags": tags, "noise": bool(tags and tags[0][0] == "ok" and level == "CLEAN"),
        "type": ioc_type, "type_label": TYPE_LABELS.get(ioc_type, ioc_type), "value": value,
        "defanged": defanged or value, "count": count,
        "level": level, "score": score, "basis": basis, "reasons": reasons, "context": context,
        # an incomplete lookup keeps its Enrich button, so that it can be tried again
        "enriched": bool(report) and not report.get("stale") and not (incomplete and level == "UNKNOWN"), "victim": bool(memory.get("claimed_target")),
        "seen_in": len(seen_sources), "latest": memory.get("latest"),
        "rank": (LEVEL_RANK.get(level, 2), -(score or 0), 0 if reasons else 1, -len(seen_sources), -count),
    }


def _with_server(row, own_domains=()):
    """A link nobody reported, on a server that is reported: it takes the server's verdict. Not on a shared server."""
    if row["type"] != "url" or row["level"] != "UNKNOWN":
        return row
    host = (urlsplit(row["value"]).hostname or "").lower()
    kind = "ip" if is_ip(host) else "domain"
    if not host or blocking.shared(host):
        return row
    pair = (kind, host)
    server = row_for(kind, host, report=saved_lookup(kind, host), listed=match_many([pair]).get(pair), memory=_memory([pair]).get(pair),
                     noise=noise_for(kind, host, own_domains))
    if server["level"] not in ASSESSED_BAD:
        return row
    row["level"], row["basis"] = server["level"], "Flagged server"
    row["reasons"] = [f"No source knows this exact link, but its server {defang(host, kind)} is {server['level'].lower()}"] \
        + server["reasons"][:2] + [r for r in row["reasons"] if r not in server["reasons"]][:1]
    row["rank"] = (LEVEL_RANK[row["level"]],) + row["rank"][1:]
    return row


def _used_by_command(value, text):
    """True when a download or run command stands shortly before the value, on the same line."""
    at = text.find(value)
    for _ in range(20):
        if at < 0:
            return False
        if COMMAND_BEFORE.search(text[max(0, at - 200):at].rsplit("\n", 1)[-1]):
            return True
        at = text.find(value, at + 1)
    return True   # repeated very often: worth a look


def well_known(row, listed=None, memory=None):
    """What to say about a well-known site or service, or None when the row must stay an indicator."""
    memory = memory or {}
    if listed or row["victim"] or row["level"] in ASSESSED_BAD:
        return None
    if row["type"] != "url":
        return row["reasons"][0] if row["noise"] else None
    parts = urlsplit(row["value"])
    host, rest = (parts.hostname or "").lower(), (parts.query + parts.fragment).lower()
    if RISKY_DOWNLOAD.search(parts.path) or "http" in rest or "://" in parts.path or "%3a%2f" in parts.path.lower():
        return None
    if host.removeprefix("www.") in REPO_SITES:
        if memory.get("report") or memory.get("assessed_bad") or rest or not REPO_PAGE.match(parts.path):
            return None
        return "A project page, not a file download. Anyone can publish there, so check that you expect this project"
    popular = [label for kind, label in row["tags"] if kind == "ok"]
    return f"A page on one of the world's most visited sites ({popular[0]})" if row["noise"] and popular else None


def _cve_rows(items):
    cves = [i.value.upper() for i in items]
    if not cves:
        return [], []
    errors = [e for e in (refresh_kev_if_stale(),) if e]
    kev = _kev_lookup(cves)
    epss, err = get_epss(cves)
    if err:
        errors.append(err)
    ex = exploits_for(cves)
    rows = []
    for i in items:
        cve = i.value.upper()
        k, e, x = kev.get(cve), epss.get(cve) or {}, ex.get(cve)
        maturity = x["maturity"] if x else "none known"
        if k:
            priority, level = ("Act now: exploited, ransomware" if k["ransomware"] else "Act now: exploited in the wild"), "MALICIOUS"
        elif maturity in ("weaponized", "verified exploit") or (e.get("epss") or 0) >= 0.10:
            priority, level = "High: exploit available / likely", "SUSPICIOUS"
        elif maturity == "public PoC":
            priority, level = "Elevated: public PoC", "SUSPICIOUS"
        else:
            priority, level = "No exploitation known", "UNKNOWN"
        rows.append({"cve": cve, "kev": k, "epss": e.get("epss"), "maturity": maturity, "priority": priority,
                     "level": level, "count": i.count})
    rows.sort(key=lambda r: (LEVEL_RANK[r["level"]], -(r["epss"] or 0)))
    return rows, errors


USER_NAME = "user name"
_USER_IN_PATH = re.compile(r"(?i)[a-z]:\\{1,4}users\\{1,4}([\w-]+(?:\.[\w-]+)+)|(?<![\\\w:])[A-Z][A-Z0-9-]{1,14}\\{1,2}([a-z][\w-]*(?:\.[\w-]+)+)(?![\\\w.])")


def _drop_user_names(items, text):
    """"k.ng" and "w.li" look like websites (.ng and .li exist). As the value of a user field they are people, and
    must not be sent to outside services by an Enrich click."""
    if not any(i.type == "domain" and not i.suppressed and i.value.count(".") <= 2 for i in items):
        return
    names = {a or b for a, b in _USER_IN_PATH.findall(text)}
    for m in re.finditer(_FIELD.format(keys=USER_KEYS + r"|account name|user name|user_?principal_?name|login|reporter|employee"), text):
        names.add(next(g for g in m.groups() if g is not None).strip().split("\\")[-1])
    names = {n.lower() for n in names if "@" not in n}
    for i in items:
        if i.type == "domain" and not i.suppressed and i.value.lower() in names:
            i.suppressed = USER_NAME


_SENDER = re.compile(r"""(?im)(?:^|[\s{,;(])["']?(?:sender(?:_?(?:address|email|from_?address))?|(?:mail|header|envelope)?[-_ ]?from(?:_?address)?|reply[-_ ]?to|return[-_ ]?path)["']?"""
                     r"""[ \t]*[:=][^\n@]{0,80}?[\w.+-]{1,64}@((?:[a-z0-9-]+(?:\.|\[\.\]))+[a-z]{2,24})\b""")


def _sender_domains(text, items, ignore):
    """The domain of a sender or reply address in the alert. Only those: a recipient's address is your own colleague."""
    have, out = {i.value.lower() for i in items if i.type == "domain" and not i.suppressed}, []
    for m in _SENDER.finditer(text):
        d = m.group(1).replace("[.]", ".").lower()
        if d not in have and len(out) < 20:
            have.add(d)
            out += [i for i in extract_iocs(d, ignore_domains=ignore).kept if i.type == "domain" and i.lookupable]
    return out


def find(text: str, ignore=()) -> dict:
    """The indicators in a text, encoded parts included. "pairs" has the (type, value) of each one that can be looked up."""
    # Decode anything encoded (PowerShell -Enc, Base64, hex, ...) so hidden indicators get a verdict too.
    dec = decode(text)
    result = extract_iocs(text + "\n" + dec["decoded_text"] if dec["layers"] else text, ignore_domains=ignore)
    visible = None
    if dec["layers"]:
        plain = extract_iocs(text, ignore_domains=ignore)
        visible = {(i.type, i.value) for i in plain.kept} | {(i.type, i.value) for i in plain.suppressed}
    # The extractor treats links to GitHub, Google, Dropbox... as citations (right for threat reports). In an alert
    # a URL on a free-hosting platform is user content and exactly what needs a verdict, so it comes back.
    for i in result.items:
        if i.type == "url" and i.suppressed == "reference / vendor domain" and noise_mod.platform_of(urlsplit(i.value).hostname or ""):
            i.suppressed = None
    _drop_user_names(result.items, text)
    senders = _sender_domains(text, result.items, ignore)
    lookupable = [i for i in result.kept if i.lookupable] + senders
    empty = [i for i in lookupable if i.type == "hash" and i.value.lower() in EMPTY_FILE_HASHES]
    return {"decoded": dec, "result": result, "visible": visible, "senders": senders, "lookupable": lookupable, "empty": empty,
            "pairs": [(i.type, i.value) for i in lookupable if i not in empty]}


def is_ip(value):
    try:
        return bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def rows_for(pairs, listed, ignore=()):
    """Verdict rows for bare indicators, without a text around them (Incident View)."""
    memory, out = _memory(pairs), []
    for ioc_type, value in pairs:
        t, clean, _ = classify_and_validate_ioc(value)
        row = row_for(ioc_type, value, report=saved_lookup(t, clean) if t else None, listed=listed.get((ioc_type, value)),
                      noise=noise_for(ioc_type, value, ignore), memory=memory.get((ioc_type, value)))
        row = _with_server(row, ignore)
        out.append({**row, "about": well_known(row, listed.get((ioc_type, value)), memory.get((ioc_type, value)))})
    return out


def triage(text: str, ignore_domains=()) -> dict:
    ignore = [d for d in ignore_domains if d]
    found = find(text, ignore)
    dec, result, visible, senders, lookupable, empty = (found[k] for k in ("decoded", "result", "visible", "senders", "lookupable", "empty"))
    items = [i for i in lookupable if i not in empty][:MAX_INDICATORS]
    def hidden(i):
        return visible is not None and (i.type, i.value) not in visible

    filtered = [{"type": i.type, "value": i.value, "reason": _filter_reason(i), "hidden": hidden(i)} for i in result.suppressed]
    filtered += [{"type": "hash", "value": i.value, "reason": "Hash of an EMPTY (0-byte) file: every empty file has it, "
                  "so it says nothing about malware. Usually means the sensor could not read the real file",
                  "hidden": hidden(i)} for i in empty]
    cve_items = [i for i in result.kept if i.type == "cve"]
    pairs = [(i.type, i.value) for i in items]
    listed = match_many(pairs)
    memory = _memory(pairs)

    rows, known = [], []
    refanged = refang_text(text)[0].lower() if items else ""
    for i in items:
        t, clean, _ = classify_and_validate_ioc(i.value)
        report = saved_lookup(t, clean) if t else None
        row = row_for(i.type, i.value, report=report, listed=listed.get((i.type, i.value)),
                      noise=noise_for(i.type, i.value, ignore),
                      memory=memory.get((i.type, i.value)), count=i.count, defanged=defang(i.value, i.type))
        row = _with_server(row, ignore)
        row["hidden"] = hidden(i)
        row["roles"] = ["sender's domain"] if i in senders else []
        row["about"] = None if row["hidden"] or _used_by_command(i.value.lower(), refanged) else \
            well_known(row, listed.get((i.type, i.value)), memory.get((i.type, i.value)))
        (known if row["about"] else rows).append(row)
    rows.sort(key=lambda r: r["rank"])
    cve_rows, errors = _cve_rows(cve_items)
    if result.truncated:
        errors.append("Very long text: only the first 500,000 characters were checked")

    counts = {lvl: sum(1 for r in rows if r["level"] == lvl) for lvl in LEVEL_RANK}
    high = [b for b in dec["behaviours"] if b["severity"] == "high"]
    n = len(dec["behaviours"])
    behaviour_text = (f"No known-bad indicator, but the commands show {n} attacker behaviour{'s' if n > 1 else ''} "
                      f"(e.g. {high[0]['label'].split(' (')[0][:1].lower() + high[0]['label'].split(' (')[0][1:]}): investigate as likely malicious") if high else ""
    if counts["MALICIOUS"]:
        headline = ("MALICIOUS", f"{counts['MALICIOUS']} known-malicious indicator{'s' if counts['MALICIOUS'] > 1 else ''}: "
                                 "treat as a likely true positive and escalate")
    elif counts["SUSPICIOUS"]:
        headline = ("SUSPICIOUS", "Suspicious indicators present: investigate before closing")
    elif behaviour_text:
        headline = ("SUSPICIOUS", behaviour_text)
    elif rows and counts["CLEAN"] == len(rows):
        headline = ("CLEAN", CLEAN_TEXT)
    elif rows and all(r["enriched"] or r["level"] == "CLEAN" for r in rows):
        headline = ("UNKNOWN", NOTHING_FOUND_TEXT)
    elif known and not rows:
        headline = ("CLEAN" if all(r["level"] == "CLEAN" for r in known) else "UNKNOWN",
                    "Only well-known sites were found: check that you expect them" + (" (CVEs listed below)" if cve_rows else ""))
    elif rows:
        headline = ("UNKNOWN", "Nothing known-bad in local intelligence: enrich the unknown indicators before closing")
    elif n:
        headline = ("UNKNOWN", f"No public indicators to check, but the commands show {n} suspicious behaviour{'s' if n > 1 else ''}: read them before closing")
    else:
        headline = ("UNKNOWN", "No public indicators found in the text" + (" (CVEs listed below)" if cve_rows else ""))
    internal = sum(1 for f in filtered if f["reason"].startswith(("Internal", "Private")))
    return {
        "rows": rows, "known": known, "cves": cve_rows, "counts": counts, "headline": headline,
        "unknown": sum(1 for r in rows if not r["enriched"] and r["level"] == "UNKNOWN"),
        "not_enriched": sum(1 for r in rows if not r["enriched"]),
        "victims": sum(1 for r in rows if r["victim"]),
        "suppressed": len(filtered), "filtered": filtered, "internal": internal,
        "truncated": len(lookupable) - len(empty) > MAX_INDICATORS,
        "chars": len(text), "errors": errors,
        "decoded": dec, "behaviour_text": behaviour_text, "hidden": sum(1 for r in rows if r["hidden"]),
    }


def live_row(ioc_type: str, value: str, report: dict, own_domains=()) -> dict:
    """Re-build one row after a live lookup, keeping the local context (blocklists, sightings).
    Also checks the domain's registration date (RDAP), which the first pass only reads from cache."""
    pair = (ioc_type, value)
    listed, memory = match_many([pair]).get(pair), _memory([pair]).get(pair)
    row = row_for(ioc_type, value, report=report, listed=listed, memory=memory, defanged=defang(value, ioc_type),
                  noise=noise_for(ioc_type, value, own_domains, network=True))
    row = _with_server(row, own_domains)
    row["about"] = well_known(row, listed, memory)
    return row
