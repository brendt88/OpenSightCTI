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

from .db import connect, get_cached_report
from .decoder import decode
from .exploits import exploits_for
from .extract import extract_iocs, defang, refang_text
from .feeds import match_many, describe as describe_feed_match
from .indicators import classify_and_validate_ioc
from .lookalike import lookalike
from . import noise as noise_mod
from .scoring import compute_risk_score
from .vulns import refresh_kev_if_stale, _kev_lookup, get_epss

MAX_INDICATORS = 300
POPULAR_URL_RANK = 1_000   # a URL on a top-1,000 site (not a free-hosting platform, not a file download) is noise
RISKY_DOWNLOAD = re.compile(r"(?i)\.(exe|dll|scr|msi|ps1|bat|cmd|vbs|js|hta|lnk|iso|img|zip|rar|7z|jar|apk|docm|xlsm|one)$")
# Well-known sites get a section of their own instead of a verdict row. Attackers do use these sites, so a link stays
# an indicator when it downloads a file, sends the visitor on to another address, or is used by a command.
REPO_SITES = {"github.com", "gitlab.com", "bitbucket.org"}
REPO_PAGE = re.compile(r"(?i)^/[\w.-]+(?:/[\w.-]+(?:/(?:tree|issues|pulls?|wiki|commits?|discussions|security)(?:/[^?#]*)?)?)?/?$")
COMMAND_BEFORE = re.compile(r"(?i)\b(?:download(?:string|file|data)|invoke-(?:webrequest|restmethod|expression)|iwr|irm|iex|curl|wget|"
                            r"bitsadmin|start-bitstransfer|certutil|mshta|regsvr32|rundll32|msiexec|powershell|pwsh|cmd|wscript|"
                            r"cscript|git\s+clone|command_?line|openurl|winhttp|xmlhttp)\b")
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
                f"""SELECT o.type, o.value, s.source, s.kind, s.verdict, s.observed_at
                    FROM observables o JOIN sightings s ON s.observable_id = o.id
                    WHERE o.value IN ({','.join('?' * len(chunk))})""", chunk).fetchall()
            for otype, value, source, kind, verdict, observed in rows:
                if (otype, value) not in wanted:
                    continue
                m = out.setdefault((otype, value), {"report": set(), "mention": set(), "claimed_target": set(),
                                                    "assessed_bad": set(), "latest": None})
                if kind in ("report", "mention", "claimed_target"):
                    m[kind].add(source)
                elif kind == "assessment" and verdict in ASSESSED_BAD:
                    m["assessed_bad"].add(source)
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


def _apply_noise(ioc_type, nz, level, basis, reasons, context, memory, listed):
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
    if known_good and level != "MALICIOUS" and not blocklisted_bad:
        if memory.get("report") or memory.get("assessed_bad"):
            context.append("Appears in threat reports, most likely as collateral (the site phishers imitate, or a service "
                           "malware contacts to test its connection), not as attacker infrastructure")
        level, basis = "CLEAN", known_good[0]
        reasons.insert(0, known_good[1])
    elif known_good:
        context.append(f"Note: {known_good[1]}. A blocklist still lists it, so it stays {level}")
    if primary and primary["category"] == "vpn" and any(m.get("feed") == "tor_exits" for m in (listed or [])):
        primary = None   # the Tor exit list is more precise than a generic VPN range
    if ioc_type == "url" and not dctx.get("platform") and dctx.get("rank") and dctx["rank"] <= POPULAR_URL_RANK \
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
        if not reasons:
            reasons.append("No source produced evidence either way")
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
            n = len(memory["report"])
            reasons.append(f"Published as an indicator in {n} threat report source{'s' if n > 1 else ''}: "
                           f"{_names(memory['report'])}")
        if level == "UNKNOWN":
            basis = "Not in local intelligence" if not memory else "Local intelligence"

    context = [old_note] if old_note else []
    if memory.get("claimed_target"):
        context.append(f"Named as a VICTIM by {_names(memory['claimed_target'])}: if this is yours, check for "
                       f"DDoS, defacement or a leak")
    if memory.get("mention") and level == "UNKNOWN" and not report:
        context.append(f"Mentioned (not as an indicator) by {_names(memory['mention'])}")

    level, basis, tags = _apply_noise(ioc_type, noise, level, basis, reasons, context, memory, listed)
    seen_sources = set().union(*(memory.get(k, set()) for k in ("report", "mention", "claimed_target", "assessed_bad"))) \
        if memory else set()
    return {
        "tags": tags, "noise": bool(tags and tags[0][0] == "ok" and level == "CLEAN"),
        "type": ioc_type, "type_label": TYPE_LABELS.get(ioc_type, ioc_type), "value": value,
        "defanged": defanged or value, "count": count,
        "level": level, "score": score, "basis": basis, "reasons": reasons, "context": context,
        "enriched": bool(report) and not report.get("stale"), "victim": bool(memory.get("claimed_target")),
        "seen_in": len(seen_sources), "latest": memory.get("latest"),
        "rank": (LEVEL_RANK.get(level, 2), -(score or 0), 0 if reasons else 1, -len(seen_sources), -count),
    }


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


def triage(text: str, ignore_domains=()) -> dict:
    ignore = [d for d in ignore_domains if d]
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
    lookupable = [i for i in result.kept if i.lookupable]
    empty = [i for i in lookupable if i.type == "hash" and i.value.lower() in EMPTY_FILE_HASHES]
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
        report = get_cached_report(f"{t}:{clean}") if t else None
        row = row_for(i.type, i.value, report=report, listed=listed.get((i.type, i.value)),
                      noise=noise_for(i.type, i.value, ignore),
                      memory=memory.get((i.type, i.value)), count=i.count, defanged=defang(i.value, i.type))
        row["hidden"] = hidden(i)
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
                      f"(e.g. {high[0]['label'].split(' (')[0].lower()}): investigate as likely malicious") if high else ""
    if counts["MALICIOUS"]:
        headline = ("MALICIOUS", f"{counts['MALICIOUS']} known-malicious indicator{'s' if counts['MALICIOUS'] > 1 else ''}: "
                                 "treat as a likely true positive and escalate")
    elif counts["SUSPICIOUS"]:
        headline = ("SUSPICIOUS", "Suspicious indicators present: investigate before closing")
    elif behaviour_text:
        headline = ("SUSPICIOUS", behaviour_text)
    elif rows and counts["CLEAN"] == len(rows):
        headline = ("CLEAN", "Every indicator was fully looked up and looks clean")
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
    row["about"] = well_known(row, listed, memory)
    return row
