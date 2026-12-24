"""Local copies of free blocklist feeds: download in bulk, match instantly with zero API calls.

Two storage modes:
  - replace: the feed is a current snapshot (e.g. Feodo C2s online now); each download replaces the last.
  - merge:   the feed is a rolling window (e.g. abuse.ch "recent" = last 48h); new rows are merged in
             and rows not seen for RETENTION_DAYS are pruned, so the local copy covers ~90 days.

Matching rules (deliberately conservative):
  - exact match on the indicator, or the IP falls inside a listed netblock  -> real evidence
  - a domain/IP merely HOSTS a listed URL (e.g. blogspot.com hosting one phishing page) -> context only
"""
import csv
import io
import ipaddress
import time
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .db import connect

RETENTION_DAYS = 90

# Display + scoring metadata per feed. live_connector: the on-demand API connector that covers the same
# data; when that connector answered a lookup, the local copy adds no extra points (no double counting).
FEED_INFO = {
    "feodo":            {"label": "Feodo Tracker", "verdict": "MALICIOUS", "points": 45, "what": "active botnet C2 server"},
    "openphish":        {"label": "OpenPhish", "verdict": "MALICIOUS", "points": 30, "what": "active phishing URL"},
    "spamhaus_drop":    {"label": "Spamhaus DROP", "verdict": "MALICIOUS", "points": 25,
                         "what": "inside a hijacked / criminal-operated netblock"},
    "tor_exits":        {"label": "Tor exit list", "verdict": None, "points": 0, "what": "Tor exit node"},
    "threatfox_export": {"label": "ThreatFox (local copy)", "verdict": "MALICIOUS", "points": 35,
                         "what": "ThreatFox IOC", "live_connector": "threatfox"},
    "urlhaus_export":   {"label": "URLhaus (local copy)", "verdict": "MALICIOUS", "points": 25,
                         "what": "malware distribution", "live_connector": "urlhaus"},
    "bazaar_export":    {"label": "MalwareBazaar (local copy)", "verdict": "MALICIOUS", "points": 45,
                         "what": "known malware sample", "live_connector": "malwarebazaar"},
}


@dataclass
class FeedRecord:
    type: str
    value: str
    threat: Optional[str] = None
    malware: Optional[str] = None
    tags: Optional[str] = None
    first_seen: Optional[str] = None
    reference: Optional[str] = None
    host: Optional[str] = None


def url_host(url: str) -> Optional[str]:
    try:
        return (urlparse(url).hostname or "").lower().rstrip(".") or None
    except ValueError:
        return None


def read_abusech_csv(text: str) -> List[dict]:
    """abuse.ch CSVs put the header in the last '#' comment line before the data, quoted values after."""
    lines = text.splitlines()
    header, data = None, []
    for line in lines:
        if line.startswith("#"):
            candidate = line.lstrip("#").strip()
            if candidate.count(",") >= 2:
                header = [h.strip().strip('"') for h in next(csv.reader([candidate]))]
        elif line.strip():
            data.append(line)
    if not data:
        return []
    reader = csv.reader(data, skipinitialspace=True)
    if header is None:  # header given as the first data row instead
        header = [h.strip().strip('"') for h in next(reader)]
    return [dict(zip(header, (v.strip() for v in row))) for row in reader if row]


# --- STORAGE ---
def _refuse_collapse(before: int, after: int):
    """A download that lost over 90% of a sizeable list is a broken or tampered file: every missing entry would
    silently stop being flagged. Small lists may shrink freely."""
    if before >= 200 and after < before / 10:
        raise RuntimeError(f"Download has only {after:,} entries (was {before:,}): looks broken, previous copy kept")


def store_feed(feed: str, records: List[FeedRecord], mode: str) -> Tuple[int, int]:
    """Store a download. Returns (total_rows_in_download, new_rows_not_seen_before)."""
    now = time.time()
    unique = {(r.type, r.value): r for r in records if r.value}
    with connect() as conn:
        existing = {(t, v) for t, v in conn.execute("SELECT type, value FROM feed_indicators WHERE feed = ?", (feed,))}
        if mode == "replace":
            _refuse_collapse(len(existing), len(unique))
            conn.execute("DELETE FROM feed_indicators WHERE feed = ?", (feed,))
        conn.executemany(
            """INSERT OR REPLACE INTO feed_indicators
                   (feed, type, value, host, threat, malware, tags, first_seen, reference, updated)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            [(feed, r.type, r.value, r.host, r.threat, r.malware, r.tags, r.first_seen, r.reference, now)
             for r in unique.values()],
        )
        if mode == "merge":
            conn.execute("DELETE FROM feed_indicators WHERE feed = ? AND updated < ?",
                         (feed, now - RETENTION_DAYS * 86400))
    return len(unique), sum(1 for k in unique if k not in existing)


def store_netblocks(feed: str, blocks: List[Tuple[str, str]]) -> Tuple[int, int]:
    """blocks: [(cidr, info)]. Always a snapshot (replace)."""
    now = time.time()
    rows = []
    for cidr, info in blocks:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if net.version == 4:
            rows.append((feed, str(net), int(net.network_address), int(net.broadcast_address), info, now))
    with connect() as conn:
        existing = {c for (c,) in conn.execute("SELECT cidr FROM feed_netblocks WHERE feed = ?", (feed,))}
        _refuse_collapse(len(existing), len(rows))
        conn.execute("DELETE FROM feed_netblocks WHERE feed = ?", (feed,))
        conn.executemany("INSERT OR REPLACE INTO feed_netblocks VALUES (?, ?, ?, ?, ?, ?)", rows)
    return len(rows), sum(1 for r in rows if r[1] not in existing)


def feed_counts() -> Dict[str, int]:
    with connect() as conn:
        counts = dict(conn.execute("SELECT feed, COUNT(*) FROM feed_indicators GROUP BY feed").fetchall())
        counts.update(dict(conn.execute("SELECT feed, COUNT(*) FROM feed_netblocks GROUP BY feed").fetchall()))
    return counts


# Which indicator types each list can say something about (URLs are also checked by their host, and hosts by
# the listed URLs they serve).
FEED_COVERS = {
    "threatfox_export": ("ip", "domain", "url", "hash"), "urlhaus_export": ("ip", "domain", "url"),
    "bazaar_export": ("hash",), "feodo": ("ip", "url"), "openphish": ("ip", "domain", "url"),
    "spamhaus_drop": ("ip",), "tor_exits": ("ip", "url"),
}


def local_coverage(ioc_type: str, matches: List[dict]) -> List[dict]:
    """What the saved lists say about one indicator, and how old each list is. For results made without live
    sources. result: listed | context (on the list, but no proof by itself) | clear | missing (never downloaded)."""
    with connect() as conn:
        updated = dict(conn.execute("SELECT name, last_success FROM collector_state").fetchall())
    counts = feed_counts()
    out = []
    for feed, types in FEED_COVERS.items():
        if ioc_type not in types:
            continue
        hits = [m for m in matches if m["feed"] == feed]
        if any(m.get("is_evidence") and m.get("verdict") == "MALICIOUS" for m in hits):
            result = "listed"
        elif hits:
            result = "context"
        else:
            result = "clear" if counts.get(feed) else "missing"
        at = updated.get(feed)
        note = "Tor exit node" if feed == "tor_exits" else "hosts listed URLs"
        out.append({"note": note, "label": _info(feed)["label"].replace(" (local copy)", ""), "result": result, "at": at,
                    "old": bool(at and time.time() - at > 3 * 86400), "detail": "; ".join(describe(m) for m in hits)})
    return out


# --- MATCHING ---
def _info(feed):
    return FEED_INFO.get(feed, {"label": feed, "verdict": None, "points": 0, "what": "listed"})


def match_many(pairs) -> Dict[Tuple[str, str], List[dict]]:
    """Match (type, value) pairs against every local feed. Returns {pair: [match, ...]} for pairs with hits."""
    pairs = list({(t, v) for t, v in pairs})
    if not pairs:
        return {}
    url_hosts = {v: url_host(v) for t, v in pairs if t == "url"}
    exact_values = sorted({v for _, v in pairs} | {h for h in url_hosts.values() if h})
    host_values = sorted({v for t, v in pairs if t in ("domain", "ip")})

    exact, hosted = {}, {}
    with connect() as conn:
        for i in range(0, len(exact_values), 500):
            chunk = exact_values[i:i + 500]
            for row in conn.execute(
                f"""SELECT feed, type, value, threat, malware, tags, first_seen, reference
                    FROM feed_indicators WHERE value IN ({','.join('?' * len(chunk))})""", chunk):
                exact.setdefault(row[2], []).append(row)
        for i in range(0, len(host_values), 500):
            chunk = host_values[i:i + 500]
            for feed, host, n, first, threats in conn.execute(
                f"""SELECT feed, host, COUNT(*), MIN(first_seen), GROUP_CONCAT(DISTINCT threat)
                    FROM feed_indicators WHERE type = 'url' AND host IN ({','.join('?' * len(chunk))})
                    GROUP BY feed, host""", chunk):
                hosted.setdefault(host, []).append((feed, n, first, threats))

        netblock_hits = {}
        for t, v in pairs:
            if t != "ip":
                continue
            try:
                ip = ipaddress.ip_address(v)
            except ValueError:
                continue
            if ip.version != 4:
                continue
            row = conn.execute(
                """SELECT feed, cidr, info FROM feed_netblocks WHERE start_int <= ? AND end_int >= ?
                   ORDER BY start_int DESC LIMIT 1""", (int(ip), int(ip))).fetchone()
            if row:
                netblock_hits[v] = row

    out = {}
    for t, v in pairs:
        matches = []
        for feed, rtype, value, threat, malware, tags, first_seen, reference in exact.get(v, []):
            if rtype == t:
                matches.append(_match(feed, "exact", threat=threat, malware=malware, tags=tags,
                                      first_seen=first_seen, reference=reference))
        if t == "url" and url_hosts.get(v):
            for feed, rtype, value, threat, malware, tags, first_seen, reference in exact.get(url_hosts[v], []):
                if rtype in ("domain", "ip"):
                    matches.append(_match(feed, "url_host_listed", threat=threat, malware=malware,
                                          first_seen=first_seen, detail=f"URL's host {value} is listed"))
        for feed, n, first, threats in hosted.get(v, []) if t in ("domain", "ip") else []:
            matches.append(_match(feed, "hosts_listed_urls", threat=threats, first_seen=first, count=n,
                                  detail=f"hosts {n} listed URL(s)"))
        if v in netblock_hits:
            feed, cidr, info = netblock_hits[v]
            matches.append(_match(feed, "netblock", detail=f"inside {cidr}" + (f" ({info})" if info else "")))
        if matches:
            out[(t, v)] = matches
    return out


def _match(feed, how, threat=None, malware=None, tags=None, first_seen=None, reference=None, count=1, detail=None):
    info = _info(feed)
    evidence = how in ("exact", "netblock", "url_host_listed")
    return {
        "feed": feed,
        "label": info["label"],
        "how": how,
        "is_evidence": evidence,
        # Hosting a listed URL is context only: shared platforms host abuse without being malicious
        "verdict": info["verdict"] if evidence else None,
        "points": info["points"] if evidence else 0,
        "live_connector": info.get("live_connector"),
        "what": info["what"],
        "threat": threat,
        "malware": malware,
        "tags": tags,
        "first_seen": (first_seen or "")[:10] or None,
        "reference": reference,
        "count": count,
        "detail": detail,
    }


def describe(m: dict) -> str:
    """One-line human description of a match."""
    if m["how"] == "hosts_listed_urls":
        return f"{m['label']}: {m['detail']}" + (f" ({m['threat']})" if m.get("threat") else "")
    parts = [m["what"]]
    if m.get("malware"):
        parts.append(m["malware"])
    if m.get("threat") and m["threat"] not in parts[0]:
        parts.append(m["threat"])
    text = f"{m['label']}: " + " · ".join(parts)
    if m.get("detail"):
        text += f" ({m['detail']})"
    if m.get("first_seen"):
        text += f", first seen {m['first_seen']}"
    return text
