"""Vulnerability intelligence: CISA KEV + FIRST EPSS (both free and keyless).

Turns Shodan's long, banner-inferred CVE lists into a prioritized view:
  - KEV:  is this CVE known to be exploited in the wild (and used by ransomware)?
  - EPSS: probability it will be exploited in the next 30 days.
"""
import threading
import time

import requests

from . import net
from .db import connect

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

KEV_REFRESH_SECONDS = 86400      # re-download the catalog once a day
KEV_RETRY_SECONDS = 3600         # after a failed download, wait an hour before trying again
EPSS_TTL_SECONDS = 86400         # EPSS is published daily
EPSS_BATCH = 50
MAX_CVES = 300
HIGH_EPSS = 0.10                 # >=10% chance of exploitation in 30 days is a high score

_kev_lock = threading.Lock()


def _meta_get(conn, key):
    row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def _meta_set(conn, key, value):
    conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (key, str(value)))


def kev_catalog_size() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]


def refresh_kev_if_stale(force: bool = False):
    """Download the KEV catalog if it's older than a day (or always, if force). Returns an error
    string or None. On failure the previous (stale) copy keeps being used."""
    if net.connectivity.is_offline():
        return net.connectivity.MESSAGE if force else None
    with _kev_lock:
        now = time.time()
        with connect() as conn:
            refreshed = float(_meta_get(conn, "kev_refreshed_at") or 0)
            attempted = float(_meta_get(conn, "kev_attempted_at") or 0)
            if not force and (now - refreshed < KEV_REFRESH_SECONDS or now - attempted < KEV_RETRY_SECONDS):
                return None
            _meta_set(conn, "kev_attempted_at", now)

        try:
            resp = net.get("cisa_kev", KEV_URL, timeout=30)
            if resp.status_code != 200:
                return f"CISA KEV download failed (HTTP {resp.status_code}); using cached catalog"
            vulns = resp.json().get("vulnerabilities", [])
        except (requests.RequestException, ValueError) as exc:
            return f"CISA KEV download failed ({exc}); using cached catalog"

        rows = [
            (v["cveID"].upper(), v.get("vendorProject"), v.get("product"), v.get("vulnerabilityName"),
             v.get("dateAdded"), v.get("knownRansomwareCampaignUse"), v.get("dueDate"))
            for v in vulns if v.get("cveID")
        ]
        if not rows:
            return "CISA KEV catalog was empty; using cached catalog"
        with connect() as conn:
            conn.execute("DELETE FROM kev_catalog")
            conn.executemany("INSERT OR REPLACE INTO kev_catalog VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
            _meta_set(conn, "kev_refreshed_at", now)
        print(f"[vulns] CISA KEV catalog refreshed: {len(rows)} CVEs")
        return None


def _kev_lookup(cves):
    if not cves:
        return {}
    with connect() as conn:
        rows = conn.execute(
            f"SELECT cve_id, vendor, product, name, date_added, ransomware_use FROM kev_catalog "
            f"WHERE cve_id IN ({','.join('?' * len(cves))})",
            cves,
        ).fetchall()
    return {r[0]: {"vendor": r[1], "product": r[2], "name": r[3], "date_added": r[4], "ransomware": r[5] == "Known"}
            for r in rows}


def get_epss(cves):
    """Return ({cve: {"epss", "percentile"}}, error). Serves cached scores, fetches the rest in batches."""
    now = time.time()
    offline = net.connectivity.is_offline()
    scores, error = {}, None
    with connect() as conn:
        rows = conn.execute(
            f"SELECT cve_id, epss, percentile, fetched_at FROM epss_scores "
            f"WHERE cve_id IN ({','.join('?' * len(cves))})",
            cves,
        ).fetchall()
    for cve, epss, pct, fetched_at in rows:
        if offline or now - fetched_at < EPSS_TTL_SECONDS:   # offline: an older score beats none
            scores[cve] = {"epss": epss, "percentile": pct}

    missing = [c for c in cves if c not in scores]
    if offline:
        return scores, "EPSS score not saved yet (offline mode)" if missing else None
    for i in range(0, len(missing), EPSS_BATCH):
        batch = missing[i:i + EPSS_BATCH]
        try:
            resp = net.get("epss", EPSS_URL, params={"cve": ",".join(batch)}, timeout=15)
            if resp.status_code != 200:
                error = f"EPSS API error (HTTP {resp.status_code})"
                break
            data = resp.json().get("data", [])
        except (requests.RequestException, ValueError) as exc:
            error = f"EPSS lookup failed: {exc}"
            break

        to_store = []
        returned = set()
        for d in data:
            cve = str(d.get("cve", "")).upper()
            try:
                epss, pct = float(d["epss"]), float(d["percentile"])
            except (KeyError, TypeError, ValueError):
                continue
            returned.add(cve)
            scores[cve] = {"epss": epss, "percentile": pct}
            to_store.append((cve, epss, pct, d.get("date"), now))
        for cve in batch:  # remember CVEs EPSS doesn't score, so we don't re-ask every lookup
            if cve not in returned:
                scores[cve] = {"epss": None, "percentile": None}
                to_store.append((cve, None, None, None, now))
        with connect() as conn:
            conn.executemany("INSERT OR REPLACE INTO epss_scores VALUES (?, ?, ?, ?, ?)", to_store)
    return scores, error


def enrich_cves(cves):
    """Prioritize a CVE list: KEV first, then by EPSS probability."""
    cves = sorted({str(c).upper() for c in cves if str(c).upper().startswith("CVE-")})[:MAX_CVES]
    if not cves:
        return {"available": True, "cves": [], "kev_count": 0, "ransomware_count": 0,
                "high_epss_count": 0, "max_epss": None, "errors": []}

    kev_error = refresh_kev_if_stale()
    kev = _kev_lookup(cves)
    epss, epss_error = get_epss(cves)

    items = []
    for c in cves:
        k = kev.get(c)
        e = epss.get(c, {})
        items.append({
            "cve": c,
            "kev": bool(k),
            "kev_name": k["name"] if k else None,
            "kev_added": k["date_added"] if k else None,
            "ransomware": bool(k and k["ransomware"]),
            "epss": e.get("epss"),
            "percentile": e.get("percentile"),
        })
    items.sort(key=lambda i: (not i["kev"], -(i["epss"] or 0), i["cve"]))
    scored = [i["epss"] for i in items if i["epss"] is not None]
    return {
        "available": True,
        "cves": items,
        "kev_count": sum(1 for i in items if i["kev"]),
        "ransomware_count": sum(1 for i in items if i["ransomware"]),
        "high_epss_count": sum(1 for i in items if (i["epss"] or 0) >= HIGH_EPSS),
        "max_epss": max(scored) if scored else None,
        "errors": [e for e in (kev_error, epss_error) if e],
    }
