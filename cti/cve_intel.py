"""Everything the platform knows about one CVE, for the CVE page.

  - Description / CVSS: NVD (keyless, fetched once per CVE per week when the page is opened),
    falling back to the offline descriptions from PoC-in-GitHub / Nuclei.
  - CISA KEV entry and FIRST EPSS score (cti/vulns.py).
  - Public exploits: Metasploit, Exploit-DB, GitHub PoCs, Nuclei (cti/exploits.py, local).
  - Collected articles and IOC-repo files that mention it (sightings of observable type "cve").
"""
import re
import time

from . import net
from .db import connect, get_intel_profile
from .extract import CVE_RE, cve_id
from .exploits import exploits_for, SOURCES as EXPLOIT_SOURCES
from .publishers import KIND_SQL
from .vulns import refresh_kev_if_stale, _kev_lookup, get_epss

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_TTL_SECONDS = 7 * 86400
NVD_RETRY_SECONDS = 3600


def parse_cve_id(text: str):
    m = CVE_RE.fullmatch((text or "").strip())
    return cve_id(m) if m else None


def _nvd_fetch(cve: str) -> dict:
    resp = net.get("nvd", NVD_URL, params={"cveId": cve}, timeout=15)
    if resp.status_code != 200:
        raise RuntimeError(f"NVD answered HTTP {resp.status_code}")
    vulns = resp.json().get("vulnerabilities") or []
    if not vulns:
        return {"found": False}
    c = vulns[0].get("cve", {})
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), None)
    cvss = severity = vector = None
    metrics = c.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = next((x for x in metrics[key] if x.get("type") == "Primary"), metrics[key][0])
            data = m.get("cvssData", {})
            cvss, vector = data.get("baseScore"), data.get("vectorString")
            severity = data.get("baseSeverity") or m.get("baseSeverity")
            break
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    return {"found": True, "description": desc, "cvss": cvss, "severity": severity, "vector": vector,
            "cwe": ", ".join(cwes) or None, "published": (c.get("published") or "")[:10] or None}


def get_cve_info(cve: str, fetch: bool = True) -> dict:
    """Cached description/CVSS. Calls NVD at most once a week per CVE (once an hour after a failure)."""
    with connect() as conn:
        row = conn.execute(
            """SELECT description, description_source, cvss, severity, cvss_vector, cwe, published, nvd_fetched_at
               FROM cve_info WHERE cve_id = ?""", (cve,)).fetchone()
        last_fail = conn.execute("SELECT value FROM meta WHERE key = ?", (f"nvd_fail:{cve}",)).fetchone()
    info = dict(zip(("description", "description_source", "cvss", "severity", "vector", "cwe", "published",
                     "nvd_fetched_at"), row)) if row else {}
    info["error"] = None
    fresh = info.get("nvd_fetched_at") and time.time() - info["nvd_fetched_at"] < NVD_TTL_SECONDS
    recently_failed = last_fail and time.time() - float(last_fail[0]) < NVD_RETRY_SECONDS
    if not fetch or fresh or recently_failed:
        return info
    if net.connectivity.is_offline():
        info["error"] = "Offline mode: showing saved data only. NVD details load the next time you open this page online."
        return info
    try:
        nvd = _nvd_fetch(cve)
    except Exception as exc:  # NVD is often slow; the page still works with offline data
        with connect() as conn:
            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (f"nvd_fail:{cve}", str(time.time())))
        info["error"] = f"NVD unavailable ({net.redact(exc)[:120]}); showing offline data."
        return info
    now = time.time()
    with connect() as conn:
        conn.execute("DELETE FROM meta WHERE key = ?", (f"nvd_fail:{cve}",))
        if nvd["found"]:
            conn.execute(
                """INSERT INTO cve_info (cve_id, description, description_source, cvss, severity, cvss_vector, cwe,
                                         published, nvd_fetched_at, fetched_at)
                   VALUES (?, ?, 'NVD', ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(cve_id) DO UPDATE SET
                       description = COALESCE(excluded.description, cve_info.description),
                       description_source = CASE WHEN excluded.description IS NOT NULL THEN 'NVD'
                                                 ELSE cve_info.description_source END,
                       cvss = excluded.cvss, severity = excluded.severity, cvss_vector = excluded.cvss_vector,
                       cwe = excluded.cwe, published = excluded.published, nvd_fetched_at = excluded.nvd_fetched_at""",
                (cve, nvd["description"], nvd["cvss"], nvd["severity"], nvd["vector"], nvd["cwe"], nvd["published"],
                 now, now),
            )
        else:
            conn.execute(
                """INSERT INTO cve_info (cve_id, nvd_fetched_at, fetched_at) VALUES (?, ?, ?)
                   ON CONFLICT(cve_id) DO UPDATE SET nvd_fetched_at = excluded.nvd_fetched_at""", (cve, now, now))
            info["error"] = "NVD has no record of this CVE yet (reserved, rejected, or very new)."
    out = get_cve_info(cve, fetch=False)
    out["error"] = info["error"]
    return out


def collected_mentions(cve: str, limit: int = 50):
    """Collected documents (articles, IOC-repo files) that mention the CVE, newest first."""
    with connect() as conn:
        rows = conn.execute(
            f"""SELECT DISTINCT d.id, d.source, d.title, d.url, d.published_at, d.fetched_at, {KIND_SQL}
               FROM observables o JOIN sightings s ON s.observable_id = o.id
               JOIN documents d ON d.source = s.source AND (d.url = s.source_ref OR d.external_id = s.source_ref)
               WHERE o.type = 'cve' AND o.value = ?
               ORDER BY COALESCE(d.published_at, '') DESC LIMIT ?""",
            (cve, limit),
        ).fetchall()
    return [dict(zip(("id", "source", "title", "url", "published_at", "fetched_at", "kind"), r)) for r in rows]


def cve_profile(cve: str) -> dict:
    kev_error = refresh_kev_if_stale()
    kev = _kev_lookup([cve]).get(cve)
    epss, epss_error = get_epss([cve])
    ex = exploits_for([cve]).get(cve)
    info = get_cve_info(cve)
    intel = get_intel_profile("cve", cve)
    return {
        "cve": cve,
        "info": info,
        "kev": kev,
        "epss": epss.get(cve) or {},
        "exploits": ex,
        "exploit_sources": EXPLOIT_SOURCES,
        "mentions": collected_mentions(cve),
        "intel": intel,
        "errors": [e for e in (kev_error, epss_error, info.get("error")) if e],
    }
