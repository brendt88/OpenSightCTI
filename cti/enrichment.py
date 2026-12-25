"""Enrichment orchestrator: fan out to connectors, merge results, correlate, cache, record sightings.

Kept free of Flask so background collectors (Telegram, RSS, feeds) can call it directly.
"""
import json
import time
import sqlite3
import ipaddress
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

from . import connectivity, linkprivacy, rdap
from .connectors import get_connector, extra_connectors
from .connectors.otx import named_actors
from .correlation import correlate_intelligence
from .db import connect, save_cached_report, record_intel, observable_count
from .indicators import classify_and_validate_ioc, is_public_ip
from .models import Relationship
from .scoring import coverage
from .vulns import enrich_cves

VT = get_connector("virustotal")
OTX = get_connector("otx")
SHODAN = get_connector("shodan")


def saved_report(ioc_type: str, clean_ioc: str, exact: bool = False):
    """The cached lookup, or None. Never goes online. An old one (offline mode only) gets today's local
    blocklist result, because that part can still be checked."""
    report = linkprivacy.saved(ioc_type, clean_ioc, exact)
    if report:
        clean_ioc = report["ioc_value"]
        report.setdefault("ai_briefs", {})
        report.setdefault("sources", {})
        for s in report.get("source_status") or []:
            if s.get("state") == "error" and "not found in" in (s.get("detail") or ""):
                s["state"] = "no_data"   # saved before "never seen" counted as an answer
        otx = report.get("otx") or {}
        otx["adversaries"] = named_actors(otx.get("adversaries"))
        if report.get("vt") and otx:   # same facts, today's wording
            report["correlation"] = correlate_intelligence(report["vt"], otx, report.get("shodan") or {})
        if report.get("stale"):
            report["sources"]["blocklists"] = get_connector("blocklists").lookup(ioc_type, clean_ioc)
            report["source_status"] = build_source_status(ioc_type, report)
            report["source_views"] = build_source_views(report)
    return report


def fetch_report(ioc_type: str, clean_ioc: str, exact: bool = False):
    """Return (report, error, made_live_vt_call). Uses cache first; otherwise does live lookups.
    Personal parts of a link are left out first, unless the analyst asked for the exact link."""
    value, left_out = (clean_ioc, []) if exact else linkprivacy.for_lookup(ioc_type, clean_ioc)
    report, error, live = _fetch(ioc_type, value)
    if report:
        report["left_out"] = left_out
    return report, error, live


def _fetch(ioc_type: str, clean_ioc: str):
    cache_key = f"{ioc_type}:{clean_ioc}"
    cached = saved_report(ioc_type, clean_ioc, exact=True)     # already without personal parts
    if cached:
        if rdap.complete(ioc_type, clean_ioc, cached):   # saved before the owner could be found
            save_cached_report(cache_key, cached, log_vt_usage=False)
        return cached, None, False

    if connectivity.is_offline():
        return _offline_report(ioc_type, clean_ioc), None, False

    extras = extra_connectors(ioc_type)

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=3 + len(extras)) as executor:
        vt_future = executor.submit(VT.lookup, ioc_type, clean_ioc)
        otx_future = executor.submit(OTX.lookup, ioc_type, clean_ioc)
        shodan_future = executor.submit(SHODAN.lookup, ioc_type, clean_ioc) if ioc_type == "ip" else None
        extra_futures = {c.name: executor.submit(c.lookup, ioc_type, clean_ioc) for c in extras}

        vt_data = vt_future.result()
        otx_data = otx_future.result()
        shodan_data = (
            shodan_future.result() if shodan_future
            else {"available": False, "reason": "Not applicable to this indicator type."}
        )
        extra_results = {}
        for name, fut in extra_futures.items():
            try:
                extra_results[name] = fut.result()
            except Exception as exc:  # one broken plug-in must never break the lookup
                extra_results[name] = {"available": False, "error": f"{name} connector failed: {exc}"}
    print(f"[timing] connector fetch ({3 + len(extras)} sources): {time.perf_counter() - t0:.1f}s")

    made_vt_call = VT.is_configured()
    if not vt_data.get("available"):
        # VirusTotal is no longer a single point of failure: continue if anything else answered.
        others_ok = otx_data.get("available") or any(r.get("available") for r in extra_results.values())
        if not others_ok:
            return None, f"No intelligence source could answer. VirusTotal: {vt_data.get('error', 'unavailable')}", made_vt_call
        vt_data = {**_vt_placeholder(vt_data.get("error", "VirusTotal unavailable.")), "not_found": bool(vt_data.get("not_found"))}

    if ioc_type in ("domain", "url"):
        target_ip = vt_data.get("serving_ip")
        if not target_ip and ioc_type == "url" and is_public_ip(urlparse(clean_ioc).hostname):
            target_ip = urlparse(clean_ioc).hostname
        # No DNS lookup from this computer: attackers run the DNS server of their domain and see who asks
        shodan_data = (
            SHODAN.lookup("ip", target_ip) if target_ip
            else {"available": False, "reason": "VirusTotal knows no server address for it, and the app does not ask the site's own DNS"}
        )

    if shodan_data.get("available") and shodan_data.get("vulns"):
        t_v = time.perf_counter()
        try:
            shodan_data["vuln_intel"] = enrich_cves(shodan_data["vulns"])
        except Exception as exc:  # vuln prioritization is a bonus; never fail the lookup over it
            shodan_data["vuln_intel"] = {"available": False, "errors": [f"CVE prioritization failed: {exc}"]}
        print(f"[timing] KEV/EPSS for {len(shodan_data['vulns'])} CVE(s): {time.perf_counter() - t_v:.1f}s")

    whois_data = {
        "available": bool(vt_data.get("whois_raw") or vt_data.get("registrar") != "N/A"),
        "registrar": vt_data.get("registrar", "N/A"),
        "creation_date": vt_data.get("creation_date", "N/A"),
        "raw": vt_data.get("whois_raw", ""),
    }

    if otx_data.get("available"):
        if vt_data.get("country") in (None, "N/A") and otx_data.get("country") not in (None, "N/A"):
            vt_data["country"] = otx_data["country"]
        if otx_data.get("asn") not in (None, "N/A"):
            if vt_data.get("as_owner") in (None, "N/A"):
                vt_data["as_owner"] = otx_data["asn"]
            elif ioc_type == "url":
                vt_data["as_owner"] = f"{vt_data['as_owner']} ({otx_data['asn']})"

    if ioc_type == "url" and vt_data.get("country") in (None, "N/A"):
        fallback_target = vt_data.get("serving_ip") or urlparse(clean_ioc).hostname
        if fallback_target:
            fb_type, clean_fb, _ = classify_and_validate_ioc(fallback_target)
            if fb_type in ("ip", "domain"):
                host_otx = OTX.lookup(fb_type, clean_fb)
                if host_otx.get("available"):
                    vt_data["country"] = host_otx.get("country", "N/A")
                    if otx_data.get("country") in (None, "N/A"):
                        otx_data["country"] = host_otx.get("country", "N/A")
                    if host_otx.get("asn") not in (None, "N/A"):
                        vt_data["as_owner"] = f"{vt_data['as_owner']} ({host_otx['asn']})"

    report = {
        "ioc_type": f"HASH ({len(clean_ioc)*4}-BIT)" if ioc_type == "hash" else ioc_type.upper(),
        "ioc_value": clean_ioc,
        "verdict": vt_data["verdict"],
        "vt": vt_data,
        "otx": otx_data,
        "shodan": shodan_data,
        "whois": whois_data,
        "sources": extra_results,       # results from plug-in connectors, keyed by connector name
        "correlation": correlate_intelligence(vt_data, otx_data, shodan_data),
        "ai_briefs": {},
        "from_cache": False,
    }
    rdap.complete(ioc_type, clean_ioc, report)
    report["source_status"] = build_source_status(ioc_type, report)
    report["source_views"] = build_source_views(report)
    live_answer = vt_data.get("available") or otx_data.get("available") or any(
        r.get("available") for name, r in extra_results.items() if name != "blocklists")
    if not live_answer:
        # No live source answered (connection down): show the local result, but don't keep it for 24 h
        report["offline"] = True
        return report, None, made_vt_call
    report["partial"] = coverage(report)["partial"]
    save_cached_report(cache_key, report, log_vt_usage=made_vt_call)
    record_report_intel(ioc_type, clean_ioc, report)
    return report, None, made_vt_call


def _offline_report(ioc_type: str, clean_ioc: str) -> dict:
    """What the local blocklists know, with every live source marked offline. Never cached: a real lookup
    must still happen once the user is back online."""
    off = {"available": False, "error": "Not asked: offline mode is on.", "reason": "Not asked: offline mode is on.", "offline": True}
    vt = _vt_placeholder("offline mode")
    vt["offline"] = True
    sources = {c.name: dict(off) for c in extra_connectors(ioc_type) if c.name != "blocklists"}
    sources["blocklists"] = get_connector("blocklists").lookup(ioc_type, clean_ioc)
    listed = [m["label"] for m in sources["blocklists"].get("matches", []) if m["verdict"] == "MALICIOUS"]
    report = {
        "ioc_type": f"HASH ({len(clean_ioc)*4}-BIT)" if ioc_type == "hash" else ioc_type.upper(),
        "ioc_value": clean_ioc, "verdict": "UNKNOWN", "vt": vt, "otx": dict(off), "shodan": dict(off),
        "whois": {"available": False, "registrar": "N/A", "creation_date": "N/A", "raw": ""},
        "sources": sources, "ai_briefs": {}, "from_cache": False, "offline": True,
        "correlation": {
            "status": "Offline: saved lists only", "badge_class": "MALICIOUS" if listed else "UNKNOWN",
            "summary": ("Listed in " + ", ".join(sorted(set(listed))) + ". " if listed else "Not on any downloaded blocklist. ")
                       + "Live sources were not asked because offline mode is on" + ("." if listed else ", so this does not mean it is safe."),
            "shared_tags": [], "geo_match": None,
        },
    }
    report["source_status"] = build_source_status(ioc_type, report)
    report["source_views"] = build_source_views(report)
    return report


def _vt_placeholder(error: str) -> dict:
    """Neutral VT block so templates/correlation still render when VT is unavailable."""
    return {
        "available": False, "error": error, "verdict": "UNKNOWN",
        "malicious": 0, "suspicious": 0, "total_engines": 0, "reputation": 0,
        "as_owner": "N/A", "country": "N/A", "serving_ip": None, "registrar": "N/A",
        "creation_date": "N/A", "whois_raw": "", "tags": [], "flagging_vendors": [],
    }


# --- SOURCE COVERAGE ---
def _status_entry(connector, result):
    entry = {"name": connector.name, "label": connector.label, "verdict": None, "detail": ""}
    if not connector.is_configured():
        entry.update(state="skipped", detail="No API key configured")
    elif result is None or result.get("not_applicable"):
        entry.update(state="na", detail=(result or {}).get("reason") or "Not applicable to this indicator type")
    elif result.get("offline"):
        entry.update(state="offline", detail="Not asked: offline mode is on")
    elif result.get("not_found"):
        entry.update(state="no_data", detail=result.get("error") or "No records for this indicator")
    elif not result.get("available"):
        detail = result.get("error") or result.get("reason") or "Unavailable"
        entry.update(state="limited" if "rate limit" in detail.lower() or "cap" in detail.lower() else "error",
                     detail=detail)
    elif result.get("found") is False:
        entry.update(state="no_data", detail=result.get("note") or result.get("message") or "No records for this indicator")
    else:
        entry.update(state="ok", verdict=connector.verdict(result), detail="Data returned")
    return entry


def build_source_status(ioc_type: str, report: dict):
    """One entry per registered connector: ok | no_data | skipped | na | limited | error."""
    from .connectors import REGISTRY, CORE_CONNECTORS
    core_results = {"virustotal": report.get("vt"), "otx": report.get("otx"), "shodan": report.get("shodan")}
    status = []
    for name, connector in REGISTRY.items():
        if name in CORE_CONNECTORS:
            result = core_results.get(name)
            if name == "shodan" and result and not result.get("available") and "applicable" in str(result.get("reason", "")):
                result = dict(result, not_applicable=True)
        else:
            result = (report.get("sources") or {}).get(name)
            if result is None and connector.is_configured() and not connector.supports(ioc_type):
                result = {"not_applicable": True}
        status.append(_status_entry(connector, result))
    return status


def build_source_views(report: dict):
    """Display rows for every plug-in source that returned data."""
    views = {}
    for name, result in (report.get("sources") or {}).items():
        connector = get_connector(name)
        if connector and result.get("available") and result.get("found") is not False:
            try:
                views[name] = {"label": connector.label, "verdict": connector.verdict(result),
                               "rows": connector.summarize(result)}
            except Exception as exc:
                print(f"[view] {name} summarize failed: {exc}")
    return views


# --- SIGHTINGS RECORDING ---
def _derived_relationships(ioc_type: str, value: str, report: dict):
    """Relationships implied by the lookup itself (URL -> host, host -> DNS-resolved IP)."""
    rels = []
    host = host_type = None
    if ioc_type == "url":
        host = (urlparse(value).hostname or "").lower().rstrip(".")
        if host:
            try:
                ipaddress.ip_address(host)
                host_type = "ip"
            except ValueError:
                host_type = "domain"
            rels.append(Relationship("url", value, "hosted_on", host_type, host, "parser"))
    elif ioc_type == "domain":
        host, host_type = value, "domain"

    shodan_ip = (report.get("shodan") or {}).get("target_ip")
    serving_ip = (report.get("vt") or {}).get("serving_ip")
    if host_type == "domain" and shodan_ip and shodan_ip != serving_ip:
        rels.append(Relationship("domain", host, "resolves_to", "ip", shodan_ip, "dns"))
    return rels


def record_report_intel(ioc_type: str, value: str, report: dict):
    """Turn a finished report into sightings + relationships. Never raises into the request path."""
    pairs = [(VT, report.get("vt")), (OTX, report.get("otx")), (SHODAN, report.get("shodan"))]
    pairs += [(get_connector(name), res) for name, res in (report.get("sources") or {}).items()]

    sightings, relationships = [], []
    for connector, result in pairs:
        if connector is None or not result or not result.get("available") or result.get("found") is False:
            continue
        try:
            sightings += connector.sightings(ioc_type, value, result)
            relationships += connector.relationships(ioc_type, value, result)
        except Exception as exc:
            print(f"[intel] {connector.name} sighting extraction failed: {exc}")
    relationships += _derived_relationships(ioc_type, value, report)

    try:
        record_intel(ioc_type, value, sightings, relationships)
    except sqlite3.Error as exc:
        print(f"[intel] failed to record sightings for {ioc_type}:{value}: {exc}")


def backfill_intel_from_cache():
    """One-off: populate the sightings store from reports cached before it existed."""
    if observable_count() > 0:
        return
    with connect() as conn:
        rows = conn.execute("SELECT ioc_key, report_json FROM ioc_cache").fetchall()
    for ioc_key, report_json in rows:
        ioc_type, _, value = ioc_key.partition(":")
        report = json.loads(report_json)
        if report.get("vt"):
            report["vt"].setdefault("available", True)  # pre-refactor cache entries lack this flag
        record_report_intel(ioc_type, value, report)
    if rows:
        print(f"[intel] backfilled sightings from {len(rows)} cached report(s)")
