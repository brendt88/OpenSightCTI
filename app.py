"""Flask web layer for the OpenSightCTI. Business logic lives in the cti/ package."""
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, request, render_template, g, redirect, url_for, abort, make_response, jsonify
from markupsafe import Markup
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_limiter.errors import RateLimitExceeded

from cti.config import VT_LIMIT, DAILY_QUOTA_LIMIT
from cti.db import (
    init_db, save_cached_report, get_daily_usage_count, get_intel_profile, bulk_observable_status,
    recent_lookups,
    save_cve_lookup,
)
from cti.extract import extract_iocs
from cti.feeds import match_many, describe as describe_feed_match, feed_counts, local_coverage
from cti.indicators import classify_and_validate_ioc
from cti.enrichment import fetch_report, saved_report, backfill_intel_from_cache
from cti import alertfile, alertread, incident, pagereport, rdap
from cti.ai_report import CTI_REPORT_TEMPLATES, generate_gemini_cti_report
from cti.scoring import compute_risk_score
from cti import connectivity, scheduler, rss, library, github, telegram, bluesky, triage, decoder, emailcheck, webguard, dashboard, relevance
from cti import export as soc_export
from cti.files import files_in, to_hunt
from cti import soc_draft
from cti import keep, playbooks as soc_playbooks
from cti.lang import LANG_NAMES
from cti.exploits import annotate_vuln_intel, dataset_counts as exploit_counts
from cti.cve_intel import parse_cve_id, cve_profile
from cti.extract import registrable_domain
from urllib.parse import urlparse
from cti.collectors import REGISTRY as COLLECTORS
from cti.collectors import store as collector_store

app = Flask(__name__)
webguard.init(app)   # first, so its checks run before everything else
limiter = Limiter(get_remote_address, app=app, storage_uri="memory://")


# --- TEMPLATE HELPERS ---
@app.context_processor
def inject_globals():
    return {"daily_used": get_daily_usage_count(), "daily_limit": DAILY_QUOTA_LIMIT, "connection": connection_status}


FRESHNESS = [   # what offline results depend on: (label, collectors); the oldest one counts
    ("Blocklists", ("feodo", "openphish", "tor_exits", "spamhaus_drop", "threatfox_export", "urlhaus_export", "bazaar_export")),
    ("Cloud and VPN ranges", ("noise_ranges",)),
    ("Exploited CVEs (CISA)", ("cisa_kev",)),
    ("Articles and posts", ("rss",)),
]


def connection_status() -> dict:
    """For the Online/Offline control in the header. Called only by the page layout."""
    fresh = []
    for label, names in FRESHNESS:
        states = [collector_store.get_state(n) for n in names if n in COLLECTORS and COLLECTORS[n].is_configured()]
        states = [s for s in states if s.get("enabled")]
        times = [s.get("last_success") for s in states]
        oldest = min(times) if times and all(times) else None
        fresh.append({"label": label, "at": oldest, "missing": sum(1 for t in times if not t), "total": len(times),
                      "old": oldest is not None and time.time() - oldest > 3 * 86400})
    return {"offline": connectivity.is_offline(), "trouble": connectivity.trouble(), "fresh": fresh,
            "gemini": connectivity.gemini_ready(), "missing_keys": connectivity.missing_keys()}


# --- ONLINE / OFFLINE ---
@app.route("/connection", methods=["POST"])
def set_connection():
    mode = request.form.get("mode")
    if mode not in ("online", "offline"):
        abort(400)
    connectivity.set_offline(mode == "offline")
    if mode == "online":
        scheduler.wake()
    return jsonify(offline=mode == "offline")


# Pages that only start a collection or fetch something new. The buttons are greyed out offline; this catches
# an old tab or a script, before anything is queued. (net.guard() still refuses the traffic itself.)
FETCH_ENDPOINTS = {"sources_rss_add", "sources_github_add", "sources_telegram_add", "sources_bluesky_add",
                   "sources_telegram_check_all", "sources_bluesky_check_all"}
ACTION_ENDPOINTS = {"sources_rss_action", "sources_github_action", "sources_telegram_action", "sources_bluesky_action"}


@app.before_request
def refuse_offline_fetches():
    if request.method != "POST" or not connectivity.is_offline():
        return None
    ep = request.endpoint
    if ep == "triage_enrich":
        return connectivity.MESSAGE, 409
    if ep == "collectors_run":
        c = COLLECTORS.get(request.form.get("name", "all"))
        return None if c and not c.network else redirect(url_for("collectors_page", notice=connectivity.MESSAGE))
    if ep in FETCH_ENDPOINTS or (ep in ACTION_ENDPOINTS and request.view_args.get("action") == "check") \
            or (ep in ("sources_telegram_suggestion", "sources_bluesky_suggestion") and request.form.get("action") != "dismiss"):
        return redirect(url_for("sources_page", notice=connectivity.MESSAGE))
    return None


def _duration(seconds: float) -> str:
    s = int(seconds)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60} min"
    if s < 48 * 3600:
        return f"{s // 3600} h"
    return f"{s // 86400} days"


@app.template_filter("ago")
def ago_filter(ts):
    if not ts:
        return "never"
    delta = time.time() - ts
    return f"in {_duration(-delta)}" if delta < 0 else f"{_duration(delta)} ago"


@app.template_filter("utc")
def utc_filter(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "N/A"


@app.template_filter("filesize")
def filesize_filter(n):
    if n is None:
        return "—"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024


def render_dashboard(active_page, status=200, **kw):
    ctx = dict(
        active_page=active_page,
        report=None, error=None, submitted_value="",
        selected_mode="soc_triage", ai_result=None, intel=None,
        report_templates=CTI_REPORT_TEMPLATES,
        daily_used=get_daily_usage_count(),
        daily_limit=DAILY_QUOTA_LIMIT,
    )
    ctx.update(kw)
    if request.method == "POST":   # refreshing then shows the saved result: no form question, no new lookup or Gemini call
        value = ctx["submitted_value"] if len(ctx["submitted_value"] or "") <= 2000 else ""
        args = {"ioc": value, **({"report_mode": ctx["selected_mode"]} if active_page == "report" else {}),
                **({"exact": 1} if ctx.get("exact") else {})} if value else {}
        ctx["refresh_url"] = url_for("report_page" if active_page == "report" else "index", **args)
    if ctx["report"]:
        _annotate_exploits(ctx["report"])
    ctx["risk"] = compute_risk_score(ctx["report"]) if ctx["report"] else None
    r = ctx["report"]
    if r:
        ctx["whois_gap"] = rdap.incomplete(r["ioc_type"].split(" ")[0].lower(), r.get("whois") or {})
    if r and (r.get("offline") or r.get("stale")):   # no fresh live answers: show what the saved lists cover, with dates
        ctx["local_lists"] = local_coverage(r["ioc_type"].split(" ")[0].lower(),
                                            ((r.get("sources") or {}).get("blocklists") or {}).get("matches", []))
    if active_page == "lookup" and not r:
        ctx["recent"] = _lookup_rows(recent_lookups())
        ctx["offline"] = connectivity.is_offline()
    return render_template("dashboard.html", **ctx), status


def _lookup_rows(saved):
    rows = []
    for x in saved:
        if "cve" in x:   # CVEs have a CVSS score out of 10, not a risk score out of 100
            cvss = x["cvss"]
            level = "MALICIOUS" if (cvss or 0) >= 9 else "SUSPICIOUS" if (cvss or 0) >= 7 else "UNKNOWN"
            risk = {"score": "—" if cvss is None else cvss, "level": level, "label": (x["severity"] or "score").lower()}
            rows.append({"value": x["cve"], "type": "cve", "risk": risk, "at": x["at"]})
        else:
            rows.append({"value": x["report"]["ioc_value"], "type": x["report"]["ioc_type"].split(" ")[0].lower(),
                         "risk": compute_risk_score(x["report"]), "at": x["at"]})
    return rows


def _annotate_exploits(report):
    """Public-exploit availability is local data, attached at render time so cached reports stay current."""
    vi = (report.get("shodan") or {}).get("vuln_intel")
    if vi:
        annotate_vuln_intel(vi)


def _source_labels():
    return {**rss.feed_labels(), **github.repo_labels(), **telegram.channel_labels(), **bluesky.author_labels()}


# --- ROUTES ---
@app.route("/", methods=["GET", "POST"])
@limiter.shared_limit(VT_LIMIT, scope="vt_live", methods=["POST"],
                      deduct_when=lambda resp: getattr(g, "made_live_vt_call", False))
def index():
    """Quick Lookup: VT + OTX + Shodan only. No Gemini."""
    g.made_live_vt_call = False
    report = error = intel = None

    if request.method == "POST":
        submitted = request.form.get("ioc_input", "")
    else:
        submitted = request.args.get("ioc", "")
    exact = request.values.get("exact") == "1"      # the analyst chose to look up a link with its personal parts

    if submitted and parse_cve_id(submitted):
        if request.method == "POST":   # typed by the analyst, not a link or preview
            save_cve_lookup(parse_cve_id(submitted))
        return redirect(url_for("cve_page", cve_id=parse_cve_id(submitted)))
    if submitted:
        ioc_type, clean_ioc, val_error = classify_and_validate_ioc(submitted)
        if val_error:
            error = val_error
        else:
            if request.method == "POST":
                report, error, g.made_live_vt_call = fetch_report(ioc_type, clean_ioc, exact)
            else:  # GET: show cached data only, never spend quota
                report = saved_report(ioc_type, clean_ioc, exact)
            if report:
                intel = get_intel_profile(ioc_type, report["ioc_value"])

    left_out = bool(report and report.get("left_out"))
    return render_dashboard("lookup", report=report, error=error, intel=intel, exact=exact, full_link=submitted if left_out else "",
                            submitted_value=report["ioc_value"] if left_out else submitted)


@app.route("/report", methods=["GET", "POST"])
@limiter.shared_limit(VT_LIMIT, scope="vt_live", methods=["POST"],
                      deduct_when=lambda resp: getattr(g, "made_live_vt_call", False))
def report_page():
    """Report Generation: cached/live telemetry + Gemini template."""
    g.made_live_vt_call = False
    report = error = ai_result = intel = None

    if request.method == "POST":
        submitted = request.form.get("ioc_input", "")
        selected_mode = request.form.get("report_mode", "soc_triage")
    else:
        submitted = request.args.get("ioc", "")
        selected_mode = request.args.get("report_mode", "soc_triage")
    if selected_mode not in CTI_REPORT_TEMPLATES:
        selected_mode = "soc_triage"

    if submitted:
        ioc_type, clean_ioc, val_error = classify_and_validate_ioc(submitted)
        if parse_cve_id(submitted):
            cve = parse_cve_id(submitted)
            error = Markup('Reports cover IP addresses, domains, links and file hashes. For a CVE, use Quick Lookup: '
                           '<a class="related-link" href="{}">open {}</a>').format(url_for("cve_page", cve_id=cve), cve)
        elif val_error:
            error = val_error
        else:
            if request.method == "POST":
                report, error, g.made_live_vt_call = fetch_report(ioc_type, clean_ioc)
            else:
                report = saved_report(ioc_type, clean_ioc)
                if report is None:
                    error = "No saved lookup for this yet. Press Generate Draft to look it up and write the report."

            if report:
                clean_ioc = report["ioc_value"]     # a link without its personal parts
                if report.get("left_out"):
                    submitted = clean_ioc
                intel = get_intel_profile(ioc_type, clean_ioc)
                briefs = report.setdefault("ai_briefs", {})
                again = request.method == "POST" and request.form.get("redraft") == "1"
                if selected_mode in briefs and not again:
                    ai_result = dict(briefs[selected_mode])
                    ai_result["from_ai_cache"] = True
                elif request.method == "POST":  # only call Gemini on explicit button press
                    _annotate_exploits(report)
                    t1 = time.perf_counter()
                    ai_result = generate_gemini_cti_report(report, selected_mode)
                    print(f"[timing] Gemini total ({ai_result.get('model', 'failed')}): {time.perf_counter() - t1:.1f}s")
                    if ai_result.get("ok"):
                        briefs[selected_mode] = ai_result
                        save_cached_report(f"{ioc_type}:{clean_ioc}", report, log_vt_usage=False)
                    elif selected_mode in briefs:   # a failed second try keeps the draft you had
                        ai_result = {**briefs[selected_mode], "from_ai_cache": True, "again_error": ai_result.get("error")}

    return render_dashboard("report", report=report, error=error, ai_result=ai_result, intel=intel,
                            submitted_value=submitted, selected_mode=selected_mode)


# --- REFRESHING A PAGE THAT TAKES INPUT ---
def _page_input() -> dict:
    """What was submitted, or (after a refresh) what was submitted before. Kept in memory only: see cti/keep.py.
    Always has form, filename, raw (an uploaded file) and page_args for the template."""
    if request.method == "POST":
        upload = request.files.get("eml") or request.files.get("file")
        name = upload.filename if upload and upload.filename else None
        entry = {"form": request.form.to_dict(), "filename": name,
                 "raw": upload.read(emailcheck.MAX_BYTES + 1) if name else None}
        code = keep.put(request.endpoint, **entry)
        return {**entry, "page_args": {"kept_code": code, "refresh_url": url_for(request.endpoint, r=code)}}
    code = request.args.get("r", "")
    entry = keep.get(request.endpoint, code) if code else None
    if entry:
        return {**entry, "page_args": {"kept_code": code, "kept_state": json.loads(entry["state"] or "null")}}
    return {"form": {}, "filename": None, "raw": None, "page_args": {"kept_gone": bool(code)}}


@app.route("/soc/keep/<code>", methods=["POST"])
def keep_state(code):
    """Ticks, notes and the built ticket, so a refresh does not lose them. Memory only."""
    if (request.content_length or 0) > keep.MAX_STATE:
        abort(make_response("Too much data.", 413))
    state = _posted_json()
    if not isinstance(state, dict):
        abort(make_response("Expected a JSON object.", 400))
    return jsonify(ok=keep.set_state(code, json.dumps(state)))


# --- BULK EXTRACT ---
EXTRACT_GROUPS = [
    ("url", "URLs"), ("domain", "Domains"), ("ip", "IP addresses"), ("hash", "File hashes"),
    ("email", "Email addresses"), ("cve", "Vulnerabilities (CVE)"), ("attack", "MITRE ATT&CK"),
    ("telegram", "Telegram references"),
]


MAX_FILTERED_ROWS = 500   # rows shown under "Filtered out": tens of thousands would freeze the browser


def _split_context(item: dict) -> dict:
    """Split the context snippet around the indicator so the template can highlight it (no |safe)."""
    ctx, needle = item["context"], item["value"]
    idx = ctx.lower().find(needle.lower())
    if idx < 0 and item["type"] == "attack":     # written as T1059/001 in a link
        idx = ctx.find(needle.replace(".", "/"))
    if idx < 0:
        item.update(ctx_pre=ctx, ctx_match="", ctx_post="")
    else:
        item.update(ctx_pre=ctx[:idx], ctx_match=ctx[idx:idx + len(needle)], ctx_post=ctx[idx + len(needle):])
    return item


def analyze_text(text: str, ignore_domains=(), max_rows_per_group: int = None):
    """Extract indicators and annotate each with blocklist matches and platform memory (no API calls).
    Shared by Bulk Extract and the Library's article view."""
    result = extract_iocs(text, ignore_domains=[d for d in ignore_domains if d])
    lookup_pairs = [(i.type, i.value) for i in result.kept if i.lookupable]
    known = bulk_observable_status(lookup_pairs)
    listed = match_many(lookup_pairs)
    kept = []
    for i in result.kept:
        d = _split_context(i.to_dict())
        d["known"] = known.get((i.type, i.value))
        d["listed"] = [dict(m, text=describe_feed_match(m)) for m in listed.get((i.type, i.value), [])]
        d["listed_bad"] = any(m["verdict"] == "MALICIOUS" for m in d["listed"])
        kept.append(d)
    groups = []
    for key, label in EXTRACT_GROUPS:
        rows = [d for d in kept if d["type"] == key]
        if rows:
            # Very large IOC files: show the first N on screen (copy/CSV export still includes everything)
            shown = rows[:max_rows_per_group] if max_rows_per_group else rows
            groups.append({"key": key, "label": label, "rows": shown, "total": len(rows), "hidden": len(rows) - len(shown),
                           "listed": sum(1 for d in rows if d["listed_bad"])})
    suppressed = [i.to_dict() for i in result.suppressed[:MAX_FILTERED_ROWS]]
    export = [{"type": d["type"], "value": d["value"], "defanged": d["defanged"], "count": d["count"]} for d in kept]
    summary = {
        "kept": len(kept), "suppressed": len(result.suppressed), "counts": result.counts(),
        "known": sum(1 for d in kept if d["known"]),
        "listed": sum(1 for d in kept if d["listed_bad"]),
        "feeds_loaded": sum(1 for n in feed_counts().values() if n),
        "flagged": sum(1 for d in kept if d["known"] and d["known"]["flagged"]),
        "chars": result.chars, "truncated": result.truncated, "ms": round(result.seconds * 1000),
    }
    return {"groups": groups, "suppressed": suppressed, "summary": summary, "export": export}


@app.route("/extract", methods=["GET", "POST"])
def extract_page():
    given = _page_input()
    text, ignore = given["form"].get("text", ""), given["form"].get("ignore_domains", "")
    analysis = {"groups": [], "suppressed": [], "summary": None, "export": []}
    if text.strip():
        analysis = analyze_text(text, [d for d in re.split(r"[,\s]+", ignore) if d], max_rows_per_group=500)
    return render_template("extract.html", active_page="extract", text=text, ignore_domains=ignore, **analysis, **given["page_args"])


# --- SOC MODE ---
MODE_COOKIE = dict(max_age=365 * 86400, samesite="Lax", httponly=True)


@app.route("/mode/<mode>")
def switch_mode(mode):
    """Threat Intel / SOC switch: remembers the choice for shared pages (Quick Lookup, Library)."""
    if mode not in ("ti", "soc"):
        abort(404)
    resp = redirect("/soc/triage" if mode == "soc" else "/dashboard")
    resp.set_cookie("cti_mode", mode, **MODE_COOKIE)
    return resp


@app.route("/dashboard")
def dashboard_page():
    """What is new in the followed sources. Saved data only, no API calls."""
    choices = dashboard.source_choices()
    cfg = dashboard.load(choices)
    boxes = dashboard.arrange(cfg)
    data = dashboard.build(cfg, choices)
    if "lookups" in data:
        data["lookups"] = _lookup_rows(data["lookups"])
    return render_template("overview.html", active_page="dashboard", cfg=cfg, boxes=boxes, data=data, choices=choices,
                           panels=dashboard.PANELS, periods=dashboard.PERIODS, max_topics=dashboard.MAX_TOPICS,
                           labels=_source_labels(), offline=connectivity.is_offline())


@app.route("/dashboard/<panel>")
def dashboard_list(panel):
    """"See all": every result behind one dashboard panel, and the articles they came from."""
    if panel not in dashboard.LISTS:
        abort(404)
    choices = dashboard.source_choices()
    cfg = dashboard.load(choices)
    days = request.args.get("days", "")
    if days in ("1", "7", "30"):       # for this page only: the dashboard keeps its own period
        cfg["days"] = int(days)
    ioc_type = request.args.get("type", "")
    data = dashboard.see_all(panel, cfg, choices, ioc_type, request.args.get("topic", ""))
    return render_template("dashboard_list.html", active_page="dashboard", panel=panel, title=dashboard.PANELS[panel][0], cfg=cfg,
                           ioc_type=ioc_type if ioc_type in dashboard.IOC_TYPES else "", periods=dashboard.PERIODS,
                           max_found=dashboard.MAX_FOUND, labels=_source_labels(), **data)


@app.route("/dashboard/settings", methods=["POST"])
def dashboard_settings():
    if request.form.get("reset"):
        if request.form["reset"] == "layout":
            dashboard.save({"layout": {}}, dashboard.source_choices())
        else:
            dashboard.reset()
        return redirect(url_for("dashboard_page"))
    days = request.form.get("days", "")
    dashboard.save({
        "panels": request.form.getlist("panels"),
        "sources": request.form.getlist("sources") if request.form.get("follow") == "some" else [],
        "topics": request.form.get("topics", "").split(","),
        "days": int(days) if days in ("1", "7", "30") else None,
        "english": request.form.get("english") == "1",
    }, dashboard.source_choices())
    return redirect(url_for("dashboard_page"))


@app.route("/dashboard/layout", methods=["POST"])
def dashboard_layout():
    """Saves panel positions and sizes after a drag."""
    sent = request.get_json(silent=True)
    if not isinstance(sent, dict):
        return jsonify(error="Expected a layout"), 400
    choices = dashboard.source_choices()
    dashboard.save({"layout": {**dashboard.load(choices)["layout"], **sent}}, choices)
    return jsonify(ok=True)


@app.route("/soc/triage", methods=["GET", "POST"])
def triage_page():
    """Paste anything; get a verdict for every indicator from local intelligence (no API calls).
    The pasted text is never written to disk."""
    given = _page_input()
    text, ignore = given["form"].get("text", ""), given["form"].get("ignore_domains", "")
    result = triage.triage(text, [d for d in re.split(r"[,\s]+", ignore) if d]) if text.strip() else None
    first_line = next((l.strip() for l in text.splitlines() if re.search(r"\w\w", l)), "")   # not brackets or a ===== line
    export_ctx = {"kind": "triage", "title": _alert_title(text) or first_line[:100], "asset": soc_export.alert_asset(text),
                  "signals": soc_playbooks.text_signals(text),
                  "org_domains": [d.strip() for d in re.split(r"[\s,;]+", ignore or "") if d.strip()]}
    if result and result["cves"]:
        export_ctx["signals"].append("cve")
    if "email" in export_ctx["signals"]:
        export_ctx["email"] = _pasted_email(text)
    files = files_in(text, result["decoded"]["decoded_text"] if result["decoded"]["layers"] else "") if result else []
    export_ctx["files"] = to_hunt(files)
    # Nothing to respond to: no playbook or ticket, unless the analyst says it is an alert after all
    kind = relevance.assess(text, result, export_ctx["signals"]) if result and not given["form"].get("force") else "alert"
    if result and kind == "alert":
        alertread.apply(result, text)
        export_ctx["signals"] = sorted({*export_ctx["signals"], *(r["kind"] for r in result["reports"])})
        export_ctx["reported"] = alertread.lines(result["reports"])
    several = 0
    if result and kind == "alert":
        pasted = alertfile.read(text)
        several = pasted["total"]
        export_ctx["asset"] = alertfile.fill_asset(export_ctx["asset"], pasted["alerts"])
    resp = make_response(render_template("triage.html", active_page="triage", text=text, ignore_domains=ignore, several=several,
                                         t=result, files=files, export_ctx=export_ctx, kind=kind, words=len(text.split()), lvl=result["headline"][0] if result else "UNKNOWN", **given["page_args"]))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


def _incident_skips(form) -> set:
    """(kind, value) pairs the analyst told Incident View not to join alerts by."""
    try:
        return {(str(k), str(v)) for k, v in json.loads(form.get("skip") or "[]")}
    except (ValueError, TypeError):
        return set()


@app.route("/soc/incident", methods=["GET", "POST"])
def incident_page():
    """Many alerts at once (JSON, CSV or pasted): which ones belong together, why, and one playbook for each incident.
    The alerts are never written to disk."""
    given = _page_input()
    ignore_text = given["form"].get("ignore_domains", "")
    ignore = [d for d in re.split(r"[,;\s]+", ignore_text) if d]
    raw, text = given["raw"], given["form"].get("text", "")
    problem, args = "", dict(given["page_args"])
    got = {"alerts": []}
    if raw is not None and len(raw) > emailcheck.MAX_BYTES:
        problem = "The file is larger than 10 MB. Export fewer alerts or a shorter period."
    elif raw is not None and raw[:4] in (b"PK\x03\x04", b"\xd0\xcf\x11\xe0", b"%PDF"):
        problem = "This is an Excel, ZIP or PDF file. Export the alerts as JSON or CSV instead."
    elif raw is not None:
        text = alertfile.decode_bytes(raw)
    ctx = {"text": given["form"].get("text", ""), "filename": given["filename"], "ignore_domains": ignore_text, "problem": problem, "max_alerts": alertfile.MAX_ALERTS}
    code = args.get("kept_code", "")
    if not problem and text.strip():
        def load():
            got = alertfile.read(text)
            incident.prepare(got["alerts"], ignore)
            return got
        got = incident.remembered(code, load)
    if got.get("no_names"):
        problem = "This looks like a CSV without its first line. Add the line with the column names (time, rule, severity, host, user...) and try again."
        ctx["problem"] = problem
    if not problem and text.strip() and got["alerts"]:
        found = incident.group(got["alerts"], ignore, _incident_skips(given["form"]))
        wanted = request.args.get("i", "")
        g = next((x for x in found["all"] if x["id"] == wanted), found["all"][0])
        shown = incident.view(g, ignore)
        t = shown["t"]
        if got["total"] == 1 and got["kind"] == "text" and relevance.assess(shown["text"], t, soc_playbooks.text_signals(shown["text"])) == "none":
            ctx["not_alerts"] = True
        else:
            files = files_in(shown["text"], t["decoded"]["decoded_text"] if t["decoded"]["layers"] else "")
            signals = {*soc_playbooks.text_signals(shown["text"]), *(r["kind"] for r in t["reports"])} | ({"cve"} if t["cves"] else set())
            export_ctx = {"kind": "incident", "title": incident.title(g), "asset": incident.asset(g), "signals": sorted(signals), "files": to_hunt(files),
                          "timeline": incident.ticket_timeline(g), "reported": alertread.lines(t["reports"]),
                          "org_domains": ignore, "alert_text": shown["text"][:20_000],
                          "names": {k: [n["name"] for n in g[k]][:500] for k in ("hosts", "users", "ips")}}
            ctx.update(read=got, found=found, inc=g, timeline=shown["timeline"], timeline_total=shown["timeline_total"], t=t, files=files, export_ctx=export_ctx,
                       lvl=t["headline"][0], code=code, skipped=sorted(_incident_skips(given["form"])), same=incident.SAME)
            entry = keep.get(request.endpoint, code)
            state = entry["parts"].get(g["id"]) if entry else None
            args.update(kept_code=f"{code}.{g['id']}", kept_state=json.loads(state) if state else None)
    resp = make_response(render_template("incident.html", active_page="incident", **ctx, **args))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


@app.route("/soc/incident/<code>/join", methods=["POST"])
def incident_join(code):
    """Stop (or start again) joining alerts by one computer, account, address or file."""
    entry = keep.get("incident_page", code)
    if entry:
        skip, key = _incident_skips(entry["form"]), (request.form.get("kind", "")[:20], request.form.get("value", "")[:2000])
        skip = skip - {key} if request.form.get("use") else skip | {key}
        keep.change("incident_page", code, skip=json.dumps(sorted(skip)[:200]))
    return redirect(url_for("incident_page", r=code, i=request.form.get("i", "")[:20]))


@app.route("/soc/decode", methods=["GET", "POST"])
def decode_page():
    """Decode PowerShell -Enc, Base64, hex, %-encoding... layer by layer, and flag what the commands do.
    Pure text processing: nothing is executed, fetched or saved."""
    given = _page_input()
    text = given["form"].get("text", "")
    resp = make_response(render_template("decode.html", active_page="decode", text=text,
                                         d=decoder.decode(text) if text.strip() else None, **given["page_args"]))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


def _sender_hunt(addresses):
    """Hunt own domains by domain, but free-mail senders (gmail, protonmail...) only by exact address:
    'every e-mail from protonmail.com' would flood the results."""
    from cti.lookalike import FREE_MAIL
    addrs = sorted({a.strip().lower() for a in addresses if a and "@" in a})
    return {"sender_domains": sorted({a.split("@")[-1] for a in addrs} - FREE_MAIL),
            "sender_addresses": [a for a in addrs if a.split("@")[-1] in FREE_MAIL]}


def _pasted_email(text: str) -> dict:
    """From / Reply-To / Subject lines of an email pasted as plain text into Alert Triage (not kept)."""
    def header(name):
        m = re.search(rf"(?im)^{name}\s*:\s*(.+)$", text or "")
        return m.group(1).strip()[:200] if m else ""
    addr = lambda v: re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", v)
    sender, reply = header("from"), header("reply-to")
    return {"from": sender, "reply_to": addr(reply), "subject": header("subject"), "date": header("date"),
            **_sender_hunt(addr(sender) + addr(reply))}


def _alert_title(text: str) -> str:
    """A ticket title from common alert fields (rule / title / alert name), if the paste has one."""
    m = re.search(r'(?im)^[ \t]*"?(?:rule_?name|rule|title|alert_?name|alert|signature)"?\s*[:=]\s*"?([^"\n,{}]{6,120})', text or "") \
        or re.search(r'(?i)Name=["\']RuleName["\']>\s*([^<=\n]{6,120})<', text or "")   # Sysmon XML
    return m.group(1).strip() if m else ""


def _posted_json():
    """The request body as JSON; None if it is not JSON or nested absurdly deep."""
    try:
        return request.get_json(silent=True)
    except RecursionError:
        return None


def _posted_context() -> dict:
    """The page's current results as JSON, with every field forced to its expected type (cti/webguard.py)."""
    if (request.content_length or 0) > 2_000_000:
        abort(make_response("Too much data.", 413))
    ctx = _posted_json()
    if not isinstance(ctx, dict):
        abort(make_response("Expected a JSON object.", 400))
    return webguard.clean_context(ctx)


def _only_a_preview() -> bool:
    """Previews send nothing to Gemini, so they do not count towards its limit."""
    ctx = _posted_json()
    return not (isinstance(ctx, dict) and ctx.get("send"))


@app.route("/soc/export", methods=["POST"])
def soc_export_route():
    """Ticket text + KQL / SPL / Sigma / CSV / defanged list, templated from the page's current results. Not stored."""
    return jsonify(soc_export.build_all(_posted_context()))


@app.route("/export/page", methods=["POST"])
def export_page_route():
    """The Export button of every results page: safe blocks to print as PDF, and a Markdown file. Not stored."""
    if (request.content_length or 0) > pagereport.MAX_BYTES:
        abort(make_response("This result is too big to export.", 413))
    data = _posted_json()
    if not isinstance(data, dict):
        abort(make_response("Expected a JSON object.", 400))
    ctx = data.get("ctx") if isinstance(data.get("ctx"), dict) else {}
    return jsonify(pagereport.build(data, webguard.clean_context(ctx)))


@app.route("/soc/playbook", methods=["POST"])
def soc_playbook_route():
    """Suggested response playbook for the page's current results (local templating, nothing stored)."""
    ctx = _posted_context()
    chosen = ctx.get("playbook_id") if isinstance(ctx.get("playbook_id"), str) else None
    return jsonify(soc_playbooks.recommend(ctx, chosen))


@app.route("/soc/playbook/suggest", methods=["POST"])
@limiter.limit("3 per minute; 40 per day", methods=["POST"], exempt_when=_only_a_preview)
def soc_playbook_suggest_route():
    """Optional Gemini extra steps. send=false returns only the preview of what would be sent (no outside call)."""
    ctx = _posted_context()
    return jsonify(soc_draft.suggest(ctx, send=bool(ctx.get("send"))))


@app.route("/soc/draft", methods=["POST"])
@limiter.limit("3 per minute; 40 per day", methods=["POST"], exempt_when=_only_a_preview)
def soc_draft_route():
    """Explicit-click Gemini narrative. Only minimised, defanged findings are sent (see cti/soc_draft.py)."""
    ctx = _posted_context()
    return jsonify(soc_draft.draft(ctx, send=bool(ctx.get("send"))))


@app.route("/soc/email", methods=["GET", "POST"])
def email_page():
    """Paste a raw email (or upload the .eml): sender identity, SPF/DKIM/DMARC, delivery path, red flags, and a
    verdict for every sender domain, originating IP, link and attachment. Nothing is stored or opened."""
    text, filename, raw, problem = "", None, None, None
    given = _page_input()
    if given["filename"]:
        filename, raw = given["filename"], given["raw"]
        problem = emailcheck.upload_problem(filename, raw[:200])
    else:
        text = given["form"].get("text", "")
        raw = text if text.strip() else None
    result, t = None, None
    if problem:
        result = {"error": problem}
    elif raw:
        if len(raw) > emailcheck.MAX_BYTES:
            result = {"error": "The email is larger than 10 MB."}
        else:
            result = emailcheck.analyse(raw)
        if not result.get("error"):
            emailcheck.add_network_context(result)   # domain ages (RDAP) + who runs the originating IP
            t = triage.triage(result["triage_text"])
            for row in t["rows"] + t["known"]:
                row["roles"] = result["roles"].get(row["value"].lower(), [])
            level, text_v = result["verdict"]
            if t["counts"]["MALICIOUS"]:
                level, text_v = "MALICIOUS", (f"{t['counts']['MALICIOUS']} known-malicious indicator(s) in this email"
                                              + (f", plus {result['counts']['high']} red flag(s)" if result["counts"]["high"] else "")
                                              + ": treat as phishing, block and check who clicked")
            result["headline"] = (level, text_v)
    export_ctx = None
    if result and not result.get("error"):
        i = result["identity"]
        export_ctx = {"kind": "email", "title": i["subject"] or "Suspicious email",
                      "email": {"from": f'{i["from_name"]} <{i["from_addr"]}>'.strip(), "reply_to": i["reply_to"],
                                "subject": i["subject"], "date": i["date"], "origin_ip": result.get("origin_ip") or "",
                                "attachments": [a["name"] for a in result["attachments"]],
                                **_sender_hunt([i["from_addr"]] + list(i["reply_to"]))},
                      # the recipients' domain is (almost always) your organisation's: masked before any Gemini call
                      "org_domains": sorted({a.split("@")[1].lower() for a in re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", i["to"] or "")})}
    resp = make_response(render_template("email.html", active_page="email", text=text, filename=filename, r=result, t=t,
                                         export_ctx=export_ctx, lvl=result["headline"][0] if result and not result.get("error") else "UNKNOWN", **given["page_args"]))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


SAMPLES = {"incident": ("incident", "1_siem_export.json"), "alert": ("triage", "6_encoded_powershell.txt"), "email": ("email", "1_microsoft_phish.eml")}


@app.route("/sample/<name>")
def sample_text(name):
    """Made-up examples for the guided tour (fixed list, so no path comes from the URL)."""
    if name not in SAMPLES:
        abort(404)
    path = Path(app.root_path, "samples", *SAMPLES[name])
    if not path.is_file():
        abort(404)
    resp = make_response(path.read_text(encoding="utf-8", errors="replace"))
    resp.mimetype = "text/plain"
    return resp


@app.route("/soc/triage/enrich", methods=["POST"])
@limiter.shared_limit(VT_LIMIT, scope="vt_live", methods=["POST"],
                      deduct_when=lambda resp: getattr(g, "made_live_vt_call", False))
def triage_enrich():
    """Live lookup for one triage row (same sources and cache as Quick Lookup). Returns the updated row HTML."""
    g.made_live_vt_call = False
    ioc_type, clean, err = classify_and_validate_ioc(request.form.get("value", ""))
    if err or ioc_type != request.form.get("type"):
        return (err or "Indicator type changed during validation."), 400
    report, error, g.made_live_vt_call = fetch_report(ioc_type, clean)
    if not report:
        return (error or "Lookup failed."), 502
    _annotate_exploits(report)
    own = [d for d in re.split(r"[,\s]+", request.form.get("own", "")) if d][:20]
    row = triage.live_row(request.form.get("type"), request.form.get("value"), report, own)
    # A well-known site stays in its own section unless the lookup found something bad
    keep = request.form.get("known") == "1" and row["about"]
    return render_template("_known_row.html" if keep else "_triage_row.html", r=row)


# --- SOURCES (managed feed list) ---
def _back_to_sources(notice: str):
    return redirect(url_for("sources_page", notice=notice) + "#rss")


def _feed_or_404(feed_id: int):
    feed = rss.get_feed(feed_id)
    if not feed:
        abort(404)
    return feed


@app.route("/sources")
def sources_page():
    feeds = rss.list_feeds()
    tag = request.args.get("tag", "")
    all_tags = sorted({t for f in feeds for t in f["tag_list"]} | {t for r in github.list_repos() for t in r["tag_list"]}
                      | {t for c in telegram.list_channels() for t in c["tag_list"]}
                      | {t for b in bluesky.list_sources() for t in b["tag_list"]})
    state = collector_store.get_state("rss")
    repos = github.list_repos()
    channels = telegram.list_channels()
    bsky = bluesky.list_sources()
    jobs = scheduler.progress()["jobs"]
    return render_template(
        "sources.html", active_page="sources",
        bsky=[b for b in bsky if not tag or tag in b["tag_list"]], bsky_total=len(bsky), bsky_roles=bluesky.ROLES,
        bsky_state=collector_store.get_state("bluesky"),
        bsky_login=bluesky.login_configured(), bsky_suggestions=bluesky.suggested_accounts(),
        channels=[c for c in channels if not tag or tag in c["tag_list"]], channel_total=len(channels),
        tg_state=collector_store.get_state("telegram"), tg_dir_state=collector_store.get_state("telegram_directory"),
        tg_roles=telegram.ROLES,
        suggestions=telegram.list_suggestions(), suggestion_total=telegram.suggestion_count(),
        directory_size=telegram.directory_size(),
        repos=[r for r in repos if not tag or tag in r["tag_list"]], repo_total=len(repos),
        gh_state=collector_store.get_state("github_repos"), gh_rate=github.rate_status(),
        feeds=[f for f in feeds if not tag or tag in f["tag_list"]], feed_total=len(feeds), all_tags=all_tags,
        tag=tag, notice=request.args.get("notice", ""), rss_state=state,
        jobs=jobs, running=scheduler.current(), busy=any(n in jobs for n in ("rss", "github_repos", "telegram", "bluesky")),
    )


@app.route("/sources/rss/add", methods=["POST"])
def sources_rss_add():
    try:
        _, message = rss.add_feed(request.form.get("url", ""), label=request.form.get("label", ""),
                                  tags=request.form.get("tags", ""), full_text=request.form.get("full_text") == "1")
    except ValueError as exc:
        return _back_to_sources(f"Could not add that feed: {exc}")
    scheduler.trigger("rss")
    return _back_to_sources(message)


@app.route("/sources/rss/<int:feed_id>/<action>", methods=["POST"])
def sources_rss_action(feed_id, action):
    feed = _feed_or_404(feed_id)
    if action == "toggle":
        enable = request.form.get("enabled") == "1"
        rss.set_enabled(feed_id, enable)
        if enable:
            scheduler.resume_source("rss", feed_id)
        return _back_to_sources(f"{feed['label']} {'resumed' if enable else 'paused'}.")
    if action == "fulltext":
        on = request.form.get("full_text") == "1"
        rss.set_full_text(feed_id, on)
        return _back_to_sources(f"{feed['label']}: saves {'full articles' if on else 'the feed text only'} from now on.")
    if action == "tags":
        rss.set_tags(feed_id, request.form.get("tags", ""))
        return _back_to_sources(f"{feed['label']}: tags saved.")
    if action == "check":
        rss.mark_due(feed_id)
        scheduler.trigger("rss")
        return _back_to_sources(f"Checking {feed['label']} now. This page updates by itself until it finishes.")
    if action == "delete":
        rss.delete_feed(feed_id)
        return _back_to_sources(f"Removed {feed['label']}. Articles already collected stay in the Library.")
    abort(400)


def _back_to_repos(notice: str):
    return redirect(url_for("sources_page", notice=notice) + "#github")


@app.route("/sources/github/add", methods=["POST"])
def sources_github_add():
    try:
        _, message = github.add_repo(request.form.get("repo", ""), label=request.form.get("label", ""),
                                     path_filter=request.form.get("path_filter", ""), tags=request.form.get("tags", ""))
    except ValueError as exc:
        return _back_to_repos(f"Could not add that repository: {exc}")
    scheduler.trigger("github_repos")
    return _back_to_repos(message)


@app.route("/sources/github/<int:repo_id>/<action>", methods=["POST"])
def sources_github_action(repo_id, action):
    repo = github.get_repo(repo_id)
    if not repo:
        abort(404)
    if action == "toggle":
        enable = request.form.get("enabled") == "1"
        github.set_enabled(repo_id, enable)
        if enable:
            scheduler.resume_source("github_repos", repo_id)
        return _back_to_repos(f"{repo['label']} {'resumed' if enable else 'paused'}.")
    if action == "tags":
        github.set_tags(repo_id, request.form.get("tags", ""))
        return _back_to_repos(f"{repo['label']}: tags saved.")
    if action == "check":
        github.mark_due(repo_id)
        scheduler.trigger("github_repos")
        return _back_to_repos(f"Checking {repo['label']} now. This page updates by itself until it finishes.")
    if action == "delete":
        github.delete_repo(repo_id)
        return _back_to_repos(f"Stopped watching {repo['label']}. Files already collected stay in the Library.")
    abort(400)


def _back_to_channels(notice: str):
    return redirect(url_for("sources_page", notice=notice) + "#telegram")


@app.route("/sources/telegram/add", methods=["POST"])
def sources_telegram_add():
    try:
        _, message = telegram.add_channel(request.form.get("channel", ""), role=request.form.get("role", "targets"),
                                          tags=request.form.get("tags", ""))
    except ValueError as exc:
        return _back_to_channels(f"Could not add that channel: {exc}")
    scheduler.trigger("telegram")
    return _back_to_channels(message)


@app.route("/sources/telegram/check-all", methods=["POST"])
def sources_telegram_check_all():
    """'Check sources now': every channel's preview plus a fresh deepdarkCTI sync."""
    telegram.mark_all_due()
    scheduler.trigger("telegram_directory")
    scheduler.trigger("telegram")
    return _back_to_channels("Checking every channel and re-syncing the deepdarkCTI list. This page updates by itself until it finishes.")


@app.route("/sources/telegram/suggestion", methods=["POST"])
def sources_telegram_suggestion():
    username = request.form.get("username", "")
    if request.form.get("action") == "dismiss":
        telegram.dismiss_suggestion(username)
        return _back_to_channels(f"Dismissed @{username}.")
    try:
        _, message = telegram.add_channel(username, role=request.form.get("role", "targets"))
    except ValueError as exc:
        return _back_to_channels(f"Could not add @{username}: {exc}")
    scheduler.trigger("telegram")
    return _back_to_channels(message)


@app.route("/sources/telegram/<int:channel_id>/<action>", methods=["POST"])
def sources_telegram_action(channel_id, action):
    ch = telegram.get_channel(channel_id)
    if not ch:
        abort(404)
    name = f"@{ch['username']}"
    if action == "toggle":
        enable = request.form.get("enabled") == "1"
        telegram.set_enabled(channel_id, enable)
        if enable:
            scheduler.resume_source("telegram", channel_id)
        return _back_to_channels(f"{name} {'resumed' if enable else 'paused'}.")
    if action == "tags":
        telegram.set_tags(channel_id, request.form.get("tags", ""))
        return _back_to_channels(f"{name}: tags saved.")
    if action == "role":
        telegram.set_role(channel_id, request.form.get("role", ""))
        return _back_to_channels(f"{name}: new posts will treat indicators as "
                                 f"{telegram.ROLES.get(request.form.get('role'), ('?',))[0].lower()}.")
    if action == "check":
        telegram.mark_due(channel_id)
        scheduler.trigger("telegram")
        return _back_to_channels(f"Checking {name} now. This page updates by itself until it finishes.")
    if action == "delete":
        telegram.delete_channel(channel_id)
        return _back_to_channels(f"Removed {name}. Posts already collected stay in the Library.")
    abort(400)


def _back_to_bluesky(notice: str):
    return redirect(url_for("sources_page", notice=notice) + "#bluesky")


@app.route("/sources/bluesky/add", methods=["POST"])
def sources_bluesky_add():
    value = request.form.get("value", "")
    try:
        if request.form.get("kind") == "search":
            _, message = bluesky.add_search(value, tags=request.form.get("tags", ""))
        else:
            _, message = bluesky.add_account(value, role=request.form.get("role", "indicators"),
                                             tags=request.form.get("tags", ""))
    except ValueError as exc:
        return _back_to_bluesky(f"Could not add that: {exc}")
    scheduler.trigger("bluesky")
    return _back_to_bluesky(message)


@app.route("/sources/bluesky/check-all", methods=["POST"])
def sources_bluesky_check_all():
    bluesky.mark_all_due()
    scheduler.trigger("bluesky")
    return _back_to_bluesky("Checking every Bluesky account and search. This page updates by itself until it finishes.")


@app.route("/sources/bluesky/suggestion", methods=["POST"])
def sources_bluesky_suggestion():
    handle = request.form.get("handle", "")
    if request.form.get("action") == "dismiss":
        bluesky.dismiss_suggestion(handle)
        return _back_to_bluesky(f"Dismissed @{handle}.")
    try:
        _, message = bluesky.add_account(handle)
    except ValueError as exc:
        return _back_to_bluesky(f"Could not follow @{handle}: {exc}")
    scheduler.trigger("bluesky")
    return _back_to_bluesky(message)


@app.route("/sources/bluesky/<int:source_id>/<action>", methods=["POST"])
def sources_bluesky_action(source_id, action):
    src = bluesky.get_source(source_id)
    if not src:
        abort(404)
    name = f"@{src['value']}" if src["kind"] == "account" else f"search “{src['value']}”"
    if action == "toggle":
        enable = request.form.get("enabled") == "1"
        bluesky.set_enabled(source_id, enable)
        if enable:
            scheduler.resume_source("bluesky", source_id)
        return _back_to_bluesky(f"{name} {'resumed' if enable else 'paused'}.")
    if action == "tags":
        bluesky.set_tags(source_id, request.form.get("tags", ""))
        return _back_to_bluesky(f"{name}: tags saved.")
    if action == "role":
        bluesky.set_role(source_id, request.form.get("role", ""))
        return _back_to_bluesky(f"{name}: new posts will treat indicators as "
                                f"{bluesky.ROLES.get(request.form.get('role'), ('?',))[0].lower()}.")
    if action == "check":
        bluesky.mark_due(source_id)
        scheduler.trigger("bluesky")
        return _back_to_bluesky(f"Checking {name} now. This page updates by itself until it finishes.")
    if action == "delete":
        bluesky.delete_source(source_id)
        return _back_to_bluesky(f"Removed {name}. Posts already collected stay in the Library.")
    abort(400)


# --- LIBRARY (collected documents) ---
@app.route("/library")
def library_page():
    q = request.args.get("q", "")
    source = request.args.get("source", "")
    iocs_only = request.args.get("iocs") == "1"
    lang = request.args.get("lang", "")
    partial = request.args.get("partial") == "1"
    try:
        page = min(max(1, int(request.args.get("page", "1"))), 1_000_000)
    except ValueError:
        page = 1
    rows, total, info = library.search(q, source=source, iocs_only=iocs_only, page=page, language=lang, partial=partial)
    labels = _source_labels()
    return render_template(
        "library.html", active_page="library", rows=rows, total=total, info=info, q=q, source=source,
        iocs_only=iocs_only, page=page, pages=(total + library.PAGE_SIZE - 1) // library.PAGE_SIZE,
        lang=lang, partial=partial,
        lang_names=LANG_NAMES,
        labels=labels,
    )


@app.route("/library/<int:doc_id>")
def library_document(doc_id):
    doc = library.get_document(doc_id)
    if not doc:
        abort(404)
    ignore = [registrable_domain(urlparse(doc["url"] or "").hostname or "")]
    feed = next((f for f in rss.list_feeds() if f"rss:{f['slug']}" == doc["source"]), None)
    if feed:
        ignore.append(registrable_domain(urlparse(feed["site_url"] or feed["url"]).hostname or ""))
    analysis = analyze_text(f"{doc['title'] or ''}\n\n{doc['content'] or ''}", ignore, max_rows_per_group=300)
    return render_template("document.html", active_page="library", doc=doc, feed=feed,
                           source_label=_source_labels().get(doc["source"], doc["source"]), **analysis)


# --- CVE INTELLIGENCE ---
@app.route("/cve/<cve_id>")
def cve_page(cve_id):
    cve = parse_cve_id(cve_id)
    if not cve:
        abort(404)
    return render_template("cve.html", active_page="lookup", p=cve_profile(cve), labels=_source_labels(),
                           exploit_data_loaded=bool(exploit_counts()), submitted_value=cve)


# --- COLLECTION ---
@app.route("/collectors")
def collectors_page():
    collector_store.ensure_state_rows(COLLECTORS)
    running_now = scheduler.current()
    prog = scheduler.progress()
    rows = []
    for c in COLLECTORS.values():
        state = collector_store.get_state(c.name)
        rows.append({
            "c": c,
            "state": state,
            "configured": c.is_configured(),
            "next_due": collector_store.next_due(c, state),
            "running": running_now == c.name,
            "waiting": running_now != c.name and c.name in prog["jobs"],
            "progress": prog["jobs"].get(c.name),
        })
    return render_template(
        "collectors.html",
        active_page="collectors",
        content_rows=[r for r in rows if not r["c"].system and r["c"].category == "content"],
        feed_rows=[r for r in rows if not r["c"].system and r["c"].category == "feed"],
        exploit_rows=[r for r in rows if not r["c"].system and r["c"].category == "exploit"],
        exploit_counts=exploit_counts(),
        system_rows=[r for r in rows if r["c"].system],
        feed_counts=feed_counts(),
        runs=collector_store.recent_runs(),
        storage=collector_store.storage_stats(),
        retention_days=collector_store.get_retention_days(),
        scheduler_running=scheduler.is_running(),
        busy=prog["active"], prog=prog, offline=connectivity.is_offline(),
        notice=request.args.get("notice", ""),
    )


@app.route("/collectors/run", methods=["POST"])
def collectors_run():
    name = request.form.get("name", "all")
    if name != "all" and name not in COLLECTORS:
        abort(400)
    for c in (COLLECTORS.values() if name == "all" else [COLLECTORS[name]]):
        if name != "all" or collector_store.get_state(c.name).get("enabled", 1):   # "all" leaves paused jobs alone
            c.on_manual_run()
    scheduler.trigger(None if name == "all" else name)
    label = "all collectors" if name == "all" else COLLECTORS[name].label
    return redirect(url_for("collectors_page", notice=f"Queued: {label}. This page updates by itself until it finishes."))


@app.route("/collectors/toggle", methods=["POST"])
def collectors_toggle():
    name = request.form.get("name", "")
    if name not in COLLECTORS:
        abort(400)
    enable = request.form.get("enabled") == "1"
    collector_store.set_enabled(name, enable)
    (scheduler.resume if enable else scheduler.pause)(name)
    return redirect(url_for("collectors_page", notice=f"{COLLECTORS[name].label} {'enabled' if enable else 'paused'}."))


@app.route("/collectors/settings", methods=["POST"])
def collectors_settings():
    try:
        days = max(0, min(3650, int(request.form.get("retention_days", ""))))
    except ValueError:
        return redirect(url_for("collectors_page", notice="Retention must be a whole number of days."))
    collector_store.set_retention_days(days)
    policy = f"{days} days" if days else "forever"
    return redirect(url_for("collectors_page", notice=f"Retention set to {policy}. Applied at the next housekeeping run."))


@app.errorhandler(RateLimitExceeded)
def handle_rate_limit(e):
    if request.path.startswith("/soc/"):
        return "VirusTotal allows 4 live lookups per minute (500 per day). Waiting before the next one.", 429
    page = "report" if request.path.startswith("/report") else "lookup"
    return render_dashboard(
        page, status=429,
        error="Rate Limit Protection Triggered: Free VirusTotal API allows max 4 live lookups/min and 500/day. Wait 60 seconds.",
        submitted_value=request.form.get("ioc_input", ""),
        selected_mode=request.form.get("report_mode", "soc_triage"),
    )


init_db()
rss.ensure_seeded()
github.ensure_seeded()
telegram.ensure_seeded()
bluesky.ensure_seeded()
backfill_intel_from_cache()
collector_store.ensure_state_rows(COLLECTORS)

if __name__ == "__main__":
    scheduler.start()  # background catch-up collection; only when running the app, not on import
    app.run(host="127.0.0.1", port=5000, debug=False)
