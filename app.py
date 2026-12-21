"""Flask web layer for the OpenSightCTI. Business logic lives in the cti/ package."""
import re
import time
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, request, render_template, g, redirect, url_for, abort, make_response, jsonify
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_limiter.errors import RateLimitExceeded

from cti.config import VT_LIMIT, DAILY_QUOTA_LIMIT
from cti.db import (
    init_db, save_cached_report, get_daily_usage_count, get_intel_profile, bulk_observable_status,
)
from cti.extract import extract_iocs
from cti.feeds import match_many, describe as describe_feed_match, feed_counts, local_coverage
from cti.indicators import classify_and_validate_ioc
from cti.enrichment import fetch_report, saved_report, backfill_intel_from_cache
from cti.ai_report import CTI_REPORT_TEMPLATES, generate_gemini_cti_report
from cti.scoring import compute_risk_score
from cti import connectivity, scheduler, rss, library, github, telegram, bluesky, triage, decoder, emailcheck
from cti import export as soc_export
from cti import soc_draft
from cti import playbooks as soc_playbooks
from cti.lang import LANG_NAMES
from cti.exploits import annotate_vuln_intel, dataset_counts as exploit_counts
from cti.cve_intel import parse_cve_id, cve_profile
from cti.extract import registrable_domain
from urllib.parse import urlparse
from cti.collectors import REGISTRY as COLLECTORS
from cti.collectors import store as collector_store

app = Flask(__name__)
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
    if request.headers.get("Sec-Fetch-Site") == "cross-site":   # another website must not flip the switch
        abort(403)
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
    if ctx["report"]:
        _annotate_exploits(ctx["report"])
    ctx["risk"] = compute_risk_score(ctx["report"]) if ctx["report"] else None
    r = ctx["report"]
    if r and (r.get("offline") or r.get("stale")):   # no fresh live answers: show what the saved lists cover, with dates
        ctx["local_lists"] = local_coverage(r["ioc_type"].split(" ")[0].lower(),
                                            ((r.get("sources") or {}).get("blocklists") or {}).get("matches", []))
    return render_template("dashboard.html", **ctx), status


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

    if submitted and parse_cve_id(submitted):
        return redirect(url_for("cve_page", cve_id=parse_cve_id(submitted)))
    if submitted:
        ioc_type, clean_ioc, val_error = classify_and_validate_ioc(submitted)
        if val_error:
            error = val_error
        else:
            if request.method == "POST":
                report, error, g.made_live_vt_call = fetch_report(ioc_type, clean_ioc)
            else:  # GET: show cached data only, never spend quota
                report = saved_report(ioc_type, clean_ioc)
            if report:
                intel = get_intel_profile(ioc_type, clean_ioc)

    return render_dashboard("lookup", report=report, error=error, intel=intel, submitted_value=submitted)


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
        if val_error:
            error = val_error
        else:
            cache_key = f"{ioc_type}:{clean_ioc}"
            if request.method == "POST":
                report, error, g.made_live_vt_call = fetch_report(ioc_type, clean_ioc)
            else:
                report = saved_report(ioc_type, clean_ioc)
                if report is None:
                    error = "No cached data for this indicator yet. Run a Quick Lookup first, or click Generate CTI Draft."

            if report:
                intel = get_intel_profile(ioc_type, clean_ioc)
                briefs = report.setdefault("ai_briefs", {})
                if selected_mode in briefs:
                    ai_result = dict(briefs[selected_mode])
                    ai_result["from_ai_cache"] = True
                elif request.method == "POST":  # only call Gemini on explicit button press
                    _annotate_exploits(report)
                    t1 = time.perf_counter()
                    ai_result = generate_gemini_cti_report(report, selected_mode)
                    print(f"[timing] Gemini total ({ai_result.get('model', 'failed')}): {time.perf_counter() - t1:.1f}s")
                    if ai_result.get("ok"):
                        briefs[selected_mode] = ai_result
                        save_cached_report(cache_key, report, log_vt_usage=False)

    return render_dashboard("report", report=report, error=error, ai_result=ai_result, intel=intel,
                            submitted_value=submitted, selected_mode=selected_mode)


# --- BULK EXTRACT ---
EXTRACT_GROUPS = [
    ("url", "URLs"), ("domain", "Domains"), ("ip", "IP addresses"), ("hash", "File hashes"),
    ("email", "Email addresses"), ("cve", "Vulnerabilities (CVE)"), ("attack", "MITRE ATT&CK"),
    ("telegram", "Telegram references"),
]


def _split_context(item: dict) -> dict:
    """Split the context snippet around the indicator so the template can highlight it (no |safe)."""
    ctx, needle = item["context"], item["value"]
    idx = ctx.lower().find(needle.lower())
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
            groups.append({"key": key, "label": label, "rows": shown, "total": len(rows), "hidden": len(rows) - len(shown)})
    suppressed = [i.to_dict() for i in result.suppressed]
    export = [{"type": d["type"], "value": d["value"], "defanged": d["defanged"], "count": d["count"]} for d in kept]
    summary = {
        "kept": len(kept), "suppressed": len(suppressed), "counts": result.counts(),
        "known": sum(1 for d in kept if d["known"]),
        "listed": sum(1 for d in kept if d["listed_bad"]),
        "feeds_loaded": sum(1 for n in feed_counts().values() if n),
        "flagged": sum(1 for d in kept if d["known"] and d["known"]["flagged"]),
        "chars": result.chars, "truncated": result.truncated, "ms": round(result.seconds * 1000),
    }
    return {"groups": groups, "suppressed": suppressed, "summary": summary, "export": export}


@app.route("/extract", methods=["GET", "POST"])
def extract_page():
    text = request.form.get("text", "") if request.method == "POST" else ""
    ignore = request.form.get("ignore_domains", "") if request.method == "POST" else ""
    analysis = {"groups": [], "suppressed": [], "summary": None, "export": []}
    if text.strip():
        analysis = analyze_text(text, [d for d in re.split(r"[,\s]+", ignore) if d])
    return render_template("extract.html", active_page="extract", text=text, ignore_domains=ignore, **analysis)


# --- SOC MODE ---
MODE_COOKIE = dict(max_age=365 * 86400, samesite="Lax", httponly=True)


@app.route("/mode/<mode>")
def switch_mode(mode):
    """Threat Intel / SOC switch: remembers the choice for shared pages (Quick Lookup, Library)."""
    if mode not in ("ti", "soc"):
        abort(404)
    resp = redirect("/soc/triage" if mode == "soc" else "/")
    resp.set_cookie("cti_mode", mode, **MODE_COOKIE)
    return resp


@app.route("/soc/triage", methods=["GET", "POST"])
def triage_page():
    """Paste anything; get a verdict for every indicator from local intelligence (no API calls).
    The pasted text is not stored."""
    text = request.form.get("text", "") if request.method == "POST" else ""
    ignore = request.form.get("ignore_domains", "") if request.method == "POST" else ""
    result = triage.triage(text, [d for d in re.split(r"[,\s]+", ignore) if d]) if text.strip() else None
    first_line = next((l.strip() for l in text.splitlines() if l.strip() and l.strip() not in "{}[]"), "")
    export_ctx = {"kind": "triage", "title": _alert_title(text) or first_line[:100], "asset": soc_export.alert_asset(text),
                  "signals": soc_playbooks.text_signals(text),
                  "org_domains": [d.strip() for d in re.split(r"[\s,;]+", ignore or "") if d.strip()]}
    if "email" in export_ctx["signals"]:
        export_ctx["email"] = _pasted_email(text)
    resp = make_response(render_template("triage.html", active_page="triage", text=text, ignore_domains=ignore,
                                         t=result, export_ctx=export_ctx, lvl=result["headline"][0] if result else "UNKNOWN"))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


@app.route("/soc/decode", methods=["GET", "POST"])
def decode_page():
    """Decode PowerShell -Enc, Base64, hex, %-encoding... layer by layer, and flag what the commands do.
    Pure text processing: nothing is executed, fetched or stored."""
    text = request.form.get("text", "") if request.method == "POST" else ""
    resp = make_response(render_template("decode.html", active_page="decode", text=text,
                                         d=decoder.decode(text) if text.strip() else None))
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
    m = re.search(r'(?im)^\s*"?(?:rule_?name|rule|title|alert_?name|alert|signature)"?\s*[:=]\s*"?([^"\n,{}]{6,120})', text or "")
    return m.group(1).strip() if m else ""


@app.route("/soc/export", methods=["POST"])
def soc_export_route():
    """Ticket text + KQL / SPL / Sigma / CSV / defanged list, templated from the page's current results. Not stored."""
    if (request.content_length or 0) > 2_000_000:
        return "Too much data to export.", 413
    ctx = request.get_json(silent=True)
    if not isinstance(ctx, dict):
        return "Expected a JSON object.", 400
    for key in ("rows", "behaviours", "findings"):
        if not isinstance(ctx.get(key, []), list):
            return f"'{key}' must be a list.", 400
        ctx[key] = [x for x in ctx.get(key, []) if isinstance(x, dict)]
    if not isinstance(ctx.get("email"), (dict, type(None))):
        ctx["email"] = None
    return jsonify(soc_export.build_all(ctx))


@app.route("/soc/playbook", methods=["POST"])
def soc_playbook_route():
    """Suggested response playbook for the page's current results (local templating, nothing stored)."""
    if (request.content_length or 0) > 2_000_000:
        return "Too much data.", 413
    ctx = request.get_json(silent=True)
    if not isinstance(ctx, dict):
        return "Expected a JSON object.", 400
    for key in ("rows", "behaviours", "findings", "signals"):
        ctx[key] = ctx.get(key) if isinstance(ctx.get(key), list) else []
    chosen = ctx.get("playbook_id") if isinstance(ctx.get("playbook_id"), str) else None
    return jsonify(soc_playbooks.recommend(ctx, chosen))


@app.route("/soc/playbook/suggest", methods=["POST"])
@limiter.limit("3 per minute; 40 per day", methods=["POST"], exempt_when=lambda: not (request.get_json(silent=True) or {}).get("send"))
def soc_playbook_suggest_route():
    """Optional Gemini extra steps. send=false returns only the preview of what would be sent (no outside call)."""
    if (request.content_length or 0) > 2_000_000:
        return "Too much data.", 413
    ctx = request.get_json(silent=True)
    if not isinstance(ctx, dict):
        return "Expected a JSON object.", 400
    for key in ("rows", "behaviours", "findings"):
        ctx[key] = [x for x in ctx.get(key, []) if isinstance(x, dict)] if isinstance(ctx.get(key), list) else []
    return jsonify(soc_draft.suggest(ctx, send=bool(ctx.get("send"))))


@app.route("/soc/draft", methods=["POST"])
@limiter.limit("3 per minute; 40 per day", methods=["POST"], exempt_when=lambda: not (request.get_json(silent=True) or {}).get("send"))
def soc_draft_route():
    """Explicit-click Gemini narrative. Only minimised, defanged findings are sent (see cti/soc_draft.py)."""
    if (request.content_length or 0) > 2_000_000:
        return "Too much data.", 413
    ctx = request.get_json(silent=True)
    if not isinstance(ctx, dict):
        return "Expected a JSON object.", 400
    for key in ("rows", "behaviours", "findings"):
        ctx[key] = [x for x in ctx.get(key, []) if isinstance(x, dict)] if isinstance(ctx.get(key), list) else []
    return jsonify(soc_draft.draft(ctx, send=bool(ctx.get("send"))))


@app.route("/soc/email", methods=["GET", "POST"])
def email_page():
    """Paste a raw email (or upload the .eml): sender identity, SPF/DKIM/DMARC, delivery path, red flags, and a
    verdict for every sender domain, originating IP, link and attachment. Nothing is stored or opened."""
    text, filename, raw = "", None, None
    if request.method == "POST":
        upload = request.files.get("eml")
        if upload and upload.filename:
            filename = upload.filename
            raw = upload.read(emailcheck.MAX_BYTES + 1)
        else:
            text = request.form.get("text", "")
            raw = text if text.strip() else None
    result, t = None, None
    if raw:
        if len(raw) > emailcheck.MAX_BYTES:
            result = {"error": "The email is larger than 10 MB."}
        else:
            result = emailcheck.analyse(raw)
        if not result.get("error"):
            emailcheck.add_network_context(result)   # domain ages (RDAP) + who runs the originating IP
            t = triage.triage(result["triage_text"])
            for row in t["rows"]:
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
                                         export_ctx=export_ctx, lvl=result["headline"][0] if result and not result.get("error") else "UNKNOWN"))
    resp.set_cookie("cti_mode", "soc", **MODE_COOKIE)
    return resp


SAMPLES = {"alert": ("triage", "6_encoded_powershell.txt"), "email": ("email", "1_microsoft_phish.eml")}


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
    return render_template("_triage_row.html", r=row)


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
    return render_template(
        "sources.html", active_page="sources",
        bsky=[b for b in bsky if not tag or tag in b["tag_list"]], bsky_total=len(bsky), bsky_roles=bluesky.ROLES,
        bsky_state=collector_store.get_state("bluesky"), bsky_running=scheduler.current() == "bluesky",
        bsky_login=bluesky.login_configured(), bsky_suggestions=bluesky.suggested_accounts(),
        channels=[c for c in channels if not tag or tag in c["tag_list"]], channel_total=len(channels),
        tg_state=collector_store.get_state("telegram"), tg_dir_state=collector_store.get_state("telegram_directory"),
        tg_running=scheduler.current() in ("telegram", "telegram_directory"), tg_roles=telegram.ROLES,
        suggestions=telegram.list_suggestions(), suggestion_total=telegram.suggestion_count(),
        directory_size=telegram.directory_size(),
        repos=[r for r in repos if not tag or tag in r["tag_list"]], repo_total=len(repos),
        gh_state=collector_store.get_state("github_repos"), gh_rate=github.rate_status(),
        gh_running=scheduler.current() == "github_repos",
        feeds=[f for f in feeds if not tag or tag in f["tag_list"]], feed_total=len(feeds), all_tags=all_tags,
        tag=tag, notice=request.args.get("notice", ""), rss_state=state,
        rss_running=scheduler.current() == "rss",
        flagged=sum(1 for x in feeds + repos + channels + bsky if x["flags"] and x["enabled"]),
        busy=scheduler.current() in ("rss", "github_repos", "telegram", "telegram_directory", "bluesky")
        or scheduler.has_pending(),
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
        return _back_to_sources(f"{feed['label']} {'resumed' if enable else 'paused'}.")
    if action == "fulltext":
        on = request.form.get("full_text") == "1"
        rss.set_full_text(feed_id, on)
        return _back_to_sources(f"{feed['label']}: full article fetching {'on' if on else 'off'}.")
    if action == "tags":
        rss.set_tags(feed_id, request.form.get("tags", ""))
        return _back_to_sources(f"{feed['label']}: tags saved.")
    if action == "check":
        rss.mark_due(feed_id)
        scheduler.trigger("rss")
        return _back_to_sources(f"Checking {feed['label']} now. This page refreshes until it finishes.")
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
        return _back_to_repos(f"{repo['label']} {'resumed' if enable else 'paused'}.")
    if action == "tags":
        github.set_tags(repo_id, request.form.get("tags", ""))
        return _back_to_repos(f"{repo['label']}: tags saved.")
    if action == "check":
        github.mark_due(repo_id)
        scheduler.trigger("github_repos")
        return _back_to_repos(f"Checking {repo['label']} now. This page refreshes until it finishes.")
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
    return _back_to_channels("Checking every channel and re-syncing the deepdarkCTI list. This page refreshes until it finishes.")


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
        return _back_to_channels(f"Checking {name} now. This page refreshes until it finishes.")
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
    return _back_to_bluesky("Checking every Bluesky account and search. This page refreshes until it finishes.")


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
        return _back_to_bluesky(f"Checking {name} now. This page refreshes until it finishes.")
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
    try:
        page = max(1, int(request.args.get("page", "1")))
    except ValueError:
        page = 1
    rows, total, info = library.search(q, source=source, iocs_only=iocs_only, page=page, language=lang)
    labels = _source_labels()
    return render_template(
        "library.html", active_page="library", rows=rows, total=total, info=info, q=q, source=source,
        iocs_only=iocs_only, page=page, pages=(total + library.PAGE_SIZE - 1) // library.PAGE_SIZE,
        lang=lang,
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
    rows = []
    for c in COLLECTORS.values():
        state = collector_store.get_state(c.name)
        rows.append({
            "c": c,
            "state": state,
            "configured": c.is_configured(),
            "next_due": collector_store.next_due(c, state),
            "running": running_now == c.name,
        })
    busy = bool(running_now) or scheduler.has_pending()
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
        busy=busy,
        notice=request.args.get("notice", ""),
    )


@app.route("/collectors/run", methods=["POST"])
def collectors_run():
    name = request.form.get("name", "all")
    if name != "all" and name not in COLLECTORS:
        abort(400)
    for c in (COLLECTORS.values() if name == "all" else [COLLECTORS[name]]):
        c.on_manual_run()
    scheduler.trigger(None if name == "all" else name)
    label = "all collectors" if name == "all" else COLLECTORS[name].label
    return redirect(url_for("collectors_page", notice=f"Queued: {label}. This page refreshes until it finishes."))


@app.route("/collectors/toggle", methods=["POST"])
def collectors_toggle():
    name = request.form.get("name", "")
    if name not in COLLECTORS:
        abort(400)
    enable = request.form.get("enabled") == "1"
    collector_store.set_enabled(name, enable)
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
