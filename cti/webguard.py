"""Protections every page gets, so a new route is covered without extra code.

The app only listens on 127.0.0.1, but any website open in the same browser can still send requests to it.
  - Requests that change something must come from the app's own pages (cross-site request forgery)
  - Only the names localhost / 127.0.0.1 are answered (DNS rebinding)
  - Browser security headers: nothing is loaded from, or sent to, another site by a page
  - Size limits with a readable message, and database-safe IDs in addresses
  - clean_context(): gives posted JSON the types the export / playbook / draft code expects
"""
import sqlite3
from urllib.parse import urlsplit

from flask import request
from werkzeug.routing import IntegerConverter

MAX_UPLOAD_BYTES = 12_000_000     # the .eml upload (10 MB) plus form overhead
MAX_TEXT_BYTES = 500_000          # everything typed or pasted into one form
CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'self'")


class DatabaseId(IntegerConverter):
    """<int:id> that always fits SQLite's 64-bit integer; longer numbers are a normal 404."""
    regex = r"[0-9]{1,18}"


def from_another_site() -> bool:
    site = request.headers.get("Sec-Fetch-Site")     # set by the browser; a page cannot fake it
    if site:
        return site not in ("same-origin", "none")
    origin = request.headers.get("Origin")           # older browsers. Neither header: a script such as curl
    if not origin:
        return False
    try:
        return urlsplit(origin).netloc != request.host
    except ValueError:
        return True


def _page(title, text, status):
    """A readable error. Buttons that fetch in the background get plain text, because they show it in place."""
    if request.method == "POST" and (request.is_json or request.path == "/soc/triage/enrich"):
        return text, status, {"Content-Type": "text/plain; charset=utf-8"}
    return (f"<!doctype html><title>{title}</title><body style='font:16px system-ui;margin:3rem;max-width:40rem'>"
            f"<h1>{title}</h1><p>{text}</p><p><a href='/'>Go to the start page</a></p>"), status


def init(app):
    app.config.update(TRUSTED_HOSTS=["localhost", "127.0.0.1"], MAX_CONTENT_LENGTH=MAX_UPLOAD_BYTES,
                      MAX_FORM_MEMORY_SIZE=MAX_TEXT_BYTES)
    app.url_map.converters["int"] = DatabaseId

    @app.before_request
    def own_pages_only():
        if request.method not in ("GET", "HEAD", "OPTIONS") and from_another_site():
            origin = (request.headers.get("Origin") or "unknown")[:100]
            print(f"[security] refused {request.method} {request.path!r}: sent by another website ({origin!r})")
            return "Refused: this request came from another website.", 403

    @app.after_request
    def security_headers(resp):
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        return resp

    @app.errorhandler(413)
    def too_large(_):
        return _page("That is too much for one go", "A paste can be up to about 500 KB, and an uploaded email up to 10 MB. "
                     "Split the text into parts, or upload a large email as an .eml file. Your browser's Back button "
                     "returns to what you pasted.", 413)

    @app.errorhandler(404)
    def not_found(_):
        return _page("Page not found", "That page does not exist, or the item has been removed.", 404)

    @app.errorhandler(500)
    def crashed(error):   # details go to the terminal only
        cause = getattr(error, "original_exception", None)
        if isinstance(cause, sqlite3.OperationalError) and "locked" in str(cause):
            return _page("The database is busy", "A collection is probably saving. Wait a few seconds and try again.", 503)
        return _page("Something went wrong", "That did not work, and it is the app's fault, not yours. "
                     "The details are in the terminal window that runs the app.", 500)


# ---- JSON posted by the export / playbook / draft panels ----
_TEXT = {"kind": 20, "title": 300, "level": 20, "headline": 1000, "verdict": 40, "severity": 40, "lookback": 10,
         "notes": 20_000, "alert_text": MAX_TEXT_BYTES}
_ROW = {"type": 20, "value": 4000, "level": 20, "basis": 300}
_BEHAVIOUR = {"technique": 20, "label": 300, "severity": 20, "evidence": 2000}
_FINDING = {"severity": 20, "title": 300, "detail": 2000}
_EMAIL = {"from": 500, "subject": 500, "date": 100, "origin_ip": 60}


def _text(v, limit):
    return str(v)[:limit] if isinstance(v, (str, int, float)) and not isinstance(v, bool) else ""


def _texts(v, count=50, limit=1000):
    v = [v] if isinstance(v, str) else v
    return [x[:limit] for x in v if isinstance(x, str)][:count] if isinstance(v, list) else []


def _items(v, fields, lists=(), count=1000):
    out = []
    for item in v if isinstance(v, list) else []:
        if isinstance(item, dict) and len(out) < count:
            out.append({**item, **{k: _text(item[k], n) for k, n in fields.items() if k in item},
                        **{k: _texts(item[k]) for k in lists if k in item}})
    return out


def clean_context(ctx: dict) -> dict:
    """Known fields get the right type and a size limit. A field of the wrong type becomes empty."""
    ctx = {**ctx, **{k: _text(ctx[k], n) for k, n in _TEXT.items() if k in ctx}}
    ctx["rows"] = _items(ctx.get("rows"), _ROW, ("reasons", "roles"))
    for row in ctx["rows"]:
        if not isinstance(row.get("score"), (int, float)):
            row["score"] = None
    ctx["behaviours"] = _items(ctx.get("behaviours"), _BEHAVIOUR)
    ctx["findings"] = _items(ctx.get("findings"), _FINDING)
    ctx["files"] = _items(ctx.get("files"), {"name": 200, "path": 800, "note": 300, "mark": 10}, count=30)
    ctx["signals"] = _texts(ctx.get("signals"))
    ctx["org_domains"] = _texts(ctx.get("org_domains"))
    email = _items([ctx.get("email")], _EMAIL, ("reply_to", "attachments", "sender_domains", "sender_addresses"))
    ctx["email"] = (email[0] or None) if email else None
    if not isinstance(ctx.get("asset"), dict):
        ctx["asset"] = None
    ctx["timeline"], ctx["reported"] = _texts(ctx.get("timeline"), 50, 500), _texts(ctx.get("reported"), 30, 200)
    names = ctx.get("names") if isinstance(ctx.get("names"), dict) else {}
    ctx["names"] = {k: _texts(names.get(k), 500, 120) for k in ("hosts", "users", "ips")}
    return ctx
