"""Bluesky as a data source: followed accounts and saved searches.

  account - the account's public feed via the public AppView (keyless). Every post is stored; indicators
            become sightings. Reposts are attributed to the original author.
  search  - a saved query (e.g. "hxxps", "#phishing") via searchPosts, which Bluesky only serves to logged-in
            clients, so it uses BLUESKY_HANDLE + BLUESKY_APP_PASSWORD (an app password, never the main one).
            Only posts that contain an indicator are kept; their authors become suggested accounts.

The session token lives in memory only (never in the database or logs) and is reused until it expires.
"""
import json
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

from . import net
from .config import BLUESKY_HANDLE, BLUESKY_APP_PASSWORD
from .db import connect, record_sightings
from .extract import extract_iocs, registrable_domain
from .lang import detect as detect_language
from .models import Sighting, REPORT, MENTION, CLAIMED_TARGET
from .rss import normalize_tags

PUBLIC = "https://public.api.bsky.app/xrpc/"
LOGIN_HOST = "https://bsky.social"
ACCOUNT_BACKFILL_DAYS = 30
SEARCH_BACKFILL_DAYS = 7
MAX_PAGES = 4
HANDLE_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,}$")
ROLES = {
    "indicators": ("Threat indicators", "Researchers, vendors, CERTs: indicators they post are recorded as sightings."),
    "targets": ("Victims / targets", "Hacktivist or leak accounts: indicators in attack claims are recorded as claimed targets."),
}

# Checked 2026-12-12: active this month and regularly posting research / indicators.
# (kind, value, label, tags, interval_hours)
DEFAULT_SOURCES = [
    ("account", "talosintelligence.com", "Cisco Talos", "vendor,research", 2),
    ("account", "esetresearch.bsky.social", "ESET Research", "vendor,research,apt", 3),
    ("account", "sentinelone.com", "SentinelOne", "vendor,research", 4),
    ("account", "bushidotoken.net", "BushidoToken (Will T)", "researcher,cybercrime", 3),
    ("account", "greynoise.io", "GreyNoise", "vendor,scanning", 4),
    ("account", "doublepulsar.com", "Kevin Beaumont", "researcher,vulnerabilities", 3),
    ("account", "campuscodi.risky.biz", "Catalin Cimpanu (Risky Business)", "news", 3),
    # Searches measured 2026-12-12 by posts carrying a defanged URL, hash or IP over 7 days:
    ("search", "hxxps", "Defanged links (hxxps)", "hunting", 2),
    ("search", "#phishing", "Phishing (#phishing)", "phishing", 2),
    ("search", "IOCs", "Posts sharing IOCs", "hunting", 2),
    ("search", "#malware", "Malware (#malware)", "malware", 3),
    ("search", "#ClickFix", "ClickFix campaigns (#ClickFix)", "malware,phishing", 4),
]


# ======================= HTTP =======================
_session = {"access": None, "refresh": None, "pds": None, "expires": 0.0}
_session_lock = threading.Lock()


def login_configured() -> bool:
    return bool(BLUESKY_HANDLE and BLUESKY_APP_PASSWORD)


def _login(force: bool = False) -> str:
    """Return a valid access token, creating or refreshing the session if needed."""
    with _session_lock:
        if _session["access"] and time.time() < _session["expires"] and not force:
            return _session["access"]
        if _session["refresh"] and not force:
            r = net.post("bluesky_login", f"{_session['pds'] or LOGIN_HOST}/xrpc/com.atproto.server.refreshSession",
                         headers={"Authorization": f"Bearer {_session['refresh']}"}, timeout=20)
            if r.status_code == 200:
                return _store_session(r.json())
        if not login_configured():
            raise PermissionError("Bluesky search needs BLUESKY_HANDLE and BLUESKY_APP_PASSWORD in .env")
        r = net.post("bluesky_login", f"{LOGIN_HOST}/xrpc/com.atproto.server.createSession",
                     json={"identifier": BLUESKY_HANDLE.strip().lstrip("@"), "password": BLUESKY_APP_PASSWORD.strip()},
                     timeout=20)
        if r.status_code == 401:
            raise PermissionError("Bluesky login refused: check BLUESKY_HANDLE and BLUESKY_APP_PASSWORD "
                                  "(it must be an app password from Settings > App passwords)")
        if r.status_code != 200:
            raise RuntimeError(f"Bluesky login failed (HTTP {r.status_code})")
        return _store_session(r.json())


def _store_session(data: dict) -> str:
    pds = None
    for svc in (data.get("didDoc") or {}).get("service", []):
        if svc.get("id", "").endswith("#atproto_pds"):
            pds = svc.get("serviceEndpoint")
    _session.update(access=data["accessJwt"], refresh=data.get("refreshJwt"), pds=(pds or LOGIN_HOST).rstrip("/"),
                    expires=time.time() + 90 * 60)   # access tokens last ~2 h; renew early
    return _session["access"]


def _public_get(method: str, params) -> dict:
    r = net.get("bluesky_public", PUBLIC + method, params=params, timeout=20)
    if r.status_code == 400 and "not found" in r.text.lower():
        raise LookupError(r.json().get("message", "not found"))
    if r.status_code != 200:
        raise RuntimeError(f"Bluesky answered HTTP {r.status_code}")
    return r.json()


def _auth_get(method: str, params) -> dict:
    token = _login()
    r = net.get("bluesky_auth", f"{_session['pds']}/xrpc/{method}", params=params,
                headers={"Authorization": f"Bearer {token}"}, timeout=20)
    if r.status_code in (400, 401) and "expired" in r.text.lower():
        token = _login(force=True)
        r = net.get("bluesky_auth", f"{_session['pds']}/xrpc/{method}", params=params,
                    headers={"Authorization": f"Bearer {token}"}, timeout=20)
    if r.status_code != 200:
        raise RuntimeError(f"Bluesky answered HTTP {r.status_code}")
    return r.json()


# ======================= SOURCE LIST =======================
def _rows(sql, params=()):
    with connect() as conn:
        conn.row_factory = lambda cur, row: {c[0]: row[i] for i, c in enumerate(cur.description)}
        return conn.execute(sql, params).fetchall()


def _update(source_id, **fields):
    with connect() as conn:
        conn.execute(f"UPDATE bluesky_sources SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                     (*fields.values(), source_id))


def ensure_seeded():
    with connect() as conn:
        if conn.execute("SELECT value FROM meta WHERE key = 'bluesky_seeded'").fetchone():
            return
        now = time.time()
        for kind, value, label, tags, hours in DEFAULT_SOURCES:
            conn.execute("""INSERT OR IGNORE INTO bluesky_sources (kind, value, label, tags, interval_hours, is_default, added_at)
                            VALUES (?, ?, ?, ?, ?, 1, ?)""", (kind, value, label, tags, hours, now))
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('bluesky_seeded', '1')")


def source_flags(s: dict):
    flags = []
    if s["status"] == "not_found":
        flags.append({"level": "danger", "text": "account not found",
                      "title": "The handle no longer resolves: renamed, deleted or suspended."})
    if s["status"] == "needs_login":
        flags.append({"level": "warn", "text": "needs Bluesky login",
                      "title": "Searches need BLUESKY_HANDLE and BLUESKY_APP_PASSWORD in .env."})
    if s["consecutive_errors"] >= 3:
        flags.append({"level": "danger", "text": f"failing ({s['consecutive_errors']} checks in a row)", "title": s["last_error"] or ""})
    elif s["consecutive_errors"]:
        flags.append({"level": "warn", "text": "last check failed", "title": s["last_error"] or ""})
    if s["kind"] == "account" and s["last_seen_at"] and s["status"] == "ok":
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(s["last_seen_at"].replace("Z", "+00:00"))).days
        except ValueError:
            age = 0
        if age >= 90:
            flags.append({"level": "warn", "text": f"quiet: last post {age} days ago", "title": "May have moved back to another platform."})
    return flags


def list_sources():
    rows = _rows("SELECT * FROM bluesky_sources ORDER BY kind, enabled DESC, COALESCE(label, value) COLLATE NOCASE")
    for r in rows:
        r["flags"] = source_flags(r)
        r["tag_list"] = [t for t in (r["tags"] or "").split(",") if t]
    return rows


def get_source(source_id):
    rows = _rows("SELECT * FROM bluesky_sources WHERE id = ?", (source_id,))
    return rows[0] if rows else None


def author_labels() -> dict:
    """Library labels for every Bluesky author collected (followed or found by a search)."""
    out = {}
    for r in _rows("SELECT source, MAX(author) AS author FROM documents WHERE source LIKE 'bluesky:%' GROUP BY source"):
        handle = r["source"].split(":", 1)[1]
        author = r["author"]
        out[r["source"]] = f"@{handle}" + (f" ({author})" if author and author != handle else "")
    return out


def due_sources():
    now = time.time()
    out = []
    for s in _rows("SELECT * FROM bluesky_sources WHERE enabled = 1 ORDER BY COALESCE(last_checked, 0)"):
        wait = min(s["interval_hours"] * 2 ** min(s["consecutive_errors"], 4), 48) * 3600
        if s["due_now"] or not s["last_checked"] or now - s["last_checked"] >= wait:
            out.append(s)
    return out


def mark_all_due():
    with connect() as conn:
        conn.execute("UPDATE bluesky_sources SET due_now = 1 WHERE enabled = 1")


def mark_due(source_id):
    _update(source_id, due_now=1)


def set_enabled(source_id, enabled):
    _update(source_id, enabled=1 if enabled else 0)


def set_tags(source_id, tags):
    _update(source_id, tags=normalize_tags(tags))


def set_role(source_id, role):
    if role in ROLES:
        _update(source_id, role=role)


def delete_source(source_id):
    with connect() as conn:
        conn.execute("DELETE FROM bluesky_sources WHERE id = ?", (source_id,))


def parse_handle(text: str) -> str:
    t = (text or "").strip()
    m = re.match(r"^(?:https?://)?bsky\.app/profile/([^/?#]+)", t, re.I)
    handle = (m.group(1) if m else t).lstrip("@").lower()
    if handle.startswith("did:"):
        return handle
    if "." not in handle:
        handle += ".bsky.social"
    if not HANDLE_RE.match(handle):
        raise ValueError("enter a handle like @name.bsky.social, a custom domain handle, or a bsky.app profile link")
    return handle


def add_account(text: str, role: str = "indicators", tags: str = ""):
    handle = parse_handle(text)
    try:
        profile = _public_get("app.bsky.actor.getProfile", {"actor": handle})
    except LookupError:
        raise ValueError(f"@{handle} does not exist on Bluesky") from None
    except Exception as exc:
        raise ValueError(f"could not reach Bluesky: {net.redact(exc)}") from None
    handle = profile.get("handle") or handle
    label = profile.get("displayName") or handle
    with connect() as conn:
        if conn.execute("SELECT 1 FROM bluesky_sources WHERE kind = 'account' AND (value = ? OR did = ?)",
                        (handle, profile.get("did"))).fetchone():
            raise ValueError(f"@{handle} is already followed")
        conn.execute("""INSERT INTO bluesky_sources (kind, value, label, did, role, tags, added_at, due_now, status)
                        VALUES ('account', ?, ?, ?, ?, ?, ?, 1, 'ok')""",
                     (handle, label[:80], profile.get("did"), role if role in ROLES else "indicators",
                      normalize_tags(tags), time.time()))
    return handle, f"Following @{handle} ({label}, {profile.get('postsCount', 0)} posts); last {ACCOUNT_BACKFILL_DAYS} days queued."


def add_search(query: str, tags: str = ""):
    query = re.sub(r"\s+", " ", (query or "").strip())
    if not 2 <= len(query) <= 100:
        raise ValueError("a search needs 2 to 100 characters")
    with connect() as conn:
        if conn.execute("SELECT 1 FROM bluesky_sources WHERE kind = 'search' AND value = ?", (query,)).fetchone():
            raise ValueError("that search is already saved")
        conn.execute("""INSERT INTO bluesky_sources (kind, value, label, tags, added_at, due_now, interval_hours)
                        VALUES ('search', ?, ?, ?, ?, 1, 2)""", (query, query, normalize_tags(tags), time.time()))
    note = "" if login_configured() else " It will wait until BLUESKY_HANDLE and BLUESKY_APP_PASSWORD are set."
    return query, f"Saved search “{query}”: posts from the last {SEARCH_BACKFILL_DAYS} days with indicators queued.{note}"


# ======================= COLLECTION =======================
def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _ts(value: str) -> float:
    try:
        return datetime.fromisoformat((value or "").replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def check_source(s: dict, ctx) -> dict:
    stats = {"new": 0, "iocs": 0, "scanned": 0}
    floor = _ts(s["last_seen_at"]) if s["last_seen_at"] else time.time() - (
        ACCOUNT_BACKFILL_DAYS if s["kind"] == "account" else SEARCH_BACKFILL_DAYS) * 86400
    newest = floor
    cursor = None
    for _ in range(MAX_PAGES):
        if not ctx.time_left():
            break
        if s["kind"] == "account":
            try:
                data = _public_get("app.bsky.feed.getAuthorFeed", {"actor": s["did"] or s["value"], "limit": 50,
                                                                    "filter": "posts_and_author_threads",
                                                                    **({"cursor": cursor} if cursor else {})})
            except LookupError:
                _update(s["id"], status="not_found", last_checked=time.time(), due_now=0)
                return stats
            items = [(f["post"], (f.get("reason") or {}).get("indexedAt") or f["post"].get("indexedAt"),
                      (f.get("reason") or {}).get("$type", "").endswith("reasonPin"))
                     for f in data.get("feed", [])]
        else:
            if not login_configured():
                _update(s["id"], status="needs_login", last_checked=time.time(), due_now=0)
                return stats
            params = {"q": s["value"], "sort": "latest", "limit": 100, "since": _iso(datetime.fromtimestamp(floor, timezone.utc))}
            if cursor:
                params["cursor"] = cursor
            data = _auth_get("app.bsky.feed.searchPosts", params)
            items = [(p, p.get("indexedAt"), False) for p in data.get("posts", [])]
        if not items:
            break
        oldest_on_page = None
        for post, ts_str, pinned in items:
            ts = _ts(ts_str)
            if not pinned:
                oldest_on_page = ts if oldest_on_page is None else min(oldest_on_page, ts)
            if ts <= floor:
                continue
            stats["scanned"] += 1
            newest = max(newest, ts)
            n = _store_post(ctx, s, post)
            if n is not None:
                stats["new"] += 1
                stats["iocs"] += n
        cursor = data.get("cursor")
        if not cursor or (oldest_on_page is not None and oldest_on_page <= floor):
            break
    now = time.time()
    with connect() as conn:
        conn.execute(
            """UPDATE bluesky_sources SET last_checked = ?, last_success = ?, status = 'ok', consecutive_errors = 0,
                   last_error = NULL, due_now = 0, last_seen_at = ?, posts_total = posts_total + ?,
                   iocs_total = iocs_total + ?, last_new_at = CASE WHEN ? > 0 THEN ? ELSE last_new_at END
               WHERE id = ?""",
            (now, now, _iso(datetime.fromtimestamp(newest, timezone.utc)) if newest > floor or s["last_seen_at"] else s["last_seen_at"],
             stats["new"], stats["iocs"], stats["new"], now, s["id"]))
    return stats


def _post_links(post: dict):
    record = post.get("record") or {}
    links = []
    for facet in record.get("facets") or []:
        for feat in facet.get("features") or []:
            if feat.get("$type") == "app.bsky.richtext.facet#link" and feat.get("uri"):
                links.append(feat["uri"])
    embed = post.get("embed") or {}
    external = embed.get("external") or (embed.get("media") or {}).get("external")
    if external and external.get("uri"):
        links.append(external["uri"])
    return [l for l in dict.fromkeys(links) if l.startswith(("http://", "https://"))]


def _is_strong(i) -> bool:
    """An indicator someone deliberately shared: defanged, a hash, or an IP address."""
    return i.lookupable and (i.defanged_in_source or i.type in ("hash", "ip"))


def _store_post(ctx, s: dict, post: dict) -> Optional[int]:
    """Store one post. Returns its indicator count, or None if skipped (search hit without indicators)."""
    record = post.get("record") or {}
    text = record.get("text") or ""
    author = post.get("author") or {}
    handle = (author.get("handle") or "").lower()
    if not handle or handle == "handle.invalid":
        return None
    rkey = post["uri"].rsplit("/", 1)[-1]
    links = _post_links(post)
    body = text + (("\n\nLinks:\n" + "\n".join(links)) if links else "")
    ignore = [registrable_domain(handle)] if not handle.endswith(".bsky.social") else []
    result = extract_iocs(body, ignore_domains=ignore)
    lookup = [i for i in result.kept if i.lookupable or i.type == "cve"]
    if s["kind"] == "search" and not any(_is_strong(i) for i in lookup):
        return None   # search hits need a real indicator, not just a link to an article
    langs = record.get("langs") or []
    language = langs[0][:2].lower() if langs else detect_language(text)
    source = f"bluesky:{handle}"
    url = f"https://bsky.app/profile/{handle}/post/{rkey}"
    created = record.get("createdAt") or post.get("indexedAt")
    first_line = next((ln for ln in text.split("\n") if ln.strip()), "") or (links[0] if links else "(no text)")
    doc_id = ctx.save_document(
        source, rkey, url=url, title=first_line[:140], content=body[:20_000],
        author=author.get("displayName") or handle, language=language,
        published_at=created[:19] + "Z" if created else None,
        extra={"iocs": result.counts(), "ioc_total": len(lookup), "role": s["role"], "found_by": f"{s['kind']}:{s['value']}",
               "likes": post.get("likeCount"), "reposts": post.get("repostCount"), "full_text": True, "listed": 0},
    )
    if doc_id is None:
        return 0
    observed = created[:10] if created else None
    snippet = re.sub(r"\s+", " ", text).strip()[:160]
    sightings = []
    for i in lookup[:300]:
        kind = REPORT if (i.defanged_in_source or i.type in ("hash", "ip", "cve")) else MENTION
        if s["role"] == "targets" and i.type in ("ip", "domain", "url"):
            from .telegram import classify_indicator   # shared victim-vs-infrastructure heuristic
            kind = CLAIMED_TARGET if classify_indicator(text, i) == CLAIMED_TARGET else MENTION
        prefix = "Claimed as a target by" if kind == CLAIMED_TARGET else ""
        context = f"{prefix} @{handle}: {snippet}".strip()
        sightings.append(Sighting(source=source, kind=kind, context=context[:300], source_ref=url,
                                  observed_at=observed, ioc_type=i.type, ioc_value=i.value))
    record_sightings(sightings)
    return len(lookup)


def mark_error(s, message: str):
    _update(s["id"], last_checked=time.time(), consecutive_errors=s["consecutive_errors"] + 1,
            last_error=message[:300], due_now=0)


def suggested_accounts(limit: int = 12):
    """Authors whose posts, found by saved searches, contained indicators and who aren't followed yet."""
    followed = {r["value"].lower() for r in _rows("SELECT value FROM bluesky_sources WHERE kind = 'account'")}
    followed |= _dismissed()
    rows = _rows(
        """SELECT source, MAX(author) AS author, COUNT(*) AS posts,
                  SUM(COALESCE(json_extract(extra_json, '$.ioc_total'), 0)) AS iocs, MAX(published_at) AS latest
           FROM documents WHERE collector = 'bluesky' AND json_extract(extra_json, '$.found_by') LIKE 'search:%'
           GROUP BY source ORDER BY posts DESC, iocs DESC LIMIT ?""", (limit * 3,))
    out = []
    for r in rows:
        handle = r["source"].split(":", 1)[1]
        if handle not in followed:
            out.append({"handle": handle, **r})
    return out[:limit]


def mark_needs_login(s, message: str):
    _update(s["id"], last_checked=time.time(), status="needs_login", last_error=message[:300], due_now=0)


def _dismissed() -> set:
    rows = _rows("SELECT value FROM meta WHERE key = 'bluesky_dismissed'")
    return set(json.loads(rows[0]["value"])) if rows else set()


def dismiss_suggestion(handle: str):
    handle = (handle or "").strip().lstrip("@").lower()
    if not HANDLE_RE.match(handle):
        return
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('bluesky_dismissed', ?)",
                     (json.dumps(sorted(_dismissed() | {handle})),))
