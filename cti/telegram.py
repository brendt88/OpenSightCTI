"""Telegram public channels as a data source, read through the keyless t.me/s/<channel> web preview
(no account, no phone number, no API key; read-only, text only, never media or files).

Per channel that is due:
  1. Fetch the newest page (~20 posts). Page back with ?before=<id> until the last processed post
     (or, on the first check, until BACKFILL_DAYS ago), capped per check.
  2. Store each new post as a document (full-text searchable in the Library) with its detected language.
  3. Indicators become sightings, and what they MEAN depends on the channel's role:
       targets    - hacktivist / extortion channels name their VICTIMS. Indicators are recorded as
                    "claimed_target" sightings: context for defenders, never evidence of maliciousness.
       indicators - channels that share threat intel: normal report/mention sightings.
  4. Forwards and t.me links become channel suggestions (never added automatically).
Health: a channel whose preview disappears is flagged; a daily sync of the community deepdarkCTI list
adds its ONLINE/OFFLINE verdict. Nothing is ever removed automatically.
"""
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import List, Optional
from urllib.parse import urlparse

from lxml import etree, html as lxml_html

from . import net
from .db import connect, record_sightings
from .extract import extract_iocs, registrable_domain
from .lang import detect as detect_language
from .models import Sighting, REPORT, MENTION, CLAIMED_TARGET
from .rss import normalize_tags, _element_text

BASE = "https://t.me/s/"
BACKFILL_DAYS = 30
MAX_PAGES_FIRST_CHECK = 12      # ~240 posts of history for a newly added channel
MAX_PAGES_PER_CHECK = 6         # catching up after the PC was off
MAX_SIGHTINGS_PER_POST = 300
QUIET_AFTER_DAYS = 60           # hacktivist channels come and go fast
DIRECTORY_URL = "https://raw.githubusercontent.com/fastfire/deepdarkCTI/main/telegram_threat_actors.md"
USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
NOT_CHANNELS = {"share", "addstickers", "addlist", "addemoji", "proxy", "socks", "joinchat", "boost", "contact",
                "telegram", "iv", "login", "confirmphone", "setlanguage", "addtheme", "bg", "durov", "telegraph"}

ROLES = {
    "targets": ("Victims / targets", "Hacktivist, DDoS, leak or ransomware channel: the domains/IPs it posts are "
                "usually its VICTIMS, recorded as 'claimed target' (0 risk points)."),
    "indicators": ("Threat indicators", "Threat-intel sharing channel: the indicators it posts are malicious, "
                   "recorded as normal sightings."),
}

# Picked 2026-12-12 from deepdarkCTI: listed ONLINE, posting in English, active within ~75 days.
# (username, title, tags)
DEFAULT_CHANNELS = [
    ("dienet3", "DieNet", "hacktivist,ddos"),
    ("Lun4risSec", "LunarisSec", "hacktivist,ddos"),
    ("nullsechackers", "Nullsec Philippines", "hacktivist,ddos"),
    ("TeamAnonSec", "AnonSec", "hacktivist,ddos"),
    ("ARABIAN_GHOSTS", "ARABIAN GHOSTS", "hacktivist,ddos"),
    ("alixsecenglish", "Alixsec", "hacktivist,ddos"),
    ("GhostSecS", "GhostSec Service", "hacktivist,ransomware,leaks"),
]


# ======================= TARGET OR NOT? =======================
# Hacktivist posts mix victims with the group's own infrastructure and ads (DDoS-for-hire panels, forum
# threads, news coverage, backup channels). An indicator only counts as a claimed target when the post reads
# like an attack claim AND the text around it isn't promotional.
_CLAIM_RE = re.compile(
    r"\b(?:tango\s*down|down|offline|target(?:ed|s)?|attack(?:ed|ing|s)?|ddos(?:ed)?|hack(?:ed)?|deface(?:d|ment)?|"
    r"breach(?:ed)?|leak(?:ed|s)?|dump(?:ed)?|took\s+down|take\s*down|destroy(?:ed)?|pwned|compromised|"
    r"check-host|strike|victim|ransom(?:ed|ware)?|encrypted|exfiltrat\w*|stolen|wiped|infiltrat\w*|paralyz\w*)\b"
    r"|#op\w+|#\w*hack\w*", re.I)
_PROMO_RE = re.compile(
    r"\b(?:register|ref=|buy|sell(?:ing|s)?|price|discount|subscribe|join|our\s+(?:channel|forum|site|panel|group|"
    r"website|service)|stress(?:er)?|booter|c2|panel|forum|thread|course|service|shop|store|invite|follow|backup|"
    r"mirror|official|interview|article|news|read\s+more|contact|support|telegram|tox|session|onion)\b", re.I)
_PROMO_URL_RE = re.compile(r"/(?:thread|threads|register|signup|ref|invite|shop|product|t/|members?/|profile|user/)"
                           r"|[?&](?:ref|aff|invite)=", re.I)
# Where actors sell, share and talk: never their victims
ACTOR_PLATFORMS = {"breached.st", "breachforums.st", "breachforums.is", "bf.st", "xss.is", "exploit.in", "cracked.io",
                   "nulled.to", "leakbase.io", "dread.forum", "mega.nz", "gofile.io", "pixeldrain.com", "anonfiles.com",
                   "files.catbox.moe", "catbox.moe", "transfer.sh", "dropmefiles.com", "sendspace.com", "pastebin.com",
                   "paste.ee", "ghostbin.com", "rentry.co", "telegra.ph", "drive.google.com", "docs.google.com",
                   "dailydarkweb.net", "hackread.com", "databreaches.net", "falconfeeds.io", "brinztech.com"}


def classify_indicator(post_text: str, item) -> str:
    """CLAIMED_TARGET or MENTION for an ip/domain/url found in a 'targets' channel post."""
    if not _CLAIM_RE.search(post_text or ""):
        return MENTION
    host = (item.host if item.type == "url" else item.value) or ""
    if registrable_domain(host) in ACTOR_PLATFORMS or host in ACTOR_PLATFORMS:
        return MENTION
    if _PROMO_RE.search(item.context or "") or (item.type == "url" and _PROMO_URL_RE.search(item.value)):
        return MENTION
    return CLAIMED_TARGET


# ======================= PARSING =======================
@dataclass
class Post:
    id: int
    date: Optional[datetime]
    text: str
    links: List[str] = field(default_factory=list)
    forwarded_from: Optional[str] = None       # username, when the forward links to a public channel
    forwarded_name: Optional[str] = None
    views: Optional[str] = None
    has_media: bool = False


@dataclass
class ChannelPage:
    title: str = ""
    description: str = ""
    subscribers: Optional[str] = None
    posts: List[Post] = field(default_factory=list)


def _cls(name):
    return f"contains(concat(' ', normalize-space(@class), ' '), ' {name} ')"


def parse_page(data: bytes) -> ChannelPage:
    doc = lxml_html.fromstring(data)
    page = ChannelPage(
        title=doc.xpath(f"string(//div[{_cls('tgme_channel_info_header_title')}])").strip()[:120],
        description=doc.xpath(f"string(//div[{_cls('tgme_channel_info_description')}])").strip()[:500],
    )
    for counter in doc.xpath(f"//div[{_cls('tgme_channel_info_counter')}]"):
        value = counter.xpath(f"string(.//span[{_cls('counter_value')}])").strip()
        kind = counter.xpath(f"string(.//span[{_cls('counter_type')}])").strip()
        if kind.startswith("subscriber") and value:
            page.subscribers = value
    for m in doc.xpath(f"//div[{_cls('tgme_widget_message')} and @data-post]"):
        try:
            post_id = int(m.get("data-post").rsplit("/", 1)[1])
        except (ValueError, IndexError):
            continue
        when = m.xpath("string(.//time/@datetime)")
        try:
            date = datetime.fromisoformat(when).astimezone(timezone.utc) if when else None
        except ValueError:
            date = None
        text_el = m.xpath(f".//div[{_cls('tgme_widget_message_text')}]")
        links = []
        text = ""
        if text_el:
            el = text_el[-1]   # the post's own text (a reply quote comes first)
            links = [a.get("href") for a in el.xpath(".//a[@href]")
                     if a.get("href", "").startswith(("http://", "https://"))]
            text = _element_text(lxml_html.fromstring(etree.tostring(el, with_tail=False)))
        fwd_href = m.xpath(f"string(.//a[{_cls('tgme_widget_message_forwarded_from_name')}]/@href)")
        fwd_user = None
        if fwd_href:
            parts = urlparse(fwd_href).path.strip("/").split("/")
            if parts and USERNAME_RE.match(parts[0]):
                fwd_user = parts[0].lower()
        page.posts.append(Post(
            id=post_id, date=date, text=text, links=links[:30],
            forwarded_from=fwd_user,
            forwarded_name=m.xpath(f"string(.//*[{_cls('tgme_widget_message_forwarded_from_name')}])").strip()[:120] or None,
            views=m.xpath(f"string(.//span[{_cls('tgme_widget_message_views')}])").strip() or None,
            has_media=bool(m.xpath(f".//*[{_cls('tgme_widget_message_photo_wrap')} or {_cls('tgme_widget_message_video_player')} "
                                   f"or {_cls('tgme_widget_message_document')}]")),
        ))
    page.posts.sort(key=lambda p: p.id)
    return page


def fetch_page(username: str, before: int = None) -> Optional[ChannelPage]:
    """None means there is no public preview (channel deleted, renamed, private, or preview turned off)."""
    url = BASE + username + (f"?before={before}" if before else "")
    resp = net.get_public("telegram_web", url, max_bytes=4_000_000, timeout=20)
    if resp.status_code == 404 or not urlparse(resp.final_url).path.startswith("/s/"):
        return None
    if resp.status_code != 200:
        raise RuntimeError(f"t.me answered HTTP {resp.status_code}")
    return parse_page(resp.content)


def parse_username(text: str) -> str:
    """@name, name, t.me/name, https://t.me/s/name/123 -> name. Raises ValueError for invites/garbage."""
    t = (text or "").strip()
    if re.search(r"t\.me/(\+|joinchat/)", t) or t.startswith("+"):
        raise ValueError("that is a private invite link: private groups can't be read without an account")
    m = re.match(r"^(?:https?://)?(?:www\.)?(?:t|telegram)\.me/(?:s/)?([A-Za-z0-9_]+)", t, re.I)
    name = m.group(1) if m else t.lstrip("@")
    if not USERNAME_RE.match(name):
        raise ValueError("enter a channel as @name or a t.me/name link")
    return name


# ======================= CHANNEL LIST =======================
def _rows(sql, params=()):
    with connect() as conn:
        conn.row_factory = lambda cur, row: {c[0]: row[i] for i, c in enumerate(cur.description)}
        return conn.execute(sql, params).fetchall()


def _update(channel_id, **fields):
    with connect() as conn:
        conn.execute(f"UPDATE telegram_channels SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                     (*fields.values(), channel_id))


def ensure_seeded():
    with connect() as conn:
        if conn.execute("SELECT value FROM meta WHERE key = 'telegram_seeded'").fetchone():
            return
        now = time.time()
        for username, title, tags in DEFAULT_CHANNELS:
            conn.execute(
                """INSERT OR IGNORE INTO telegram_channels (username, title, tags, role, interval_hours, is_default, added_at)
                   VALUES (?, ?, ?, 'targets', 3, 1, ?)""", (username, title, tags, now))
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('telegram_seeded', '1')")


def directory_status(usernames) -> dict:
    names = [u.lower() for u in usernames]
    if not names:
        return {}
    with connect() as conn:
        rows = conn.execute(
            f"""SELECT lower(username), status, name, attack_type FROM telegram_directory
                WHERE lower(username) IN ({','.join('?' * len(names))})""", names).fetchall()
    return {r[0]: {"status": r[1], "name": r[2], "type": r[3]} for r in rows}


def channel_flags(ch: dict, listing: Optional[dict]) -> List[dict]:
    flags = []
    if ch["preview_status"] == "unavailable":
        flags.append({"level": "danger" if ch["unavailable_count"] >= 2 else "warn",
                      "text": "no public preview" + (f" ({ch['unavailable_count']} checks)" if ch["unavailable_count"] > 1 else ""),
                      "title": "t.me/s/ redirects away: the channel was deleted, renamed, made private, or turned its preview off."})
    if ch["consecutive_errors"] >= 3:
        flags.append({"level": "danger", "text": f"failing ({ch['consecutive_errors']} checks in a row)", "title": ch["last_error"] or ""})
    elif ch["consecutive_errors"]:
        flags.append({"level": "warn", "text": "last check failed", "title": ch["last_error"] or ""})
    if ch["last_post_at"] and ch["preview_status"] == "ok":
        try:
            age = (datetime.now(timezone.utc) - datetime.fromisoformat(ch["last_post_at"])).days
        except ValueError:
            age = 0
        if age >= QUIET_AFTER_DAYS:
            flags.append({"level": "warn", "text": f"quiet: last post {age} days ago",
                          "title": "Hacktivist channels often go quiet before being abandoned or replaced by a new one."})
    if listing and listing["status"] and listing["status"].upper() in ("OFFLINE", "EXPIRED"):
        flags.append({"level": "warn", "text": f"deepdarkCTI: {listing['status'].upper()}",
                      "title": "The community deepdarkCTI list marks this channel offline. Check it, then pause or remove it."})
    return flags


def list_channels():
    channels = _rows("SELECT * FROM telegram_channels ORDER BY enabled DESC, COALESCE(title, username) COLLATE NOCASE")
    listings = directory_status(c["username"] for c in channels)
    for c in channels:
        c["listing"] = listings.get(c["username"].lower())
        c["flags"] = channel_flags(c, c["listing"])
        c["tag_list"] = [t for t in (c["tags"] or "").split(",") if t]
        c["role_label"] = ROLES.get(c["role"], ("?", ""))[0]
    return channels


def get_channel(channel_id: int):
    rows = _rows("SELECT * FROM telegram_channels WHERE id = ?", (channel_id,))
    return rows[0] if rows else None


def channel_labels() -> dict:
    return {f"telegram:{r['username'].lower()}": f"@{r['username']}" + (f" ({r['title']})" if r["title"] else "")
            for r in _rows("SELECT username, title FROM telegram_channels")}


def due_channels():
    now = time.time()
    out = []
    for c in _rows("SELECT * FROM telegram_channels WHERE enabled = 1 ORDER BY COALESCE(last_checked, 0)"):
        wait = min(c["interval_hours"] * 2 ** min(c["consecutive_errors"] + c["unavailable_count"], 4), 48) * 3600
        if c["due_now"] or not c["last_checked"] or now - c["last_checked"] >= wait:
            out.append(c)
    return out


def mark_all_due():
    with connect() as conn:
        conn.execute("UPDATE telegram_channels SET due_now = 1 WHERE enabled = 1")


def mark_due(channel_id):
    _update(channel_id, due_now=1)


def set_enabled(channel_id, enabled: bool):
    _update(channel_id, enabled=1 if enabled else 0)


def set_tags(channel_id, tags: str):
    _update(channel_id, tags=normalize_tags(tags))


def set_role(channel_id, role: str):
    if role in ROLES:
        _update(channel_id, role=role)


def delete_channel(channel_id):
    with connect() as conn:
        conn.execute("DELETE FROM telegram_channels WHERE id = ?", (channel_id,))


def add_channel(text: str, role: str = "targets", tags: str = ""):
    """Validate with one preview fetch, then add. Returns (username, message); raises ValueError."""
    username = parse_username(text)
    role = role if role in ROLES else "targets"
    with connect() as conn:
        if conn.execute("SELECT 1 FROM telegram_channels WHERE username = ?", (username,)).fetchone():
            raise ValueError(f"@{username} is already in the list")
    try:
        page = fetch_page(username)
    except Exception as exc:
        raise ValueError(f"could not reach t.me: {net.redact(exc)}") from None
    if page is None:
        raise ValueError(f"@{username} has no public preview (it doesn't exist, is private, or turned the preview off)")
    with connect() as conn:
        conn.execute(
            """INSERT INTO telegram_channels (username, title, description, subscribers, role, tags, added_at,
                                              preview_status, due_now)
               VALUES (?, ?, ?, ?, ?, ?, ?, 'ok', 1)""",
            (username, page.title or None, page.description or None, page.subscribers, role, normalize_tags(tags), time.time()))
        conn.execute("UPDATE telegram_suggestions SET status = 'added' WHERE username = ?", (username,))
    newest = page.posts[-1].date.strftime("%Y-%m-%d") if page.posts and page.posts[-1].date else "unknown"
    return username, (f"Added @{username}{f' ({page.title})' if page.title else ''}: newest post {newest}; "
                      f"history from the last {BACKFILL_DAYS} days is being collected.")


# ======================= COLLECTION =======================
def check_channel(ch: dict, ctx) -> dict:
    stats = {"new": 0, "iocs": 0, "pages": 0, "unavailable": False, "gap": False, "skipped_empty": 0}
    username = ch["username"]
    page = fetch_page(username)
    stats["pages"] = 1
    if page is None:
        stats["unavailable"] = True
        _update(ch["id"], last_checked=time.time(), preview_status="unavailable",
                unavailable_count=ch["unavailable_count"] + 1, due_now=0, consecutive_errors=0, last_error=None)
        return stats

    first = ch["last_message_id"] is None
    floor = ch["last_message_id"] or 0
    cutoff = time.time() - BACKFILL_DAYS * 86400
    max_pages = MAX_PAGES_FIRST_CHECK if first else MAX_PAGES_PER_CHECK
    collected = {p.id: p for p in page.posts if p.id > floor}
    current = page
    while current.posts:
        oldest = current.posts[0]
        if first:
            more = oldest.date is not None and oldest.date.timestamp() >= cutoff
        else:
            more = oldest.id > floor + 1
        if not more:
            break
        if stats["pages"] >= max_pages or not ctx.time_left():
            stats["gap"] = not first
            break
        current = fetch_page(username, before=oldest.id)
        stats["pages"] += 1
        if current is None:
            break
        for p in current.posts:
            if p.id > floor:
                collected.setdefault(p.id, p)
    posts = sorted(collected.values(), key=lambda p: p.id)
    if first:
        recent = [p for p in posts if p.date is None or p.date.timestamp() >= cutoff]
        posts = recent or posts[-10:]   # a quiet channel still gets its last few posts
    if stats["gap"]:
        ctx.note(f"@{username}: more than {max_pages} pages of new posts; older ones in the gap were skipped")

    for p in posts:
        n = _store_post(ctx, ch, page, p)
        if n is None:
            stats["skipped_empty"] += 1
        else:
            stats["new"] += 1
            stats["iocs"] += n
    newest = page.posts[-1] if page.posts else None
    now = time.time()
    with connect() as conn:
        conn.execute(
            """UPDATE telegram_channels SET title = COALESCE(?, title), description = COALESCE(?, description),
                   subscribers = COALESCE(?, subscribers), last_checked = ?, last_success = ?, preview_status = 'ok',
                   unavailable_count = 0, consecutive_errors = 0, last_error = NULL, due_now = 0,
                   last_message_id = MAX(COALESCE(last_message_id, 0), ?),
                   last_post_at = COALESCE(?, last_post_at),
                   posts_total = posts_total + ?, iocs_total = iocs_total + ?,
                   last_new_at = CASE WHEN ? > 0 THEN ? ELSE last_new_at END
               WHERE id = ?""",
            (page.title or None, page.description or None, page.subscribers, now, now,
             newest.id if newest else 0,
             newest.date.isoformat() if newest and newest.date else None,
             stats["new"], stats["iocs"], stats["new"], now, ch["id"]))
    return stats


def _store_post(ctx, ch, page: ChannelPage, p: Post) -> Optional[int]:
    """Store one post; returns its indicator count, or None if it had no text (media-only)."""
    if not p.text.strip() and not p.links:
        return None
    username = ch["username"]
    source = f"telegram:{username.lower()}"
    url = f"https://t.me/{username}/{p.id}"
    extra_links = [l for l in p.links if l.rstrip("/") not in p.text]   # hrefs not already visible in the text
    body = p.text + (("\n\nLinks:\n" + "\n".join(extra_links)) if extra_links else "")
    language = detect_language(p.text)
    result = extract_iocs(body)
    kept = result.kept
    lookup = [i for i in kept if i.lookupable or i.type == "cve"]
    first_line = next((ln for ln in p.text.split("\n") if ln.strip()), "") or (p.links[0] if p.links else "(media)")
    doc_id = ctx.save_document(
        source, str(p.id), url=url, title=first_line[:140], content=body[:100_000],
        author=page.title or f"@{username}", language=language,
        published_at=p.date.strftime("%Y-%m-%dT%H:%M:%SZ") if p.date else None,
        extra={"iocs": result.counts(), "ioc_total": len(lookup), "views": p.views, "role": ch["role"],
               "forwarded_from": p.forwarded_from, "forwarded_name": p.forwarded_name, "media": p.has_media,
               "full_text": True, "listed": 0},
    )
    if doc_id is None:
        return 0
    observed = p.date.strftime("%Y-%m-%d") if p.date else None
    snippet = re.sub(r"\s+", " ", p.text).strip()[:160]
    sightings = []
    for i in lookup[:MAX_SIGHTINGS_PER_POST]:
        if ch["role"] == "targets" and i.type in ("ip", "domain", "url") and classify_indicator(p.text, i) == CLAIMED_TARGET:
            kind = CLAIMED_TARGET
            context = f"Claimed as a target by @{username}: {snippet}"
        else:
            kind = REPORT if (i.defanged_in_source or i.type in ("hash", "cve")) else MENTION
            context = f"@{username}: {snippet}"
        sightings.append(Sighting(source=source, kind=kind, context=context[:300], source_ref=url,
                                  observed_at=observed, ioc_type=i.type, ioc_value=i.value))
    record_sightings(sightings)
    refs = [(i.value, None) for i in kept if i.type == "telegram" and i.subtype == "channel"]
    if p.forwarded_from:
        refs.append((p.forwarded_from, p.forwarded_name))
    record_suggestions(refs, f"@{username}")
    return len(lookup)


def mark_error(ch, message: str):
    _update(ch["id"], last_checked=time.time(), consecutive_errors=ch["consecutive_errors"] + 1,
            last_error=message[:300], due_now=0)


# ======================= SUGGESTIONS =======================
def record_suggestions(refs, seen_in: str):
    """refs: [(username, title or None)] referenced by a post/article. Watched channels are skipped."""
    names = {}
    for name, title in refs:
        name = (name or "").strip().lstrip("@")
        if (not USERNAME_RE.match(name) or name.lower() in NOT_CHANNELS or name.lower().endswith("bot")
                or f"@{name.lower()}" == seen_in.lower()):
            continue
        names.setdefault(name.lower(), title)
    if not names:
        return
    now = time.time()
    with connect() as conn:
        watched = {r[0].lower() for r in conn.execute("SELECT username FROM telegram_channels")}
        for name, title in names.items():
            if name in watched:
                continue
            row = conn.execute("SELECT seen_in FROM telegram_suggestions WHERE username = ?", (name,)).fetchone()
            seen = json.loads(row[0]) if row and row[0] else []
            seen = [seen_in] + [s for s in seen if s != seen_in]
            conn.execute(
                """INSERT INTO telegram_suggestions (username, title, hits, seen_in, first_seen, last_seen)
                   VALUES (?, ?, 1, ?, ?, ?)
                   ON CONFLICT(username) DO UPDATE SET hits = hits + 1, seen_in = excluded.seen_in,
                       last_seen = excluded.last_seen, title = COALESCE(excluded.title, telegram_suggestions.title)""",
                (name, title, json.dumps(seen[:8]), now, now))


def list_suggestions(limit: int = 15):
    rows = _rows("""SELECT * FROM telegram_suggestions WHERE status = 'new'
                    ORDER BY hits DESC, last_seen DESC LIMIT ?""", (limit,))
    listings = directory_status(r["username"] for r in rows)
    for r in rows:
        r["seen_in_list"] = json.loads(r["seen_in"] or "[]")
        r["listing"] = listings.get(r["username"].lower())
    return rows


def suggestion_count() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM telegram_suggestions WHERE status = 'new'").fetchone()[0]


def dismiss_suggestion(username: str):
    with connect() as conn:
        conn.execute("UPDATE telegram_suggestions SET status = 'dismissed' WHERE username = ?", (username,))


# ======================= deepdarkCTI DIRECTORY =======================
_ROW_RE = re.compile(r"^\|\s*https?://t\.me/([A-Za-z][A-Za-z0-9_]{3,31})/?\s*\|\s*([^|]*)\|\s*([^|]*)\|\s*([^|]*)\|", re.M)


def sync_directory() -> dict:
    resp = net.get("deepdarkcti", DIRECTORY_URL, timeout=60)
    if resp.status_code != 200:
        raise RuntimeError(f"deepdarkCTI download failed (HTTP {resp.status_code})")
    rows = {}
    for m in _ROW_RE.finditer(resp.text):
        rows[m.group(1).lower()] = (m.group(1), m.group(2).strip().upper()[:20], m.group(3).strip()[:120],
                                    m.group(4).strip()[:120])
    if len(rows) < 50:
        raise RuntimeError("deepdarkCTI list looks truncated or changed format; previous copy kept")
    now = time.time()
    with connect() as conn:
        conn.execute("DELETE FROM telegram_directory")
        conn.executemany("INSERT INTO telegram_directory (username, status, name, attack_type, synced_at) VALUES (?, ?, ?, ?, ?)",
                         [(*r, now) for r in rows.values()])
        watched = [r[0] for r in conn.execute("SELECT username FROM telegram_channels WHERE enabled = 1")]
    listing = directory_status(watched)
    offline = [u for u in watched if (listing.get(u.lower()) or {}).get("status") in ("OFFLINE", "EXPIRED")]
    online = sum(1 for r in rows.values() if r[1] == "ONLINE")
    return {"total": len(rows), "online": online, "offline_watched": offline}


def directory_size() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM telegram_directory").fetchone()[0]
