"""RSS/Atom collection: managed feed list, parsing, article text extraction and IOC sightings.

Flow for each feed that is due (see collectors/rss.py for the scheduling side):
  1. Conditional GET of the feed (ETag / Last-Modified), so an unchanged feed costs one tiny request.
  2. New items only (deduplicated by guid), newest first, nothing older than ITEM_MAX_AGE_DAYS.
  3. If the feed only carries a summary and full_text is on, fetch the article page (per-host rate limit,
     size-capped, public addresses only) and keep its main text.
  4. Store the text as a document (full-text searchable in the Library) and run IOC extraction on it.
  5. Every lookup-able indicator becomes a sighting, so Quick Lookup can say "reported by Talos on <date>".
Feeds are never removed automatically: failing or silent feeds are flagged on the Sources page.
"""
import hashlib
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import List, Optional
from urllib.parse import urljoin, urlparse

from lxml import etree, html as lxml_html

from . import net
from .db import connect, record_sightings, unescape_entities
from .extract import extract_iocs, registrable_domain
from .feeds import match_many
from .models import Sighting, REPORT, MENTION

ITEM_MAX_AGE_DAYS = 30          # ignore older items (first run backfills this far)
FIRST_CHECK_MIN_ITEMS = 5       # ...but a feed's first check always takes its newest 5
FULL_TEXT_MIN_CHARS = 2500      # feed content shorter than this is treated as a summary
MAX_PAGE_FETCHES_PER_RUN = 40   # article pages per collector run; the rest wait for the next run
MAX_SIGHTINGS_PER_DOC = 2000
MAX_STORED_CHARS = 400_000
MAX_FEED_BYTES = 25_000_000     # some feeds embed every article in full (Elastic: 330 posts)
FAILING_AFTER_ERRORS = 3        # flag a feed as failing after this many consecutive errors
QUIET_AFTER_DAYS = 120          # flag a feed as quiet if no new article for this long

# Starter set, checked 2026-12-12: English, active, free, and the research ones publish IOCs.
# (slug, label, url, tags, full_text, interval_hours)
DEFAULT_FEEDS = [
    ("talos", "Cisco Talos", "https://blog.talosintelligence.com/rss/", "research,vendor", 1, 2),
    ("unit42", "Palo Alto Unit 42", "https://unit42.paloaltonetworks.com/feed/", "research,vendor", 1, 2),
    ("microsoft_ti", "Microsoft Threat Intelligence", "https://www.microsoft.com/en-us/security/blog/topic/threat-intelligence/feed/", "research,vendor", 1, 2),
    ("securelist", "Kaspersky Securelist", "https://securelist.com/feed/", "research,vendor", 1, 2),
    ("eset", "ESET WeLiveSecurity", "https://www.welivesecurity.com/en/rss/feed/", "research,vendor", 1, 3),
    ("sentinellabs", "SentinelLabs", "https://www.sentinelone.com/labs/feed/", "research,vendor", 1, 3),
    ("checkpoint", "Check Point Research", "https://research.checkpoint.com/feed/", "research,vendor", 1, 3),
    ("elastic", "Elastic Security Labs", "https://www.elastic.co/security-labs/rss/feed.xml", "research,vendor", 1, 3),
    ("volexity", "Volexity", "https://www.volexity.com/feed/", "research,vendor", 1, 4),
    ("huntress", "Huntress", "https://www.huntress.com/blog/rss.xml", "research,vendor", 1, 3),
    ("zscaler", "Zscaler ThreatLabz", "https://www.zscaler.com/blogs/feeds/security-research", "research,vendor", 1, 3),
    ("proofpoint", "Proofpoint Threat Insight", "https://www.proofpoint.com/us/threat-insight-blog.xml", "research,vendor", 1, 4),
    ("fortinet", "FortiGuard Labs", "https://feeds.fortinet.com/fortinet/blog/threat-research", "research,vendor", 1, 4),
    ("malwarebytes", "Malwarebytes Labs", "https://www.malwarebytes.com/blog/feed/index.xml", "research,vendor", 1, 3),
    ("anyrun", "ANY.RUN blog", "https://any.run/cybersecurity-blog/feed/", "research,sandbox", 1, 4),
    ("dfir_report", "The DFIR Report", "https://thedfirreport.com/feed/", "research,dfir", 1, 6),
    ("redcanary", "Red Canary", "https://redcanary.com/blog/feed/", "research,dfir", 1, 6),
    ("embee", "Embee Research", "https://embee-research.ghost.io/rss/", "research,independent", 1, 6),
    ("isc_sans", "SANS Internet Storm Center", "https://isc.sans.edu/rssfeed_full.xml", "research,community", 1, 2),
    ("rapid7", "Rapid7", "https://www.rapid7.com/blog/rss/", "vulnerabilities,vendor", 1, 4),
    ("cisa", "CISA advisories", "https://www.cisa.gov/cybersecurity-advisories/all.xml", "government,advisories", 1, 3),
    ("bleepingcomputer", "BleepingComputer", "https://www.bleepingcomputer.com/feed/", "news", 0, 1),
    ("thehackernews", "The Hacker News", "https://feeds.feedburner.com/TheHackersNews", "news", 0, 1),
    ("therecord", "The Record", "https://therecord.media/feed", "news", 0, 2),
    ("securityweek", "SecurityWeek", "https://www.securityweek.com/feed/", "news", 0, 2),
]

_XML_PARSER = etree.XMLParser(resolve_entities=False, no_network=True, recover=True, huge_tree=False)
_BLOCK_TAGS = {"p", "div", "br", "li", "ul", "ol", "tr", "table", "thead", "tbody", "h1", "h2", "h3", "h4", "h5",
               "h6", "pre", "blockquote", "section", "article", "figure", "figcaption", "dt", "dd", "hr", "main"}
_DROP_TAGS = ("script", "style", "noscript", "svg", "iframe", "template", "object", "embed", "canvas")
_PAGE_DROP_TAGS = _DROP_TAGS + ("nav", "aside", "footer", "button", "select", "header")  # not form: ASP.NET wraps whole pages in one
_MAIN_XPATH = ("//article | //main | //*[@itemprop='articleBody'] | //*[@role='main'] | "
               "//div[contains(@class,'entry-content') or contains(@class,'post-content') or "
               "contains(@class,'article-content') or contains(@class,'article-body') or "
               "contains(@class,'post-body') or contains(@class,'blog-content') or contains(@class,'single-content')]")


# ======================= FEED LIST (rss_feeds table) =======================
def ensure_seeded():
    """Insert the starter feeds once. Deleting a default later is respected (never re-added)."""
    with connect() as conn:
        if conn.execute("SELECT value FROM meta WHERE key = 'rss_seeded'").fetchone():
            return
        now = time.time()
        for slug, label, url, tags, full_text, hours in DEFAULT_FEEDS:
            conn.execute(
                """INSERT OR IGNORE INTO rss_feeds (slug, label, url, tags, full_text, interval_hours, is_default,
                                                    added_at, language)
                   VALUES (?, ?, ?, ?, ?, ?, 1, ?, 'en')""",
                (slug, label, url, tags, full_text, hours, now),
            )
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('rss_seeded', '1')")


def _rows(sql, params=()):
    with connect() as conn:
        conn.row_factory = lambda cur, row: {c[0]: row[i] for i, c in enumerate(cur.description)}
        return conn.execute(sql, params).fetchall()


def list_feeds():
    feeds = _rows("SELECT * FROM rss_feeds ORDER BY enabled DESC, label COLLATE NOCASE")
    for f in feeds:
        f["flags"] = feed_flags(f)
        f["tag_list"] = [t for t in (f["tags"] or "").split(",") if t]
    return feeds


def get_feed(feed_id: int):
    rows = _rows("SELECT * FROM rss_feeds WHERE id = ?", (feed_id,))
    return rows[0] if rows else None


def feed_labels() -> dict:
    """{"rss:<slug>": label} for display."""
    return {f"rss:{r['slug']}": r["label"] for r in _rows("SELECT slug, label FROM rss_feeds")}


def feed_flags(f: dict) -> List[dict]:
    """Health flags shown on the Sources page. Nothing is ever removed automatically."""
    flags = []
    now = time.time()
    if f["consecutive_errors"] >= FAILING_AFTER_ERRORS:
        flags.append({"level": "danger", "text": f"failing ({f['consecutive_errors']} checks in a row)",
                      "title": f.get("last_error") or ""})
    elif f["consecutive_errors"]:
        flags.append({"level": "warn", "text": "last check failed", "title": f.get("last_error") or ""})
    newest = f["last_new_at"]
    if f["last_success"] and (newest or f["added_at"]) < now - QUIET_AFTER_DAYS * 86400:
        flags.append({"level": "warn", "text": f"quiet: no new article in {QUIET_AFTER_DAYS}+ days",
                      "title": "The feed works but has not published anything new. It may have moved or been retired."})
    return flags


def due_feeds():
    """Enabled feeds whose interval has elapsed (failing feeds back off), oldest-checked first."""
    now = time.time()
    out = []
    for f in _rows("SELECT * FROM rss_feeds WHERE enabled = 1 ORDER BY COALESCE(last_checked, 0)"):
        backoff = 2 ** min(f["consecutive_errors"], 4)
        wait = min(f["interval_hours"] * backoff, 24) * 3600
        if f["due_now"] or not f["last_checked"] or now - f["last_checked"] >= wait:
            out.append(f)
    return out


def mark_all_due():
    with connect() as conn:
        conn.execute("UPDATE rss_feeds SET due_now = 1 WHERE enabled = 1")


def mark_due(feed_id: int):
    with connect() as conn:
        conn.execute("UPDATE rss_feeds SET due_now = 1 WHERE id = ?", (feed_id,))


def set_enabled(feed_id: int, enabled: bool):
    with connect() as conn:
        conn.execute("UPDATE rss_feeds SET enabled = ? WHERE id = ?", (1 if enabled else 0, feed_id))


def set_full_text(feed_id: int, on: bool):
    with connect() as conn:
        conn.execute("UPDATE rss_feeds SET full_text = ? WHERE id = ?", (1 if on else 0, feed_id))


def set_tags(feed_id: int, tags: str):
    with connect() as conn:
        conn.execute("UPDATE rss_feeds SET tags = ? WHERE id = ?", (normalize_tags(tags), feed_id))


def delete_feed(feed_id: int):
    """Removes the feed from the list. Articles already collected stay until the retention policy removes them,
    and the sightings they produced are kept."""
    with connect() as conn:
        conn.execute("DELETE FROM rss_feeds WHERE id = ?", (feed_id,))


def normalize_tags(tags: str) -> str:
    seen = []
    for t in re.split(r"[,\s]+", (tags or "").lower()):
        t = re.sub(r"[^a-z0-9_-]", "", t)[:24]
        if t and t not in seen:
            seen.append(t)
    return ",".join(seen[:8])


def _unique_slug(conn, label: str, host: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "_", (label or host).lower()).strip("_")[:32] or "feed"
    slug, n = base, 2
    while conn.execute("SELECT 1 FROM rss_feeds WHERE slug = ?", (slug,)).fetchone():
        slug, n = f"{base}_{n}", n + 1
    return slug


def add_feed(url: str, label: str = "", tags: str = "", full_text: bool = True):
    """Validate a user-supplied URL (feed or a site's homepage), then add it.
    Returns (feed_dict, message). Raises ValueError with a user-facing message on failure."""
    url = (url or "").strip()
    if "://" in url and not re.match(r"^https?://", url, re.I):
        raise ValueError("only http:// and https:// addresses are allowed")
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    try:
        resp = net.get_public(_limiter_key(url), url, max_bytes=MAX_FEED_BYTES)
    except net.UnsafeURL as exc:
        raise ValueError(str(exc)) from None
    except Exception as exc:
        raise ValueError(f"could not fetch it: {net.redact(exc)}") from None
    if resp.status_code != 200:
        raise ValueError(f"the site answered HTTP {resp.status_code}")
    parsed = parse_feed(resp.content)
    feed_url = resp.final_url
    if parsed is None:  # probably a web page: look for <link rel="alternate" type="application/rss+xml">
        discovered = discover_feed_url(resp.content, resp.final_url)
        if not discovered:
            raise ValueError("that page is not an RSS/Atom feed and does not advertise one")
        try:
            resp = net.get_public(_limiter_key(discovered), discovered, max_bytes=MAX_FEED_BYTES)
        except Exception as exc:
            raise ValueError(f"found feed {discovered} but could not fetch it: {net.redact(exc)}") from None
        parsed = parse_feed(resp.content) if resp.status_code == 200 else None
        if parsed is None:
            raise ValueError(f"found {discovered} but it is not a valid feed")
        feed_url = resp.final_url
    if not parsed.items:
        raise ValueError("the feed is valid but has no articles")
    with connect() as conn:
        if conn.execute("SELECT 1 FROM rss_feeds WHERE url = ?", (feed_url,)).fetchone():
            raise ValueError("that feed is already in the list")
        label = (label or parsed.title or urlparse(feed_url).hostname or "Feed").strip()[:80]
        slug = _unique_slug(conn, label, urlparse(feed_url).hostname or "")
        conn.execute(
            """INSERT INTO rss_feeds (slug, label, url, site_url, tags, full_text, interval_hours, language,
                                      added_at, due_now)
               VALUES (?, ?, ?, ?, ?, ?, 3, ?, ?, 1)""",
            (slug, label, feed_url, parsed.site_url, normalize_tags(tags), 1 if full_text else 0,
             parsed.language or "en", time.time()),
        )
    return slug, f"Added {label} ({len(parsed.items)} articles in the feed; first check queued)."


# ======================= PARSING =======================
@dataclass
class FeedItem:
    guid: str
    link: Optional[str]
    title: str
    author: Optional[str]
    published: Optional[datetime]
    content_html: str = ""


@dataclass
class ParsedFeed:
    title: str = ""
    site_url: Optional[str] = None
    language: Optional[str] = None
    items: List[FeedItem] = field(default_factory=list)


def _local(tag) -> str:
    return etree.QName(tag).localname.lower() if isinstance(tag, str) else ""


def _children(el, *names):
    return [c for c in el if _local(c.tag) in names]


def _text_of(el) -> str:
    """Text of an element; Atom type="xhtml" content is serialized markup rather than text."""
    if el is None:
        return ""
    if len(el) and not (el.text or "").strip():
        return "".join(etree.tostring(c, encoding="unicode") for c in el)
    return (el.text or "").strip()


def _first_text(el, *names) -> str:
    for c in _children(el, *names):
        t = _text_of(c)
        if t:
            return t
    return ""


def _parse_date(value: str) -> Optional[datetime]:
    value = (value or "").strip()
    if not value:
        return None
    try:
        dt = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError):
        try:
            dt = datetime.fromisoformat(value)
        except ValueError:
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _atom_link(el) -> Optional[str]:
    links = _children(el, "link")
    for l in links:
        if l.get("href") and l.get("rel", "alternate") == "alternate":
            return l.get("href").strip()
    for l in links:
        if (l.text or "").strip():
            return l.text.strip()
        if l.get("href"):
            return l.get("href").strip()
    return None


def parse_feed(data: bytes) -> Optional[ParsedFeed]:
    """Parse RSS 2.0 / RSS 1.0 (RDF) / Atom. Returns None if the bytes are not a feed."""
    try:
        root = etree.fromstring(data, _XML_PARSER)
    except (etree.XMLSyntaxError, ValueError):
        return None
    if root is None or _local(root.tag) not in ("rss", "feed", "rdf"):
        return None
    channel = next(iter(_children(root, "channel")), root)
    out = ParsedFeed(
        title=re.sub(r"\s+", " ", _strip_tags(_first_text(channel, "title")))[:120],
        site_url=_atom_link(channel),
        language=(_first_text(channel, "language") or root.get("{http://www.w3.org/XML/1998/namespace}lang") or "")[:2].lower() or None,
    )
    entries = _children(channel, "item", "entry") or _children(root, "item", "entry")
    for e in entries:
        link = _atom_link(e)
        raw_title = re.sub(r"\s+", " ", _strip_tags(_first_text(e, "title")))[:300]
        title = unescape_entities(raw_title)   # some feeds escape twice: "Devices&#x3f;"
        content = _first_text(e, "encoded", "content")   # content:encoded (RSS) / content (Atom)
        summary = _first_text(e, "description", "summary")
        if len(summary) > len(content):
            content = summary
        guid = _first_text(e, "guid", "id") or link or hashlib.sha1((raw_title + content[:200]).encode()).hexdigest()
        author = _first_text(e, "creator", "author")
        author_el = next(iter(_children(e, "author")), None)
        if author_el is not None and len(author_el):
            author = _first_text(author_el, "name") or author
        published = _parse_date(_first_text(e, "pubdate", "published", "date", "issued", "updated"))
        out.items.append(FeedItem(guid=guid[:500], link=link, title=title or "(untitled)",
                                  author=(author or None) and author[:120], published=published,
                                  content_html=content))
    return out


def discover_feed_url(page: bytes, base_url: str) -> Optional[str]:
    try:
        doc = lxml_html.fromstring(page)
    except (etree.ParserError, ValueError):
        return None
    for link in doc.xpath("//link[@rel='alternate'][@href]"):
        if (link.get("type") or "").lower() in ("application/rss+xml", "application/atom+xml", "application/rdf+xml"):
            return urljoin(base_url, link.get("href"))
    return None


# ======================= HTML -> TEXT =======================
def _strip_tags(s: str) -> str:
    return re.sub(r"<[^<>]+>", "", s or "")


def _element_text(root) -> str:
    """Readable text that keeps line structure (IOC tables and lists stay one-per-line)."""
    for el in list(root.iter(*_DROP_TAGS)):
        el.drop_tree()
    for el in root.iter():
        tag = _local(el.tag) if isinstance(el.tag, str) else ""
        if tag in ("td", "th"):
            el.tail = "\t" + (el.tail or "")
        elif tag in _BLOCK_TAGS:
            el.tail = "\n" + (el.tail or "")
            if tag != "br":
                el.text = "\n" + (el.text or "")
    text = root.text_content()
    text = text.replace("\xa0", " ").replace("​", "")
    lines = [re.sub(r"[ \t\r\f\v]+", " ", ln).strip() for ln in text.split("\n")]
    return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()


def html_to_text(markup: str) -> str:
    if not (markup or "").strip():
        return ""
    if "<" not in markup:
        return markup.strip()
    try:
        root = lxml_html.fragment_fromstring(markup, create_parent="div")
    except (etree.ParserError, ValueError):
        return _strip_tags(markup)
    return _element_text(root)


def page_main_text(page: bytes) -> str:
    """Main article text of a web page: the largest article/main/content container, without page furniture."""
    try:
        doc = lxml_html.fromstring(page)
    except (etree.ParserError, ValueError):
        return ""
    for el in list(doc.iter(*_PAGE_DROP_TAGS)):
        el.drop_tree()
    candidates = doc.xpath(_MAIN_XPATH)
    best = max(candidates, key=lambda c: len(c.text_content()), default=None)
    if best is None or len(best.text_content().strip()) < 800:
        body = doc.find("body")
        best = body if body is not None else doc
    return _element_text(best)


# ======================= COLLECTION =======================
def safe_link(link: Optional[str], base: str) -> Optional[str]:
    """Absolute http(s) link or None: feed content is third-party, so never keep javascript:/data: links."""
    if not link:
        return None
    link = urljoin(base, link.strip())
    return link if re.match(r"^https?://", link, re.I) and len(link) <= 2000 else None


def _limiter_key(url: str) -> str:
    return f"rss:{(urlparse(url).hostname or 'unknown').lower()}"


def _existing_guids(source: str, guids) -> set:
    guids = list(guids)
    found = set()
    with connect() as conn:
        for i in range(0, len(guids), 500):
            chunk = guids[i:i + 500]
            found.update(r[0] for r in conn.execute(
                f"SELECT external_id FROM documents WHERE source = ? AND external_id IN ({','.join('?' * len(chunk))})",
                (source, *chunk),
            ))
    return found


def _item_cutoff(retention_days: int) -> float:
    days = ITEM_MAX_AGE_DAYS if retention_days <= 0 else min(ITEM_MAX_AGE_DAYS, retention_days)
    return time.time() - days * 86400


def sighting_kind(item) -> str:
    """An indicator the author defanged, or a hash/IP, is almost always an IOC ('report').
    A plain domain or URL in prose is often just a reference, so it's recorded as a weaker 'mention'."""
    if item.defanged_in_source or item.type in ("hash", "ip", "cve"):
        return REPORT
    return MENTION


def check_feed(feed: dict, ctx, budget: dict, retention_days: int) -> dict:
    """Fetch one feed and store its new items. Returns counts; raises on fetch/parse failure."""
    source = f"rss:{feed['slug']}"
    headers = {}
    if feed["etag"]:
        headers["If-None-Match"] = feed["etag"]
    if feed["last_modified"]:
        headers["If-Modified-Since"] = feed["last_modified"]
    resp = net.get_public(_limiter_key(feed["url"]), feed["url"], headers=headers, max_bytes=MAX_FEED_BYTES)
    stats = {"new": 0, "iocs": 0, "pages": 0, "backlog": False, "not_modified": False}
    if resp.status_code == 304:
        stats["not_modified"] = True
        _finish_feed(feed, stats, None, None)
        return stats
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    parsed = parse_feed(resp.content)
    if parsed is None:
        raise RuntimeError("response is not an RSS/Atom feed (moved, blocked, or now an HTML page)")

    cutoff = _item_cutoff(retention_days)
    by_date = sorted(parsed.items, key=lambda i: i.published.timestamp() if i.published else 0, reverse=True)
    items = [i for i in by_date if not i.published or i.published.timestamp() >= cutoff]
    if feed["last_new_at"] is None:
        # First check (nothing stored from this feed yet): also take the newest few even if older, so slow-publishing blogs
        # (DFIR Report posts monthly) aren't empty until their next article.
        floor = time.time() - retention_days * 86400 if retention_days > 0 else 0
        items += [i for i in by_date[:FIRST_CHECK_MIN_ITEMS]
                  if i not in items and (not i.published or i.published.timestamp() >= floor)]
    seen = _existing_guids(source, (i.guid for i in items))
    site_domain = registrable_domain(urlparse(feed["site_url"] or feed["url"]).hostname or "")

    for item in items:
        if item.guid in seen:
            continue
        item.link = safe_link(item.link, feed["url"])
        if not ctx.time_left():
            stats["backlog"] = True
            break
        text = html_to_text(item.content_html)
        used_page = False
        if feed["full_text"] and item.link and len(text) < FULL_TEXT_MIN_CHARS:
            if budget["pages"] <= 0:
                stats["backlog"] = True   # leave it for the next run rather than store a summary
                break
            budget["pages"] -= 1
            stats["pages"] += 1
            try:
                page = net.get_public(_limiter_key(item.link), item.link, max_bytes=6_000_000)
                if page.status_code == 200:
                    page_text = page_main_text(page.content)
                    if len(page_text) > len(text):
                        text, used_page = page_text, True
                else:
                    ctx.note(f"{feed['label']}: article page HTTP {page.status_code}, kept the summary")
            except net.OfflineMode:   # switched off mid-run: take the full article next time, not the summary
                stats["backlog"] = True
                break
            except Exception as exc:  # article fetch failing shouldn't lose the item: keep the summary
                ctx.note(f"{feed['label']}: article page failed ({net.redact(exc)[:80]}), kept the summary")
        stats["iocs"] += store_item(ctx, feed, source, item, text, used_page, site_domain)
        stats["new"] += 1

    _finish_feed(feed, stats, None if stats["backlog"] else resp.headers.get("ETag"),
                 None if stats["backlog"] else resp.headers.get("Last-Modified"), parsed)
    return stats


def store_item(ctx, feed, source, item: FeedItem, text: str, used_page: bool, site_domain: str) -> int:
    """Save one article and record its indicators as sightings. Returns the number of indicators."""
    link_domain = registrable_domain(urlparse(item.link or "").hostname or "")
    result = extract_iocs(f"{item.title}\n\n{text}", ignore_domains=[d for d in (site_domain, link_domain) if d])
    kept = result.kept
    lookup = [i for i in kept if i.lookupable or i.type == "cve"]
    listed = match_many([(i.type, i.value) for i in lookup if i.lookupable])
    published_iso = item.published.strftime("%Y-%m-%dT%H:%M:%SZ") if item.published else None
    doc_id = ctx.save_document(
        source, item.guid, url=item.link, title=item.title, content=text[:MAX_STORED_CHARS],
        author=item.author, language=feed["language"] or "en", published_at=published_iso,
        extra={
            "iocs": result.counts(),
            "ioc_total": len(lookup),
            "listed": sum(1 for v in listed.values() if any(m["verdict"] == "MALICIOUS" for m in v)),
            "full_text": used_page,
            "telegram": [i.value for i in kept if i.type == "telegram"][:50],  # for channel suggestions later
        },
    )
    if doc_id is None:
        return 0
    from .telegram import record_suggestions  # local import: telegram imports helpers from this module
    record_suggestions([(i.value, None) for i in kept if i.type == "telegram" and i.subtype == "channel"], feed["label"])
    observed = published_iso[:10] if published_iso else None
    record_sightings([
        Sighting(source=source, kind=sighting_kind(i), context=f"{feed['label']}: {item.title}"[:300],
                 source_ref=item.link or item.guid, observed_at=observed, ioc_type=i.type, ioc_value=i.value)
        for i in lookup[:MAX_SIGHTINGS_PER_DOC]
    ])
    return len(lookup)


def _finish_feed(feed, stats, etag, last_modified, parsed: ParsedFeed = None):
    now = time.time()
    with connect() as conn:
        conn.execute(
            """UPDATE rss_feeds SET last_checked = ?, last_success = ?, consecutive_errors = 0, last_error = NULL,
                   due_now = ?, etag = COALESCE(?, etag), last_modified = COALESCE(?, last_modified),
                   items_total = items_total + ?, iocs_total = iocs_total + ?,
                   last_new_at = CASE WHEN ? > 0 THEN ? ELSE last_new_at END,
                   site_url = COALESCE(site_url, ?), language = COALESCE(language, ?)
               WHERE id = ?""",
            (now, now, 1 if stats["backlog"] else 0, etag if not stats["backlog"] else None,
             last_modified if not stats["backlog"] else None, stats["new"], stats["iocs"], stats["new"], now,
             parsed.site_url if parsed else None, parsed.language if parsed else None, feed["id"]),
        )
        if stats["backlog"]:  # unfinished: don't let a 304 hide the remaining items next time
            conn.execute("UPDATE rss_feeds SET etag = NULL, last_modified = NULL WHERE id = ?", (feed["id"],))


def mark_feed_error(feed, message: str):
    with connect() as conn:
        conn.execute(
            """UPDATE rss_feeds SET last_checked = ?, consecutive_errors = consecutive_errors + 1,
                   last_error = ?, due_now = 0 WHERE id = ?""",
            (time.time(), message[:300], feed["id"]),
        )
