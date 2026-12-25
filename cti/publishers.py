"""Who is behind a source, so that one publisher is never counted as two that agree.

Cisco Talos has a blog, a GitHub repository and a Bluesky account; abuse.ch runs ThreatFox, URLhaus and MalwareBazaar, and
the app keeps local copies of them. Everything is still listed, but "3 sources" always means three different publishers.
"""
import re
import time
from urllib.parse import urlsplit

# A report from a Bluesky account that is not followed is only a mention: anybody can open an account and post anything.
# Decided when reading, so following or unfollowing an account also changes what it posted before.
FOLLOWED_SQL = "SELECT 'bluesky:' || lower(value) FROM bluesky_sources WHERE kind = 'account'"
KIND_SQL = f"(CASE WHEN s.kind = 'report' AND s.source LIKE 'bluesky:%' AND s.source NOT IN ({FOLLOWED_SQL}) THEN 'mention' ELSE s.kind END)"

# Same publisher under different names. Left: website, GitHub owner, Bluesky name, or the source's own name
SAME = {
    "talosintelligence.com": "talos", "cisco-talos": "talos",
    "paloaltonetworks.com": "paloalto", "paloaltonetworks": "paloalto",
    "welivesecurity.com": "eset", "esetresearch.bsky.social": "eset", "eset.com": "eset",
    "elastic.co": "elastic", "volexity.com": "volexity", "huntress.com": "huntress", "huntresslabs": "huntress",
    "zscaler.com": "zscaler", "threatlabz": "zscaler", "sekoia.io": "sekoia", "sekoia-io": "sekoia",
    "sophos.com": "sophos", "sophoslabs": "sophos", "withsecure.com": "withsecure", "withsecurelabs": "withsecure",
    "avast.io": "avast", "avast.com": "avast", "gendigital.com": "avast", "greynoise.io": "greynoise",
    "spamhaus_drop": "spamhaus", "alienvault otx": "otx", "alienvault": "otx", "urlscan.io": "urlscan", "feodo tracker": "abuse.ch", "feodo": "abuse.ch",
    **{name: "abuse.ch" for name in ("threatfox", "urlhaus", "malwarebazaar", "threatfox_export", "urlhaus_export", "bazaar_export")},
}
# Anybody can have a site here, so the site's name says nothing about who writes it
SHARED_SITES = {"medium.com", "substack.com", "wordpress.com", "blogspot.com", "ghost.io", "github.io", "feedburner.com", "bsky.social", "brid.gy", "tumblr.com",
                "netlify.app", "pages.dev", "vercel.app", "google.com", "youtube.com", "reddit.com"}

_feeds = {"at": 0.0, "sites": {}}


def _site(url_or_host: str) -> str:
    from .extract import registrable_domain
    host = (urlsplit(url_or_host).hostname or "") if "//" in url_or_host else url_or_host
    site = registrable_domain(host.lower().strip("."))
    return "" if site in SHARED_SITES else site


def _feed_site(slug: str) -> str:
    if time.time() - _feeds["at"] > 60:
        from .db import connect
        with connect() as conn:
            rows = conn.execute("SELECT slug, site_url, url FROM rss_feeds").fetchall()
        _feeds.update(at=time.time(), sites={s: _site(site or "") or _site(url or "") for s, site, url in rows})
    return _feeds["sites"].get(slug, "")


def publisher(source: str) -> str:
    """'github:Cisco-Talos/IOCs' and 'rss:talos' -> 'talos'. Also takes the names shown on screen ("URLhaus (local copy)")."""
    kind, colon, name = (source or "").lower().partition(":")
    if not colon:
        kind, name = "", re.sub(r"\s*\(local copy\)$", "", kind)
    elif kind == "github":
        name = name.split("/")[0]
    elif kind == "bluesky":
        name = name if name in SAME else _site(name) or source.lower()
    elif kind == "rss":
        name = _feed_site(name) or name
    elif kind != "feed":
        name = source.lower()
    return SAME.get(name, name)


def distinct(sources) -> list:
    """One source for each publisher, sorted."""
    out = {}
    for s in sorted(sources):
        out.setdefault(publisher(s), s)
    return sorted(out.values())
