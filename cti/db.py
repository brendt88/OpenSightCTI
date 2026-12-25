"""SQLite persistence: report cache, VT quota log, and the observables/sightings/relationships store."""
import html
import json
import re
import time
import sqlite3
from datetime import datetime, timezone

from .config import DB_PATH, CACHE_TTL_SECONDS, PARTIAL_TTL_SECONDS

SCHEMA = """
CREATE TABLE IF NOT EXISTS ioc_cache (
    ioc_key TEXT PRIMARY KEY,
    report_json TEXT NOT NULL,
    cached_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS api_usage_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    utc_date TEXT NOT NULL,
    ioc_key TEXT NOT NULL,
    timestamp REAL NOT NULL
);

-- Every indicator the platform has ever encountered, from any source.
CREATE TABLE IF NOT EXISTS observables (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    type TEXT NOT NULL,              -- ip | domain | url | hash (later: cve, telegram_channel, ...)
    value TEXT NOT NULL,
    first_seen REAL NOT NULL,        -- when THIS platform first encountered it
    last_seen REAL NOT NULL,
    UNIQUE(type, value)
);

-- "Source X said something about observable Y."
CREATE TABLE IF NOT EXISTS sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    observable_id INTEGER NOT NULL REFERENCES observables(id) ON DELETE CASCADE,
    source TEXT NOT NULL,            -- virustotal | otx | shodan | telegram:@chan | rss:talos ...
    source_ref TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,              -- assessment | report | mention
    verdict TEXT,
    context TEXT,
    observed_at TEXT,                -- when the source saw it (ISO date), if known
    recorded_at REAL NOT NULL,       -- when we captured it
    UNIQUE(observable_id, source, source_ref)
);
CREATE INDEX IF NOT EXISTS idx_sightings_obs ON sightings(observable_id);

-- "Observable A <rel_type> observable B, according to source X."
CREATE TABLE IF NOT EXISTS relationships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    src_id INTEGER NOT NULL REFERENCES observables(id) ON DELETE CASCADE,
    dst_id INTEGER NOT NULL REFERENCES observables(id) ON DELETE CASCADE,
    rel_type TEXT NOT NULL,
    source TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    UNIQUE(src_id, dst_id, rel_type, source)
);
CREATE INDEX IF NOT EXISTS idx_rel_src ON relationships(src_id);
CREATE INDEX IF NOT EXISTS idx_rel_dst ON relationships(dst_id);

-- CISA Known Exploited Vulnerabilities catalog (refreshed daily, see cti/vulns.py)
CREATE TABLE IF NOT EXISTS kev_catalog (
    cve_id TEXT PRIMARY KEY,
    vendor TEXT,
    product TEXT,
    name TEXT,
    date_added TEXT,
    ransomware_use TEXT,          -- "Known" / "Unknown"
    due_date TEXT
);

-- FIRST EPSS exploit-probability scores, cached per CVE
CREATE TABLE IF NOT EXISTS epss_scores (
    cve_id TEXT PRIMARY KEY,
    epss REAL,                    -- probability of exploitation in next 30 days (NULL = not scored)
    percentile REAL,
    score_date TEXT,
    fetched_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);

-- ===== COLLECTION FRAMEWORK (cti/collectors, cti/scheduler.py) =====
CREATE TABLE IF NOT EXISTS collector_state (
    name TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT,                  -- ok | error | running | interrupted | skipped
    message TEXT,
    last_started REAL,
    last_finished REAL,
    last_success REAL,
    items_last_run INTEGER NOT NULL DEFAULT 0,
    items_total INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS collector_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    started REAL NOT NULL,
    finished REAL,
    status TEXT,
    items INTEGER NOT NULL DEFAULT 0,
    message TEXT
);
CREATE INDEX IF NOT EXISTS idx_collector_runs_started ON collector_runs(started);

-- Where each collector got to (e.g. last Telegram message id per channel), so catch-up resumes there
CREATE TABLE IF NOT EXISTS collector_checkpoints (
    name TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT,
    updated REAL NOT NULL,
    PRIMARY KEY (name, key)
);

-- Raw collected content (RSS articles, Telegram posts, ...). Text only, never media/files.
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    collector TEXT NOT NULL,
    source TEXT NOT NULL,         -- e.g. rss:talos, telegram:@channel
    external_id TEXT NOT NULL,    -- unique within source (message id, article guid)
    url TEXT,
    title TEXT,
    author TEXT,
    content TEXT,
    language TEXT,
    published_at TEXT,            -- ISO timestamp from the source
    fetched_at REAL NOT NULL,
    extra_json TEXT,
    UNIQUE(source, external_id)
);
CREATE INDEX IF NOT EXISTS idx_documents_source ON documents(source);
CREATE INDEX IF NOT EXISTS idx_documents_fetched ON documents(fetched_at);

-- ===== LOCAL BLOCKLIST FEEDS (cti/feeds.py): bulk-downloaded, matched with zero API calls =====
CREATE TABLE IF NOT EXISTS feed_indicators (
    feed TEXT NOT NULL,
    type TEXT NOT NULL,           -- ip | domain | url | hash
    value TEXT NOT NULL,
    host TEXT,                    -- for URLs: hostname, so domain/IP lookups find URLs hosted on them
    threat TEXT,
    malware TEXT,
    tags TEXT,
    first_seen TEXT,
    reference TEXT,
    updated REAL NOT NULL,
    PRIMARY KEY (feed, type, value)
);
CREATE INDEX IF NOT EXISTS idx_feed_value ON feed_indicators(value);
CREATE INDEX IF NOT EXISTS idx_feed_host ON feed_indicators(host);

CREATE TABLE IF NOT EXISTS feed_netblocks (
    feed TEXT NOT NULL,
    cidr TEXT NOT NULL,
    start_int INTEGER NOT NULL,
    end_int INTEGER NOT NULL,
    info TEXT,
    updated REAL NOT NULL,
    PRIMARY KEY (feed, cidr)
);
CREATE INDEX IF NOT EXISTS idx_netblocks_range ON feed_netblocks(start_int, end_int);

-- ===== NOISE / CONTEXT (cti/noise.py): who runs an IP, how popular a domain is, how old it is =====
CREATE TABLE IF NOT EXISTS noise_ranges (
    source TEXT NOT NULL,       -- download it came from (aws, google, m365, cloudflare...)
    provider TEXT NOT NULL,     -- display name
    service TEXT NOT NULL,      -- EC2 servers, Google services, Microsoft 365 Exchange...
    category TEXT NOT NULL,     -- service | cdn | cloud | vpn | hosting
    cidr TEXT NOT NULL,
    version INTEGER NOT NULL,   -- 4 or 6
    start TEXT NOT NULL,        -- first / last address as decimal text (IPv6 is too big for INTEGER)
    end TEXT NOT NULL,
    PRIMARY KEY (source, service, cidr)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS popular_domains (
    domain TEXT PRIMARY KEY,
    rank INTEGER NOT NULL
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS domain_info (
    domain TEXT PRIMARY KEY,    -- registrable domain
    created TEXT,               -- registration date from RDAP (YYYY-MM-DD)
    registrar TEXT,
    checked REAL NOT NULL,
    error TEXT
) WITHOUT ROWID;

-- ===== EXPLOIT INTELLIGENCE (cti/exploits.py): public exploits per CVE, bulk-downloaded =====
CREATE TABLE IF NOT EXISTS cve_exploits (
    cve_id TEXT NOT NULL,
    source TEXT NOT NULL,         -- metasploit | exploitdb | github_poc | nuclei
    ref TEXT NOT NULL,            -- module path / EDB id / owner/repo / template path (the link is built from it)
    title TEXT,
    published TEXT,
    detail TEXT,                  -- rank / verified / severity
    PRIMARY KEY (cve_id, source, ref)
) WITHOUT ROWID;                  -- clustered by CVE: lookups need no extra index, and nothing is stored twice

-- CVE descriptions and CVSS: offline from the exploit datasets, or from NVD when a CVE page is opened
CREATE TABLE IF NOT EXISTS cve_info (
    cve_id TEXT PRIMARY KEY,
    description TEXT,
    description_source TEXT,      -- NVD | PoC-in-GitHub | Nuclei
    cvss REAL,
    severity TEXT,
    cvss_vector TEXT,
    cwe TEXT,
    published TEXT,
    nvd_fetched_at REAL,
    fetched_at REAL NOT NULL
);

-- CVEs typed into Quick Lookup, for the recent lookups list
CREATE TABLE IF NOT EXISTS cve_lookups (
    cve_id TEXT PRIMARY KEY,
    looked_up_at REAL NOT NULL
);

-- ===== MANAGED SOURCES: GitHub IOC repositories (cti/github.py) =====
CREATE TABLE IF NOT EXISTS github_repos (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL UNIQUE,    -- owner/name; documents/sightings use source "github:<owner/name>"
    label TEXT NOT NULL,
    path_filter TEXT NOT NULL DEFAULT '',  -- only files under this folder (e.g. IOCs/)
    tags TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_hours REAL NOT NULL DEFAULT 6,
    is_default INTEGER NOT NULL DEFAULT 0,
    added_at REAL NOT NULL,
    last_checked REAL,
    last_success REAL,
    last_new_at REAL,
    last_sha TEXT,                -- newest commit processed
    last_commit_at TEXT,
    etag TEXT,                    -- conditional request: an unchanged repo costs no API quota
    due_now INTEGER NOT NULL DEFAULT 0,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    files_total INTEGER NOT NULL DEFAULT 0,
    iocs_total INTEGER NOT NULL DEFAULT 0
);

-- ===== MANAGED SOURCES: Telegram public channels (cti/telegram.py), read via the keyless t.me/s/ web preview =====
CREATE TABLE IF NOT EXISTS telegram_channels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,  -- documents/sightings use source "telegram:<username>"
    title TEXT,
    description TEXT,
    subscribers TEXT,             -- as Telegram shows it ("1.8K")
    role TEXT NOT NULL DEFAULT 'targets',  -- targets: indicators are VICTIMS (hacktivists, leak sites); indicators: threat intel
    tags TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_hours REAL NOT NULL DEFAULT 2,
    is_default INTEGER NOT NULL DEFAULT 0,
    added_at REAL NOT NULL,
    last_checked REAL,
    last_success REAL,
    last_new_at REAL,
    last_post_at TEXT,            -- date of the newest post seen
    last_message_id INTEGER,      -- checkpoint: newest post processed
    preview_status TEXT,          -- ok | unavailable (deleted, renamed, private, or preview disabled)
    unavailable_count INTEGER NOT NULL DEFAULT 0,
    due_now INTEGER NOT NULL DEFAULT 0,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    posts_total INTEGER NOT NULL DEFAULT 0,
    iocs_total INTEGER NOT NULL DEFAULT 0
);

-- Channels seen in forwards / t.me links of collected posts and articles: suggested, never auto-added
CREATE TABLE IF NOT EXISTS telegram_suggestions (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    title TEXT,
    hits INTEGER NOT NULL DEFAULT 0,
    seen_in TEXT,                 -- JSON list of sources that referenced it (most recent first, capped)
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    status TEXT NOT NULL DEFAULT 'new'  -- new | dismissed | added
);

-- deepdarkCTI's community-maintained list of threat-actor Telegram channels (synced daily)
CREATE TABLE IF NOT EXISTS telegram_directory (
    username TEXT PRIMARY KEY COLLATE NOCASE,
    status TEXT,                  -- ONLINE | OFFLINE | EXPIRED | VALID ...
    name TEXT,
    attack_type TEXT,
    synced_at REAL NOT NULL
);

-- ===== MANAGED SOURCES: Bluesky accounts and saved searches (cti/bluesky.py) =====
CREATE TABLE IF NOT EXISTS bluesky_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,           -- account (public feed, keyless) | search (needs the app password)
    value TEXT NOT NULL COLLATE NOCASE,  -- handle, or the search query
    label TEXT,
    did TEXT,
    role TEXT NOT NULL DEFAULT 'indicators',
    tags TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_hours REAL NOT NULL DEFAULT 2,
    is_default INTEGER NOT NULL DEFAULT 0,
    added_at REAL NOT NULL,
    last_checked REAL,
    last_success REAL,
    last_new_at REAL,
    last_seen_at TEXT,            -- checkpoint: newest post time processed (ISO)
    status TEXT,                  -- ok | not_found | needs_login
    due_now INTEGER NOT NULL DEFAULT 0,
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    posts_total INTEGER NOT NULL DEFAULT 0,
    iocs_total INTEGER NOT NULL DEFAULT 0,
    UNIQUE(kind, value)
);

-- ===== MANAGED SOURCES: RSS/Atom feeds (cti/rss.py), added/paused/removed from the Sources page =====
CREATE TABLE IF NOT EXISTS rss_feeds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,    -- documents/sightings use source "rss:<slug>"
    label TEXT NOT NULL,
    url TEXT NOT NULL UNIQUE,
    site_url TEXT,
    tags TEXT NOT NULL DEFAULT '',  -- comma-separated: research, news, government ...
    enabled INTEGER NOT NULL DEFAULT 1,
    full_text INTEGER NOT NULL DEFAULT 1,  -- fetch the article page when the feed only has a summary
    interval_hours REAL NOT NULL DEFAULT 2,
    language TEXT,
    is_default INTEGER NOT NULL DEFAULT 0,
    added_at REAL NOT NULL,
    last_checked REAL,
    last_success REAL,
    last_new_at REAL,             -- when a new article last appeared (for "gone quiet" flags)
    due_now INTEGER NOT NULL DEFAULT 0,  -- check at the next run (manual "check now", or unfinished backlog)
    consecutive_errors INTEGER NOT NULL DEFAULT 0,
    last_error TEXT,
    etag TEXT,
    last_modified TEXT,
    items_total INTEGER NOT NULL DEFAULT 0,
    iocs_total INTEGER NOT NULL DEFAULT 0
);

-- Outbound request counter per upstream source per UTC day (enforces daily caps in cti/net.py)
CREATE TABLE IF NOT EXISTS source_usage (
    source TEXT NOT NULL,
    utc_date TEXT NOT NULL,
    count INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source, utc_date)
);
"""

FLAGGED_VERDICTS = ("MALICIOUS", "SUSPICIOUS")


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("PRAGMA foreign_keys = ON")
    from .publishers import publisher
    conn.create_function("publisher", 1, publisher, deterministic=True)     # COUNT(DISTINCT publisher(s.source))
    return conn


FTS_SCHEMA = """
CREATE VIRTUAL TABLE IF NOT EXISTS documents_fts USING fts5(
    title, content, content='documents', content_rowid='id'
);
CREATE TRIGGER IF NOT EXISTS documents_ai AFTER INSERT ON documents BEGIN
    INSERT INTO documents_fts(rowid, title, content) VALUES (new.id, new.title, new.content);
END;
CREATE TRIGGER IF NOT EXISTS documents_ad AFTER DELETE ON documents BEGIN
    INSERT INTO documents_fts(documents_fts, rowid, title, content) VALUES ('delete', old.id, old.title, old.content);
END;
"""

FTS_AVAILABLE = False


def unescape_entities(text: str) -> str:
    """&#x3f; -> ?  Only complete entities, so a plain & ("Q&A") is left alone."""
    return re.sub(r"&#?\w{1,31};", lambda m: html.unescape(m.group(0)), text or "")


def _fix_escaped_titles(conn):
    """One-off: titles collected from feeds that escape twice ("Devices&#x3f;"). cti/rss.py cleans new ones."""
    if conn.execute("SELECT 1 FROM meta WHERE key = 'titles_unescaped'").fetchone():
        return
    rows = conn.execute("SELECT id, source, title, content FROM documents WHERE title LIKE '%&%;%'").fetchall()
    for doc_id, source, title, content in rows:
        clean = unescape_entities(title)
        if clean == title:
            continue
        if FTS_AVAILABLE:   # the search index keeps no copy of the text, so it needs the old one to remove it
            conn.execute("INSERT INTO documents_fts(documents_fts, rowid, title, content) VALUES ('delete', ?, ?, ?)",
                         (doc_id, title, content))
            conn.execute("INSERT INTO documents_fts(rowid, title, content) VALUES (?, ?, ?)", (doc_id, clean, content))
        conn.execute("UPDATE documents SET title = ? WHERE id = ?", (clean, doc_id))
        conn.execute("UPDATE sightings SET context = REPLACE(context, ?, ?) WHERE source = ?", (title, clean, source))
    conn.execute("INSERT INTO meta (key, value) VALUES ('titles_unescaped', '1')")


def init_db():
    global FTS_AVAILABLE
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")  # lets background collectors write while the UI reads
        conn.executescript(SCHEMA)
        try:
            conn.executescript(FTS_SCHEMA)
            FTS_AVAILABLE = True
        except sqlite3.OperationalError as exc:  # SQLite built without FTS5: search falls back to LIKE
            print(f"[db] full-text search unavailable ({exc}); using basic search")
        _fix_escaped_titles(conn)
        # A run can't still be in progress at startup: the app was closed mid-run
        conn.execute(
            "UPDATE collector_state SET status = 'interrupted', message = 'App closed during run' WHERE status = 'running'"
        )


def _fmt_ts(ts):
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if ts else "N/A"


# --- OUTBOUND USAGE COUNTERS ---
def _utc_today():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def get_source_usage_today(source: str) -> int:
    with connect() as conn:
        row = conn.execute(
            "SELECT count FROM source_usage WHERE source = ? AND utc_date = ?", (source, _utc_today())
        ).fetchone()
        return row[0] if row else 0


def increment_source_usage(source: str):
    with connect() as conn:
        conn.execute(
            """INSERT INTO source_usage (source, utc_date, count) VALUES (?, ?, 1)
               ON CONFLICT(source, utc_date) DO UPDATE SET count = count + 1""",
            (source, _utc_today()),
        )


def get_all_source_usage_today() -> dict:
    with connect() as conn:
        return dict(conn.execute(
            "SELECT source, count FROM source_usage WHERE utc_date = ?", (_utc_today(),)
        ).fetchall())


# --- SIGHTINGS STORE: WRITE PATH ---
def upsert_observable(conn, ioc_type: str, value: str, now: float) -> int:
    conn.execute(
        """INSERT INTO observables (type, value, first_seen, last_seen) VALUES (?, ?, ?, ?)
           ON CONFLICT(type, value) DO UPDATE SET last_seen = excluded.last_seen""",
        (ioc_type, value, now, now),
    )
    return conn.execute(
        "SELECT id FROM observables WHERE type = ? AND value = ?", (ioc_type, value)
    ).fetchone()[0]


def _upsert_sighting(conn, obs_id: int, s, now: float):
    conn.execute(
        """INSERT INTO sightings
               (observable_id, source, source_ref, kind, verdict, context, observed_at, recorded_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(observable_id, source, source_ref) DO UPDATE SET
               kind = excluded.kind,
               verdict = excluded.verdict,
               context = excluded.context,
               observed_at = COALESCE(excluded.observed_at, sightings.observed_at),
               recorded_at = excluded.recorded_at""",
        (obs_id, s.source, s.source_ref or "", s.kind, s.verdict, s.context, s.observed_at, now),
    )


def record_sightings(sightings):
    """Persist sightings about many different observables (e.g. every IOC in one collected article).
    Each Sighting must carry its own ioc_type/ioc_value."""
    now = time.time()
    with connect() as conn:
        for s in sightings:
            obs_id = upsert_observable(conn, s.ioc_type, s.ioc_value, now)
            _upsert_sighting(conn, obs_id, s, now)


def record_intel(ioc_type: str, value: str, sightings, relationships):
    """Persist Sighting/Relationship records (cti.models) for one lookup, idempotently."""
    now = time.time()
    with connect() as conn:
        primary_id = upsert_observable(conn, ioc_type, value, now)
        for s in sightings:
            obs_id = upsert_observable(conn, s.ioc_type, s.ioc_value, now) if s.ioc_value else primary_id
            _upsert_sighting(conn, obs_id, s, now)
        for r in relationships:
            src_id = upsert_observable(conn, r.src_type, r.src_value, now)
            dst_id = upsert_observable(conn, r.dst_type, r.dst_value, now)
            if src_id == dst_id:
                continue
            conn.execute(
                """INSERT INTO relationships (src_id, dst_id, rel_type, source, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?)
                   ON CONFLICT(src_id, dst_id, rel_type, source) DO UPDATE SET last_seen = excluded.last_seen""",
                (src_id, dst_id, r.rel_type, r.source, now, now),
            )


def observable_count() -> int:
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM observables").fetchone()[0]


# --- SIGHTINGS STORE: READ PATH ---
def get_intel_profile(ioc_type: str, value: str):
    """Everything the platform knows about one observable: sightings + 1-hop related infrastructure."""
    from .publishers import KIND_SQL, distinct
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        obs = conn.execute(
            "SELECT * FROM observables WHERE type = ? AND value = ?", (ioc_type, value)
        ).fetchone()
        if not obs:
            return None

        sightings = [dict(r) for r in conn.execute(
            f"""SELECT source, source_ref, {KIND_SQL} AS kind, verdict, context, observed_at, recorded_at
               FROM sightings s WHERE observable_id = ?
               ORDER BY CASE s.kind WHEN 'assessment' THEN 0 ELSE 1 END,
                        COALESCE(observed_at, '') DESC, recorded_at DESC""",
            (obs["id"],),
        )]
        for s in sightings:
            s["recorded"] = _fmt_ts(s["recorded_at"])

        flagged_sql = (
            "(SELECT COUNT(*) FROM sightings s WHERE s.observable_id = o.id "
            f"AND s.verdict IN ({','.join('?' * len(FLAGGED_VERDICTS))}))"
        )
        related = [dict(r) for r in conn.execute(
            f"""SELECT r.rel_type, r.source, 'out' AS direction, o.type, o.value, {flagged_sql} AS flagged
                FROM relationships r JOIN observables o ON o.id = r.dst_id WHERE r.src_id = ?
                UNION ALL
                SELECT r.rel_type, r.source, 'in' AS direction, o.type, o.value, {flagged_sql} AS flagged
                FROM relationships r JOIN observables o ON o.id = r.src_id WHERE r.dst_id = ?
                ORDER BY flagged DESC, type, value""",
            (*FLAGGED_VERDICTS, obs["id"], *FLAGGED_VERDICTS, obs["id"]),
        )]
        for r in related:
            r["label"] = r["rel_type"].replace("_", " ")

        return {
            "first_seen": _fmt_ts(obs["first_seen"]),
            "last_seen": _fmt_ts(obs["last_seen"]),
            "sightings": sightings,
            "sources": distinct({s["source"] for s in sightings}),
            "flagged_sources": distinct({s["source"] for s in sightings if s["verdict"] in FLAGGED_VERDICTS}),
            "report_count": sum(1 for s in sightings if s["kind"] in ("report", "mention")),
            "related": related,
        }


def bulk_observable_status(pairs):
    """For many (type, value) pairs: what the platform already knows, without any API calls.
    Returns {(type, value): {"sightings", "flagged", "sources"}} for known observables only."""
    from .publishers import distinct
    wanted = {(t, v) for t, v in pairs}
    if not wanted:
        return {}
    values = sorted({v for _, v in wanted})
    out = {}
    with connect() as conn:
        for i in range(0, len(values), 500):
            chunk = values[i:i + 500]
            rows = conn.execute(
                f"""SELECT o.type, o.value, s.source, s.verdict
                    FROM observables o LEFT JOIN sightings s ON s.observable_id = o.id
                    WHERE o.value IN ({','.join('?' * len(chunk))})""",
                chunk,
            ).fetchall()
            for otype, value, source, verdict in rows:
                if (otype, value) not in wanted:
                    continue
                entry = out.setdefault((otype, value), {"sightings": 0, "flagged": set(), "sources": set()})
                if source:
                    entry["sightings"] += 1
                    entry["sources"].add(source)
                    if verdict in FLAGGED_VERDICTS:
                        entry["flagged"].add(source)
    for entry in out.values():
        entry["sources"] = distinct(entry["sources"])
        entry["flagged"] = len(distinct(entry["flagged"]))
    return out


# --- REPORT CACHE & VT QUOTA ---
def get_cached_report(ioc_key: str):
    """The saved lookup if it is under 24 h old. In offline mode older ones are returned too, marked "stale":
    nothing newer can be fetched, so they must be shown with their date rather than thrown away."""
    from .connectivity import is_offline
    now = time.time()
    with connect() as conn:
        row = conn.execute(
            "SELECT report_json, cached_at FROM ioc_cache WHERE ioc_key = ?",
            (ioc_key,)
        ).fetchone()
        if row:
            report_json, cached_at = row
            report = json.loads(report_json)
            stale = (now - cached_at) >= (PARTIAL_TTL_SECONDS if report.get("partial") else CACHE_TTL_SECONDS)
            if not stale or is_offline():
                report["from_cache"] = True
                report["stale"] = stale
                report["cached_time"] = datetime.fromtimestamp(cached_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                return report
            conn.execute("DELETE FROM ioc_cache WHERE ioc_key = ?", (ioc_key,))
    return None


def recent_lookups(limit: int = 8) -> list:
    """Newest saved lookups that can be reopened for free: the last 24 h, or all of them in offline mode.
    Indicators come with their "report", CVEs with "cve", "cvss" and "severity"."""
    from .connectivity import is_offline
    since = 0 if is_offline() else time.time() - CACHE_TTL_SECONDS
    with connect() as conn:
        rows = conn.execute(
            "SELECT report_json, cached_at FROM ioc_cache WHERE cached_at > ? ORDER BY cached_at DESC LIMIT ?",
            (since, limit)
        ).fetchall()
        cves = conn.execute(
            "SELECT l.cve_id, i.cvss, i.severity, l.looked_up_at FROM cve_lookups l "
            "LEFT JOIN cve_info i ON i.cve_id = l.cve_id "
            "WHERE l.looked_up_at > ? ORDER BY l.looked_up_at DESC LIMIT ?", (since, limit)
        ).fetchall()
    found = [{"report": json.loads(r[0]), "at": r[1]} for r in rows]
    found += [{"cve": c[0], "cvss": c[1], "severity": c[2], "at": c[3]} for c in cves]
    return sorted(found, key=lambda x: x["at"], reverse=True)[:limit]


def save_cve_lookup(cve: str):
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO cve_lookups (cve_id, looked_up_at) VALUES (?, ?)", (cve, time.time()))


def recent_kev(limit: int = 8) -> list:
    """CVEs most recently added to the saved CISA Known Exploited Vulnerabilities list."""
    with connect() as conn:
        rows = conn.execute(
            "SELECT cve_id, vendor, product, date_added, ransomware_use FROM kev_catalog "
            "ORDER BY date_added DESC, cve_id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [{"cve": r[0], "vendor": r[1] or "", "product": r[2] or "", "added": r[3], "ransomware": r[4] == "Known"} for r in rows]


def save_cached_report(ioc_key: str, report: dict, log_vt_usage: bool = True):
    now = time.time()
    utc_today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with connect() as conn:
        existing = conn.execute("SELECT cached_at FROM ioc_cache WHERE ioc_key = ?", (ioc_key,)).fetchone()
        stored_at = existing[0] if existing else now

        conn.execute(
            "INSERT OR REPLACE INTO ioc_cache (ioc_key, report_json, cached_at) VALUES (?, ?, ?)",
            (ioc_key, json.dumps({k: v for k, v in report.items() if k != "left_out"}), stored_at)
        )
        if log_vt_usage:
            conn.execute(
                "INSERT INTO api_usage_log (utc_date, ioc_key, timestamp) VALUES (?, ?, ?)",
                (utc_today, ioc_key, now)
            )


def get_daily_usage_count() -> int:
    utc_today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    with connect() as conn:
        row = conn.execute(
            "SELECT COUNT(*) FROM api_usage_log WHERE utc_date = ?",
            (utc_today,)
        ).fetchone()
        return row[0] if row else 0
