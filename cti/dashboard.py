"""Dashboard: what is new in the sources the analyst follows. Reads collected data only, never goes online.

The layout (panels and their order, sources, topics, period) is one JSON value in the meta table.
"""
import json
import re
import sqlite3
import time
from datetime import datetime, timezone

from . import bluesky, db, github, library, rss, telegram
from .db import connect
from .extract import defang
from .feeds import describe as describe_feed_match, match_many
from .publishers import KIND_SQL

META_KEY = "dashboard"
PANELS = {   # key: (title, what it shows)
    "updates": ("Latest from your sources", "New articles, posts and files"),
    "cves": ("CVEs being discussed", "Named by the most sources"),
    "topics": ("Your topics", "New items that contain your words"),
    "shared": ("Indicators in several sources", "Reported by two or more of them"),
    "kev": ("Newest exploited CVEs", "Latest additions to CISA's list"),
    "health": ("Sources that need attention", "Failing or gone quiet"),
    "lookups": ("Recent lookups", "Your own, still saved"),
}
# Grid units. Width: 12 columns. Height: rows of 40 px. A panel that was never moved gets half the width and this height.
COLUMNS, MIN_W, MIN_H, MAX_H, MAX_Y = 12, 4, 4, 40, 400
HEIGHTS = {"updates": 22, "cves": 13, "topics": 6, "shared": 10, "kev": 10, "health": 6, "lookups": 10}
PERIODS = {1: "24 hours", 7: "7 days", 30: "30 days"}
DEFAULTS = {"panels": ["updates", "cves", "topics", "shared", "kev", "health"], "sources": [], "topics": [],
            "days": 7, "english": False, "layout": {}}
MAX_TOPICS = 8
FOUND = "bluesky:*found"     # posts found by saved searches: Bluesky authors who are not followed themselves
LISTS = ("shared", "cves", "kev", "topics")   # panels with a "See all" page
IOC_TYPES = ("ip", "domain", "url", "hash")
MAX_FOUND, MAX_SHOWN = 1000, 200
PER_SOURCE = 3               # so one busy account cannot fill the list


# --- SETTINGS ---
def source_choices() -> list:
    """[(kind, title, [(key, label), ...]), ...] of everything on the Sources page."""
    accounts = bluesky.list_sources()
    sky = [(f"bluesky:{a['value'].lower()}", a["label"] or f"@{a['value']}") for a in accounts if a["kind"] == "account"]
    if any(a["kind"] == "search" for a in accounts):
        sky.append((FOUND, "Posts found by your searches"))
    groups = [
        ("rss", "Blogs and news", [(f"rss:{f['slug']}", f["label"]) for f in rss.list_feeds()]),
        ("github", "GitHub", [(f"github:{r['repo']}", r["label"]) for r in github.list_repos()]),
        ("telegram", "Telegram", [(f"telegram:{c['username'].lower()}", c["title"] or f"@{c['username']}")
                                  for c in telegram.list_channels()]),
        ("bluesky", "Bluesky", sky),
    ]
    return [g for g in groups if g[2]]


def _clean(raw: dict, known: set) -> dict:
    """Only values this version understands: a source that was removed since simply drops out."""
    out = dict(DEFAULTS)
    if isinstance(raw.get("panels"), list):
        out["panels"] = [p for p in dict.fromkeys(map(str, raw["panels"])) if p in PANELS]
    if isinstance(raw.get("sources"), list):
        out["sources"] = [s for s in dict.fromkeys(map(str, raw["sources"])) if s in known]
    if isinstance(raw.get("topics"), list):
        topics = (re.sub(r'[\x00-\x1f"]+', " ", str(t)).strip()[:60] for t in raw["topics"])
        out["topics"] = list({t.lower(): t for t in topics if re.search(r"\w", t)}.values())[:MAX_TOPICS]
    if isinstance(raw.get("days"), int) and raw["days"] in PERIODS:
        out["days"] = raw["days"]
    out["english"] = raw.get("english") is True
    out["layout"] = _clean_layout(raw.get("layout"))
    return out


def _clean_layout(raw) -> dict:
    """{panel: [x, y, w, h]}, forced to fit the grid."""
    out = {}
    for p, box in (raw.items() if isinstance(raw, dict) else ()):
        if p in PANELS and isinstance(box, list) and len(box) == 4 and all(type(n) is int for n in box):
            w = min(max(box[2], MIN_W), COLUMNS)
            out[p] = [min(max(box[0], 0), COLUMNS - w), min(max(box[1], 0), MAX_Y), w, min(max(box[3], MIN_H), MAX_H)]
    return out


def arrange(cfg: dict) -> dict:
    """Final {panel: [x, y, w, h]}, top first: no overlaps, no empty rows. dashboard.js does the same while dragging."""
    placed = {}

    def hits(box):
        return any(box[0] < b[0] + b[2] and b[0] < box[0] + box[2] and box[1] < b[1] + b[3] and b[1] < box[1] + box[3]
                   for b in placed.values())

    saved = [(p, list(cfg["layout"][p])) for p in cfg["panels"] if p in cfg["layout"]]
    for p, box in sorted(saved, key=lambda item: (item[1][1], item[1][0])):
        while hits(box):
            box[1] += 1
        while box[1] and not hits([box[0], box[1] - 1, *box[2:]]):
            box[1] -= 1
        placed[p] = box
    for p in cfg["panels"]:         # new ones go under the shorter half
        if p not in placed:
            half = COLUMNS // 2
            bottom = {x: max((b[1] + b[3] for b in placed.values() if b[0] < x + half and x < b[0] + b[2]), default=0)
                      for x in (0, half)}
            x = min(bottom, key=bottom.get)
            placed[p] = [x, bottom[x], half, HEIGHTS[p]]
    return dict(sorted(placed.items(), key=lambda item: (item[1][1], item[1][0])))


def load(choices: list) -> dict:
    with connect() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (META_KEY,)).fetchone()
    try:
        raw = json.loads(row[0]) if row else {}
    except ValueError:
        raw = {}
    return _clean(raw if isinstance(raw, dict) else {}, {key for _, _, items in choices for key, _ in items})


def save(raw: dict, choices: list):
    """Changes only what is in `raw`: the Customise form does not know the layout, and dragging knows nothing else."""
    raw = {**load(choices), **raw}
    cfg = _clean(raw, {key for _, _, items in choices for key, _ in items})
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (META_KEY, json.dumps(cfg)))


def reset():
    with connect() as conn:
        conn.execute("DELETE FROM meta WHERE key = ?", (META_KEY,))


# --- QUERIES ---
def _source_filter(cfg: dict, column: str, choices: list):
    """SQL condition for the followed sources. Nothing chosen means every collected source."""
    chosen = [s for s in cfg["sources"] if s != FOUND]
    parts, params = [], []
    if chosen:
        parts.append(f"lower({column}) IN ({','.join('?' * len(chosen))})")
        params += [s.lower() for s in chosen]
    if FOUND in cfg["sources"]:
        followed = [key for _, _, items in choices for key, _ in items if key.startswith("bluesky:") and key != FOUND]
        parts.append(f"({column} LIKE 'bluesky:%' AND lower({column}) NOT IN ({','.join('?' * len(followed))}))")
        params += followed
    if not parts:
        return "(" + " OR ".join(f"{column} LIKE '{k}:%'" for k in ("rss", "github", "telegram", "bluesky")) + ")", []
    return "(" + " OR ".join(parts) + ")", params


def _timestamp(iso, fallback):
    """Sources sometimes publish with a date in the future: never later than now."""
    try:
        t = datetime.fromisoformat(iso)
        ts = (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).timestamp()
    except (TypeError, ValueError):
        ts = fallback
    return min(ts, time.time())


def _since(days: int) -> str:
    return datetime.fromtimestamp(time.time() - days * 86400, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")


_DOC_TIME = "COALESCE(d.published_at, strftime('%Y-%m-%dT%H:%M:%SZ', d.fetched_at, 'unixepoch'))"


def _documents(cfg, choices, limit, topic=None):
    """(rows newest first, total)"""
    cond, params = _source_filter(cfg, "d.source", choices)
    where = [cond, f"{_DOC_TIME} >= ?"]
    params = [*params, _since(cfg["days"])]
    if cfg["english"]:
        where.append("COALESCE(d.language, 'und') = 'en'")
    if topic and db.FTS_AVAILABLE:
        where.append("d.id IN (SELECT rowid FROM documents_fts WHERE documents_fts MATCH ?)")
        params.append(f'"{topic}"')
    elif topic:
        where.append("(d.title LIKE ? OR d.content LIKE ?)")
        params += [f"%{topic}%"] * 2
    clause = " AND ".join(where)
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        total = conn.execute(f"SELECT COUNT(*) FROM documents d WHERE {clause}", params).fetchone()[0]
        rows = [dict(r) for r in conn.execute(
            f"SELECT d.id, d.source, d.title, d.published_at, d.fetched_at, "
            f"COALESCE(json_extract(d.extra_json, '$.ioc_total'), 0) AS iocs, {'d.content' if topic else 'NULL'} AS content "
            f"FROM documents d WHERE {clause} ORDER BY {_DOC_TIME} DESC LIMIT ?", (*params, limit))]
    for r in rows:
        r["at"] = _timestamp(r["published_at"], r["fetched_at"])
        content = r.pop("content")
        if topic:   # show why it matched: the word may be part of an address, e.g. "lol" in snowgirl.zki.lol
            patterns = library.highlight_patterns(f'"{topic}"')
            r["title_parts"] = library.mark(r["title"] or "(untitled)", patterns)
            r["snippet"] = library.make_snippet(content, patterns)
    return rows, total


def _updates(cfg, choices):
    rows, total = _documents(cfg, choices, 200)
    seen, out = {}, []
    for r in rows:
        seen[r["source"]] = seen.get(r["source"], 0) + 1
        if seen[r["source"]] <= PER_SOURCE:
            out.append(r)
    return {"rows": out[:12], "total": total}


def _topics(cfg, choices):
    out = []
    for topic in cfg["topics"]:
        rows, total = _documents(cfg, choices, 1, topic)
        out.append({"topic": topic, "total": total, "latest": rows[0] if rows else None})
    return out


def _seen_in(cfg, choices, types, kinds, at_least, limit):
    """Observables ranked by how many different followed sources named them in the period."""
    cond, params = _source_filter(cfg, "s.source", choices)
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        return [dict(r) for r in conn.execute(
            f"""SELECT o.id, o.type, o.value, COUNT(DISTINCT publisher(s.source)) AS sources
                FROM sightings s JOIN observables o ON o.id = s.observable_id
                WHERE o.type IN ({','.join('?' * len(types))}) AND {KIND_SQL} IN ({','.join('?' * len(kinds))}) AND {cond}
                  AND COALESCE(substr(s.observed_at, 1, 10), date(s.recorded_at, 'unixepoch')) >= ?
                GROUP BY o.id HAVING sources >= ? ORDER BY sources DESC, MAX(s.recorded_at) DESC LIMIT ?""",
            (*types, *kinds, *params, _since(cfg["days"])[:10], at_least, limit))]


def _evidence(cfg, choices, rows, kinds):
    """Adds r["seen_by"]: the newest mention per publisher, with the article it is in, for the same sources and period."""
    cond, params = _source_filter(cfg, "s.source", choices)
    by_id = {r["id"]: r for r in rows}
    for r in rows:
        r["seen_by"] = []
    ids = list(by_id)
    with connect() as conn:
        for i in range(0, len(ids), 200):
            chunk = ids[i:i + 200]
            found = conn.execute(
                f"""SELECT s.observable_id, s.source, MAX(COALESCE(substr(s.observed_at, 1, 10), date(s.recorded_at, 'unixepoch'))) AS day,
                           (SELECT d.id FROM documents d WHERE d.source = s.source AND (d.url = s.source_ref OR d.external_id = s.source_ref) LIMIT 1)
                    FROM sightings s
                    WHERE s.observable_id IN ({','.join('?' * len(chunk))}) AND {KIND_SQL} IN ({','.join('?' * len(kinds))}) AND {cond}
                      AND COALESCE(substr(s.observed_at, 1, 10), date(s.recorded_at, 'unixepoch')) >= ?
                    GROUP BY s.observable_id, publisher(s.source) ORDER BY day DESC""",
                (*chunk, *kinds, *params, _since(cfg["days"])[:10])).fetchall()
            for obs, source, day, doc in found:
                by_id[obs]["seen_by"].append({"source": source, "day": day, "doc": doc})


def _cves(cfg, choices, limit=8):
    rows = _seen_in(cfg, choices, ("cve",), ("report", "mention"), 1, limit)
    with connect() as conn:
        for r in rows:
            kev = conn.execute("SELECT product, ransomware_use FROM kev_catalog WHERE cve_id = ?", (r["value"],)).fetchone()
            epss = conn.execute("SELECT epss FROM epss_scores WHERE cve_id = ?", (r["value"],)).fetchone()
            r.update(kev=bool(kev), product=kev[0] if kev else "", ransomware=bool(kev and kev[1] == "Known"),
                     epss=epss[0] if epss else None)
    return rows


def _health():
    lists = (("rss", rss.list_feeds(), lambda x: x["label"]), ("github", github.list_repos(), lambda x: x["label"]),
             ("telegram", telegram.list_channels(), lambda x: x["title"] or f"@{x['username']}"),
             ("bluesky", bluesky.list_sources(), lambda x: x["label"] or x["value"]))
    return [{"kind": kind, "id": x["id"], "label": name(x), "flag": x["flags"][0]}
            for kind, items, name in lists for x in items if x["enabled"] and x["flags"]]


def build(cfg: dict, choices: list) -> dict:
    """Data for the chosen panels only: a panel that is switched off costs nothing."""
    makers = {
        "updates": lambda: _updates(cfg, choices),
        "topics": lambda: _topics(cfg, choices),
        "cves": lambda: _cves(cfg, choices),
        "shared": lambda: _seen_in(cfg, choices, ("ip", "domain", "url", "hash"), ("report",), 2, 8),
        "kev": db.recent_kev,
        "health": _health,
        "lookups": db.recent_lookups,
    }
    return {p: makers[p]() for p in cfg["panels"]}


def see_all(panel: str, cfg: dict, choices: list, ioc_type: str = "", topic: str = "") -> dict:
    """The whole list behind one panel, found with the same sources and period: {"rows", "total", "export"}."""
    if panel == "topics":
        topic = topic if topic in cfg["topics"] else (cfg["topics"] or [""])[0]
        rows, total = _documents(cfg, choices, MAX_SHOWN, topic) if topic else ([], 0)
        counts = [(t, _documents(cfg, choices, 0, t)[1]) for t in cfg["topics"]]
        return {"rows": rows, "total": total, "export": [], "topic": topic, "counts": counts}
    if panel == "kev":
        with connect() as conn:
            conn.row_factory = sqlite3.Row
            total = conn.execute("SELECT COUNT(*) FROM kev_catalog").fetchone()[0]
            rows = [dict(r) for r in conn.execute(
                """SELECT k.cve_id AS value, k.vendor, k.product, k.name, k.date_added AS added, k.ransomware_use = 'Known' AS ransomware,
                          (SELECT COUNT(DISTINCT publisher(s.source)) FROM observables o JOIN sightings s ON s.observable_id = o.id
                           WHERE o.type = 'cve' AND o.value = k.cve_id) AS sources
                   FROM kev_catalog k ORDER BY k.date_added DESC, k.cve_id DESC LIMIT ?""", (MAX_SHOWN,))]
    elif panel == "cves":
        found = _cves(cfg, choices, MAX_FOUND)
        rows, total = found[:MAX_SHOWN], len(found)
        _evidence(cfg, choices, rows, ("report", "mention"))
    else:
        types = (ioc_type,) if ioc_type in IOC_TYPES else IOC_TYPES
        found = _seen_in(cfg, choices, types, ("report",), 2, MAX_FOUND)
        rows, total = found[:MAX_SHOWN], len(found)
        _evidence(cfg, choices, rows, ("report",))
        listed = match_many([(r["type"], r["value"]) for r in rows])
        for r in rows:
            r["listed"] = [dict(m, text=describe_feed_match(m)) for m in listed.get((r["type"], r["value"]), [])]
            r["defanged"] = defang(r["value"], r["type"])
    export = [{"value": r["value"], "defanged": r.get("defanged", r["value"]), "type": r.get("type", "cve"),
               "sources": r["sources"]} for r in rows]
    return {"rows": rows, "total": total, "export": export}
