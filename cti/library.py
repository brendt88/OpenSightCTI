"""Library: search across collected documents (RSS articles now; Telegram/Bluesky posts later).

Two ways a document matches:
  - full-text search (SQLite FTS5) over title + body, with safe query handling;
  - indicator search: if the query is an IP/domain/URL/hash, documents that produced a sighting for it
    are found exactly via the sightings table (this also catches defanged spellings like 1.2.3[.]4).
"""
import json
import re
import sqlite3

from . import db
from .db import connect
from .indicators import classify_and_validate_ioc

PAGE_SIZE = 30
SNIPPET_CHARS = 260
_OPERATORS = {"AND", "OR", "NOT"}
_DEFANG_DOT = r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))"


def fts_query(user_query: str) -> str:
    """Turn free text into a safe FTS5 query: each word/"phrase" is quoted (so -, :, ., * can't break the
    syntax), and AND/OR/NOT typed in capitals stay operators. Words are AND-ed by default."""
    parts = []
    for tok in re.findall(r'"[^"]+"|\S+', user_query or ""):
        if tok in _OPERATORS:
            if parts and parts[-1] not in _OPERATORS:
                parts.append(tok)
            continue
        tok = tok.strip('"').replace('"', '""').strip()
        if tok:
            parts.append(f'"{tok}"')
    while parts and parts[-1] in _OPERATORS:
        parts.pop()
    return " ".join(parts)


def _ioc_pattern(value: str):
    """Regex that finds an indicator in stored text even when the author defanged it."""
    escaped = re.escape(value)
    escaped = escaped.replace(r"\.", _DEFANG_DOT)
    escaped = re.sub(r"^https?", lambda m: "h(?:tt|xx)p" + ("s" if m.group(0).endswith("s") else ""), escaped)
    return re.compile(escaped, re.I)


def make_snippet(content: str, query: str, ioc_value: str = None):
    """[(text, is_match), ...] around the first match, so the template can highlight without |safe."""
    content = content or ""
    patterns = []
    if ioc_value:
        patterns.append(_ioc_pattern(ioc_value))
    words = [w.strip('"') for w in re.findall(r'"[^"]+"|\S+', query or "") if w not in _OPERATORS]
    patterns += [re.compile(re.escape(w), re.I) for w in words if len(w) >= 2]
    first = None
    for p in patterns:
        m = p.search(content)
        if m and (first is None or m.start() < first.start()):
            first = m
    if not first:
        text = content[:SNIPPET_CHARS].replace("\n", " ")
        return [(text + ("…" if len(content) > SNIPPET_CHARS else ""), False)]
    start = max(0, first.start() - SNIPPET_CHARS // 3)
    window = content[start:start + SNIPPET_CHARS].replace("\n", " ")
    segments, pos = [], 0
    hits = sorted((m.start(), m.end()) for p in patterns for m in p.finditer(window))
    for s, e in hits:
        if s < pos:
            continue
        if s > pos:
            segments.append((window[pos:s], False))
        segments.append((window[s:e], True))
        pos = e
    segments.append((window[pos:], False))
    if start > 0:
        segments.insert(0, ("…", False))
    if start + SNIPPET_CHARS < len(content):
        segments.append(("…", False))
    return segments


def search(query: str = "", source: str = "", iocs_only: bool = False, page: int = 1, language: str = ""):
    """Returns (rows, total, info). info explains how the query was interpreted."""
    query = (query or "").strip()[:300]
    where, params = [], []
    info = {"mode": "recent", "ioc": None, "error": None, "kinds": {}}
    ioc_ids = None

    if query:
        ioc_type, ioc_value, err = classify_and_validate_ioc(query)
        if not err and ioc_type:
            info.update(mode="indicator", ioc={"type": ioc_type, "value": ioc_value})
            with connect() as conn:
                ioc_ids = [r[0] for r in conn.execute(
                    """SELECT DISTINCT d.id FROM observables o
                       JOIN sightings s ON s.observable_id = o.id
                       JOIN documents d ON d.source = s.source AND (d.url = s.source_ref OR d.external_id = s.source_ref)
                       WHERE o.type = ? AND o.value = ?""",
                    (ioc_type, ioc_value),
                )]
        else:
            info["mode"] = "text"

    fts_ids = None
    if query and (info["mode"] == "text" or info["mode"] == "indicator"):
        match = fts_query(query)
        if match and db.FTS_AVAILABLE:
            try:
                with connect() as conn:
                    fts_ids = [r[0] for r in conn.execute(
                        "SELECT rowid FROM documents_fts WHERE documents_fts MATCH ? LIMIT 5000", (match,)
                    )]
            except sqlite3.OperationalError as exc:
                info["error"] = f"Search syntax not understood ({exc}); showing plain matches instead."
        if fts_ids is None:  # FTS unavailable or failed: simple substring search
            where.append("(d.title LIKE ? OR d.content LIKE ?)")
            params += [f"%{query}%", f"%{query}%"]

    ids = None
    if ioc_ids is not None or fts_ids is not None:
        ids = set(ioc_ids or []) | set(fts_ids or [])
        if not ids:
            return [], 0, info
        where.append(f"d.id IN ({','.join(str(int(i)) for i in ids)})")
    if iocs_only:
        where.append("COALESCE(json_extract(d.extra_json, '$.ioc_total'), 0) > 0")
    if language:
        where.append("COALESCE(d.language, 'und') = ?")
        params.append(language)

    # Results per kind of source, before the source filter, so the page can offer "GitHub (2)" as a filter
    clause = ("WHERE " + " AND ".join(where)) if where else ""
    with connect() as conn:
        info["kinds"] = dict(conn.execute(
            f"SELECT substr(d.source, 1, instr(d.source, ':') - 1), COUNT(*) FROM documents d {clause} GROUP BY 1", params))
    if source.endswith(":*"):          # a whole kind, e.g. "github:*"
        where.append("substr(d.source, 1, ?) = ?")
        params += [len(source) - 1, source[:-1]]
    elif source:
        where.append("d.source = ?")
        params.append(source)

    clause = ("WHERE " + " AND ".join(where)) if where else ""
    offset = (max(page, 1) - 1) * PAGE_SIZE
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        total = conn.execute(f"SELECT COUNT(*) FROM documents d {clause}", params).fetchone()[0]
        rows = [dict(r) for r in conn.execute(
            f"""SELECT d.id, d.collector, d.source, d.url, d.title, d.author, d.published_at, d.fetched_at,
                       d.extra_json, d.content, d.language
                FROM documents d {clause}
                ORDER BY COALESCE(d.published_at, strftime('%Y-%m-%dT%H:%M:%SZ', d.fetched_at, 'unixepoch')) DESC
                LIMIT ? OFFSET ?""",
            (*params, PAGE_SIZE, offset),
        )]
    for r in rows:
        r["extra"] = json.loads(r.pop("extra_json") or "{}")
        content = r.pop("content")
        r["snippet"] = make_snippet(content, query if info["mode"] == "text" else "",
                                    info["ioc"]["value"] if info["ioc"] else None)
        r["chars"] = len(content or "")
    return rows, total, info


def get_document(doc_id: int):
    with connect() as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM documents WHERE id = ?", (doc_id,)).fetchone()
    if not row:
        return None
    d = dict(row)
    d["extra"] = json.loads(d.pop("extra_json") or "{}")
    return d
