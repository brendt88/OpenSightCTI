"""Library: search across collected documents (RSS articles now; Telegram/Bluesky posts later).

Two ways a document matches:
  - full-text search (SQLite FTS5) over title + body, with safe query handling. It matches whole words;
    partial=True also finds the letters inside longer words ("isc" in "Cisco");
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


def partial_clause(user_query: str):
    """The same query as SQL (where, params) that also matches inside words. AND / OR / NOT work as in fts_query."""
    sql, params, glue = [], [], "AND"
    for tok in re.findall(r'"[^"]+"|\S+', user_query or ""):
        if tok in _OPERATORS:
            glue = tok if sql else "AND"
            continue
        tok = tok.strip('"').strip()
        if not tok:
            continue
        if sql:
            sql.append("OR" if glue == "OR" else "AND")
        like = "%" + re.sub(r"([\\%_])", r"\\\1", tok) + "%"
        sql.append(("NOT " if glue == "NOT" else "")
                   + r"(COALESCE(d.title, '') LIKE ? ESCAPE '\' OR COALESCE(d.content, '') LIKE ? ESCAPE '\')")
        params += [like, like]
        glue = "AND"
    return ("(" + " ".join(sql) + ")" if sql else ""), params


def highlight_patterns(query: str, ioc_value: str = None, partial: bool = False) -> list:
    """What to mark in a result: the same words the search matched, and not the ones after NOT."""
    patterns = [_ioc_pattern(ioc_value)] if ioc_value else []
    after_not = False
    for tok in re.findall(r'"[^"]+"|\S+', query or ""):
        if tok in _OPERATORS:
            after_not = tok == "NOT"
            continue
        word, skip, after_not = tok.strip('"'), after_not, False
        if skip:
            continue
        if partial:
            if len(word) >= 2:
                patterns.append(re.compile(re.escape(word), re.I))
        else:   # like the search index: letters and digits form words, anything else separates them
            parts = re.findall(r"[^\W_]+", word)
            if parts:
                patterns.append(re.compile(r"(?<![^\W_])" + r"[\W_]+".join(map(re.escape, parts)) + r"(?![^\W_])", re.I))
    return patterns


def mark(text: str, patterns: list, start: int = 0, end: int = None) -> list:
    """text[start:end] as [(part, is_match), ...]. Matching looks at the whole text, so a cut word is not a whole word."""
    end = len(text) if end is None else end
    segments, pos = [], start
    for s, e in sorted((m.start(), m.end()) for p in patterns for m in p.finditer(text, max(0, start - 200))
                       if m.start() < end):
        if s < pos or e > end:
            continue
        if s > pos:
            segments.append((text[pos:s], False))
        segments.append((text[s:e], True))
        pos = e
    if pos < end:
        segments.append((text[pos:end], False))
    return segments


def _ioc_pattern(value: str):
    """Regex that finds an indicator in stored text even when the author defanged it."""
    escaped = re.escape(value)
    escaped = escaped.replace(r"\.", _DEFANG_DOT)
    escaped = re.sub(r"^https?", lambda m: "h(?:tt|xx)p" + ("s" if m.group(0).endswith("s") else ""), escaped)
    return re.compile(escaped, re.I)


def make_snippet(content: str, patterns: list):
    """[(text, is_match), ...] around the first match, so the template can highlight without |safe."""
    content = (content or "").replace("\n", " ")
    found = [m for m in (p.search(content) for p in patterns) if m]
    start = max(0, min(m.start() for m in found) - SNIPPET_CHARS // 3) if found else 0
    if start:   # begin at a word, not in the middle of one
        space = content.find(" ", start, start + 30)
        start = space + 1 if space != -1 else start
    end = min(len(content), start + SNIPPET_CHARS)
    segments = mark(content, patterns, start, end)
    if start > 0:
        segments.insert(0, ("…", False))
    if end < len(content):
        segments.append(("…", False))
    return segments


def _web_link(url):
    """Only http(s) links are shown: collected text comes from strangers, and a javascript: link would run code."""
    return url if re.match(r"https?://", url or "", re.I) else None


def search(query: str = "", source: str = "", iocs_only: bool = False, page: int = 1, language: str = "",
           partial: bool = False):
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
        if partial and info["mode"] == "text":   # an indicator is always matched exactly
            clause, values = partial_clause(query)
            if clause:
                where.append(clause)
                params += values
        elif match and db.FTS_AVAILABLE:
            try:
                with connect() as conn:
                    fts_ids = [r[0] for r in conn.execute(
                        "SELECT rowid FROM documents_fts WHERE documents_fts MATCH ? LIMIT 5000", (match,)
                    )]
            except sqlite3.OperationalError as exc:
                info["error"] = f"Search syntax not understood ({exc}); showing plain matches instead."
        if fts_ids is None and not (partial and info["mode"] == "text"):  # FTS unavailable or failed: simple substring search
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
    patterns = highlight_patterns(query if info["mode"] == "text" else "", info["ioc"]["value"] if info["ioc"] else None, partial)
    for r in rows:
        r["extra"] = json.loads(r.pop("extra_json") or "{}")
        r["url"] = _web_link(r["url"])
        content = r.pop("content")
        r["title_parts"] = mark(r["title"] or "(untitled)", patterns)
        r["snippet"] = make_snippet(content, patterns)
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
    d["url"] = _web_link(d["url"])
    return d
