"""Collector state, run history, retention settings and storage statistics."""
import os
import time

from ..config import DB_PATH
from ..db import connect

DEFAULT_RETENTION_DAYS = 365
RUN_HISTORY_DAYS = 30
ERROR_RETRY_SECONDS = 900      # after a failed run, retry sooner than the normal interval


# --- STATE ---
def ensure_state_rows(registry):
    with connect() as conn:
        for c in registry.values():
            conn.execute(
                "INSERT OR IGNORE INTO collector_state (name, enabled) VALUES (?, ?)",
                (c.name, 1 if c.enabled_by_default else 0),
            )


def get_state(name: str) -> dict:
    with connect() as conn:
        conn.row_factory = _dict_row
        return conn.execute("SELECT * FROM collector_state WHERE name = ?", (name,)).fetchone() or {}


def set_enabled(name: str, enabled: bool):
    with connect() as conn:
        conn.execute("UPDATE collector_state SET enabled = ? WHERE name = ?", (1 if enabled else 0, name))


def mark_started(name: str) -> int:
    now = time.time()
    with connect() as conn:
        conn.execute(
            "UPDATE collector_state SET status = 'running', message = 'Running...', last_started = ? WHERE name = ?",
            (now, name),
        )
        return conn.execute(
            "INSERT INTO collector_runs (name, started, status) VALUES (?, ?, 'running')", (name, now)
        ).lastrowid


def mark_finished(name: str, run_id: int, status: str, items: int, message: str):
    now = time.time()
    with connect() as conn:
        conn.execute(
            f"""UPDATE collector_state SET status = ?, message = ?, last_finished = ?,
                    items_last_run = ?, items_total = items_total + ?
                    {", last_success = ?" if status == "ok" else ""}
                WHERE name = ?""",
            (status, message, now, items, items, *([now] if status == "ok" else []), name),
        )
        conn.execute(
            "UPDATE collector_runs SET finished = ?, status = ?, items = ?, message = ? WHERE id = ?",
            (now, status, items, message, run_id),
        )


def mark_skipped(name: str, message: str):
    with connect() as conn:
        conn.execute("UPDATE collector_state SET status = 'skipped', message = ? WHERE name = ?", (message, name))


def next_due(collector, state: dict):
    """Epoch time the collector is next due (None = due now)."""
    last = state.get("last_finished")
    if not last:
        return None
    wait = collector.interval_seconds
    if state.get("status") in ("error", "interrupted"):
        wait = min(wait, ERROR_RETRY_SECONDS)
    return last + wait


def is_due(collector, state: dict) -> bool:
    due = next_due(collector, state)
    return due is None or time.time() >= due


def recent_runs(limit: int = 25):
    with connect() as conn:
        conn.row_factory = _dict_row
        return conn.execute(
            "SELECT * FROM collector_runs ORDER BY started DESC LIMIT ?", (limit,)
        ).fetchall()


# --- SETTINGS ---
def get_retention_days() -> int:
    with connect() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = 'retention_days'").fetchone()
    try:
        return int(row[0]) if row else DEFAULT_RETENTION_DAYS
    except ValueError:
        return DEFAULT_RETENTION_DAYS


def set_retention_days(days: int):
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('retention_days', ?)", (str(int(days)),))


# --- RETENTION ---
def prune(retention_days: int) -> dict:
    """Delete raw documents older than the retention window. Extracted sightings are kept."""
    removed = {"documents": 0, "runs": 0}
    now = time.time()
    with connect() as conn:
        if retention_days > 0:
            removed["documents"] = conn.execute(
                "DELETE FROM documents WHERE fetched_at < ?", (now - retention_days * 86400,)
            ).rowcount
        removed["runs"] = conn.execute(
            "DELETE FROM collector_runs WHERE started < ?", (now - RUN_HISTORY_DAYS * 86400,)
        ).rowcount
    return removed


# --- STORAGE STATS ---
STAT_TABLES = [
    ("documents", "Collected documents (posts, articles)", "COALESCE(SUM(LENGTH(content)) + SUM(LENGTH(title)), 0)"),
    ("observables", "Indicators tracked", None),
    ("sightings", "Sightings", "COALESCE(SUM(LENGTH(context)), 0)"),
    ("relationships", "Relationships", None),
    ("ioc_cache", "Cached lookup reports", "COALESCE(SUM(LENGTH(report_json)), 0)"),
    ("feed_indicators", "Blocklist feed indicators", None),
    ("feed_netblocks", "Blocklist netblocks", None),
    ("cve_exploits", "Public exploits (per CVE)", None),
    ("cve_info", "CVE descriptions", "COALESCE(SUM(LENGTH(description)), 0)"),
    ("kev_catalog", "CISA KEV catalog", None),
    ("epss_scores", "EPSS scores", None),
    ("collector_runs", "Collector run history", None),
]


def storage_stats() -> dict:
    files = {}
    for suffix in ("", "-wal", "-shm"):
        path = DB_PATH + suffix
        if os.path.exists(path):
            files[os.path.basename(path)] = os.path.getsize(path)
    tables = []
    with connect() as conn:
        for table, label, size_expr in STAT_TABLES:
            rows = conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            approx = conn.execute(f"SELECT {size_expr} FROM {table}").fetchone()[0] if size_expr else None
            tables.append({"table": table, "label": label, "rows": rows, "approx_bytes": approx})
        oldest = conn.execute("SELECT MIN(fetched_at) FROM documents").fetchone()[0]
    return {
        "total_bytes": sum(files.values()),
        "files": files,
        "tables": tables,
        "oldest_document": oldest,
    }


def _dict_row(cursor, row):
    return {col[0]: row[i] for i, col in enumerate(cursor.description)}
