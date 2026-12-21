"""Collector plug-in interface.

A collector pulls content on its own schedule (RSS feeds, Telegram channels, bulk feeds...),
unlike a Connector, which answers on-demand lookups for one indicator.

To add one: subclass Collector in cti/collectors/, decorate with @register, import it in
cti/collectors/__init__.py. The scheduler handles timing, catch-up, errors and logging.
"""
import json
import time
from typing import Dict, Optional

from .. import connectivity
from ..db import connect

REGISTRY: Dict[str, "Collector"] = {}

DEFAULT_MAX_RUN_SECONDS = 120


class Collector:
    name = "base"
    label = "Base collector"
    description = ""
    interval_seconds = 3600            # how often it is due while the app is open
    max_run_seconds = DEFAULT_MAX_RUN_SECONDS  # soft budget; long catch-ups continue next run
    enabled_by_default = True
    system = False                     # built-in maintenance jobs are listed separately in the UI
    category = "content"               # content | feed | system (UI grouping)
    network = True                     # False = purely local job, allowed in offline mode
    heavy = False                      # slow/large downloads run after everything else in a pass

    def is_configured(self) -> bool:
        return True

    def on_manual_run(self):
        """Called when the user presses Run now / Collect all (before the run is queued).
        Collectors with their own per-source schedules (RSS feeds) use it to make every source due."""

    def run(self, ctx: "CollectorContext") -> Optional[str]:
        """Do one collection pass. Return a short summary message (or None). Raise on failure."""
        raise NotImplementedError


def register(cls):
    REGISTRY[cls.name] = cls()
    return cls


class CollectorContext:
    """Everything a collector needs during one run."""

    def __init__(self, collector: Collector):
        self.collector = collector
        self.name = collector.name
        self.started = time.time()
        self.deadline = self.started + collector.max_run_seconds
        self.items = 0          # count of NEW items this run (shown in the UI)
        self.notes = []

    # --- time budget ---
    def time_left(self) -> bool:
        """Collectors should check this between pages/channels and stop early when False.
        The saved checkpoint means the next run carries on where this one stopped."""
        return time.time() < self.deadline and not connectivity.is_offline()

    # --- checkpoints ---
    def get_checkpoint(self, key: str, default=None):
        with connect() as conn:
            row = conn.execute(
                "SELECT value FROM collector_checkpoints WHERE name = ? AND key = ?", (self.name, key)
            ).fetchone()
        return row[0] if row else default

    def set_checkpoint(self, key: str, value):
        with connect() as conn:
            conn.execute(
                """INSERT INTO collector_checkpoints (name, key, value, updated) VALUES (?, ?, ?, ?)
                   ON CONFLICT(name, key) DO UPDATE SET value = excluded.value, updated = excluded.updated""",
                (self.name, key, str(value), time.time()),
            )

    # --- storage ---
    def save_document(self, source: str, external_id: str, *, url=None, title=None, content="",
                      author=None, language=None, published_at=None, extra=None) -> Optional[int]:
        """Store one collected item. Returns its new id, or None if it was already stored."""
        with connect() as conn:
            cur = conn.execute(
                """INSERT OR IGNORE INTO documents
                       (collector, source, external_id, url, title, author, content, language,
                        published_at, fetched_at, extra_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (self.name, source, str(external_id), url, title, author, content, language,
                 published_at, time.time(), json.dumps(extra) if extra else None),
            )
            if cur.rowcount:
                self.items += 1
                return cur.lastrowid
        return None

    def add_items(self, n: int):
        """For collectors whose output isn't documents (e.g. a catalog refresh)."""
        self.items += n

    def note(self, msg: str):
        self.notes.append(msg)
