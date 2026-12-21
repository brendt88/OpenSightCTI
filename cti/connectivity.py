"""Online / offline switch, and a passive "is the internet still there?" check.

Offline mode is a promise: the app itself sends nothing out. It is enforced in one place (cti/net.py calls
guard() before every request, DNS lookups and Gemini calls do the same), so a button that forgets to grey
itself out still cannot send anything. The choice is saved, so it survives a restart.

Connection trouble is noticed from requests the app was making anyway; nothing is sent just to test the line.
"""
import threading
import time

from . import config
from .db import connect

META_KEY = "offline_mode"
MESSAGE = "Offline mode is on, so nothing was sent. Switch to Online at the top of the page to use this."

TROUBLE_FAILURES = 3        # connection failures in a row...
TROUBLE_SOURCES = 2         # ...from at least this many different sources (one dead site is not an outage)
TROUBLE_WINDOW = 600        # seconds before old failures are forgotten

_lock = threading.Lock()
_offline = None             # None = not read from the database yet
_failures = []              # [(time, source)] since the last request that got any answer


def is_offline() -> bool:
    global _offline
    if _offline is None:
        with connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = ?", (META_KEY,)).fetchone()
        _offline = bool(row and row[0] == "1")
    return _offline


def set_offline(offline: bool):
    global _offline
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", (META_KEY, "1" if offline else "0"))
    _offline = bool(offline)
    with _lock:
        _failures.clear()


# --- connection trouble ---
def note_success():
    if _failures:
        with _lock:
            _failures.clear()


def note_failure(source: str):
    with _lock:
        _failures.append((time.time(), source))
        del _failures[:-20]


def trouble() -> bool:
    """True when recent requests to different sources all failed to connect."""
    cutoff = time.time() - TROUBLE_WINDOW
    with _lock:
        recent = [s for t, s in _failures if t >= cutoff]
    return len(recent) >= TROUBLE_FAILURES and len(set(recent)) >= TROUBLE_SOURCES


# --- keys: names and yes/no only, never values ---
def gemini_ready() -> bool:
    return bool((config.GEMINI_API_KEY or "").strip())


KEYS = [
    ("GEMINI_API_KEY", "Gemini", "AI drafts and suggested steps"),
    ("VT_API_KEY", "VirusTotal", "antivirus detections in lookups"),
    ("OTX_API_KEY", "AlienVault OTX", "community threat reports in lookups"),
    ("ABUSECH_AUTH_KEY", "abuse.ch", "ThreatFox, URLhaus and MalwareBazaar"),
    ("ABUSEIPDB_API_KEY", "AbuseIPDB", "abuse reports for IP addresses"),
]


def missing_keys():
    """[(service, what it adds)] for keys that are not set."""
    return [(label, use) for name, label, use in KEYS if not (getattr(config, name, None) or "").strip()]
