"""What was typed into a page, kept so that refreshing shows the same page again.

Memory only: nothing is written to disk, and closing the app forgets everything. An entry is found by a random code in
the page's address, so it cannot be guessed. Old entries go after a few hours, or sooner when there are many.
"""
import secrets
import threading
import time

MAX_AGE = 12 * 3600
MAX_ITEMS = 40
MAX_BYTES = 60_000_000
MAX_STATE = 3_000_000      # ticks, notes and the built ticket of one page

_items = {}                # code -> entry, oldest first
_lock = threading.Lock()


def _size(entry):
    return sum(len(v) for v in entry["form"].values()) + len(entry["raw"] or b"") + len(entry["state"])


def _tidy():
    now = time.time()
    for code in [c for c, e in _items.items() if now - e["at"] > MAX_AGE]:
        del _items[code]
    total = sum(_size(e) for e in _items.values())
    while len(_items) > MAX_ITEMS or (total > MAX_BYTES and len(_items) > 1):
        total -= _size(_items.pop(next(iter(_items))))


def put(page: str, form: dict, filename=None, raw=None) -> str:
    code = secrets.token_urlsafe(16)
    with _lock:
        _items[code] = {"page": page, "form": dict(form), "filename": filename, "raw": raw, "state": "", "at": time.time()}
        _tidy()
    return code


def get(page: str, code: str):
    with _lock:
        _tidy()
        entry = _items.get(code)
        return dict(entry) if entry and entry["page"] == page else None


def set_state(code: str, state: str) -> bool:
    """The page's own progress (ticks, notes, ticket) as JSON text. It is only ever given back to the same page."""
    with _lock:
        if code not in _items or len(state) > MAX_STATE:
            return False
        _items[code]["state"] = state
        _tidy()
        return True
