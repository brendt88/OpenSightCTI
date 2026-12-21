"""Catch-up scheduler for collectors.

Designed for a PC that is NOT always on:
  - shortly after the app starts, every enabled collector that is overdue runs (catch-up);
  - while the app stays open, collectors run again whenever their interval elapses;
  - "Collect now" in the UI wakes the scheduler immediately.
Collectors run one at a time in a single background thread, so outbound traffic never bursts.
Each collector saves checkpoints, so a run cut short (time budget, app closed) resumes next time.
"""
import threading
import time
import traceback

from . import connectivity
from .collectors import REGISTRY, CollectorContext
from .collectors import store
from .net import redact

STARTUP_DELAY_SECONDS = 5   # let the web UI come up first; catch-up never slows startup
TICK_SECONDS = 60
OFFLINE_STOP = "Stopped: offline mode was switched on. Continues when you are back online."

_lock = threading.Lock()
_wake = threading.Event()
_requested = set()
_thread = None
_current = None


def start():
    """Start the background thread (idempotent)."""
    global _thread
    with _lock:
        if _thread and _thread.is_alive():
            return
        store.ensure_state_rows(REGISTRY)
        _thread = threading.Thread(target=_loop, name="cti-scheduler", daemon=True)
        _thread.start()
    print(f"[scheduler] started: {len(REGISTRY)} collector(s), catch-up in {STARTUP_DELAY_SECONDS}s")


def trigger(name: str = None):
    """Request an immediate run of one collector (or all, if name is None), regardless of schedule."""
    with _lock:
        _requested.add(name or "*")
    _wake.set()
    start()


def wake():
    """Back online: catch up on overdue collectors now instead of at the next tick."""
    _wake.set()


def current() -> str:
    return _current


def is_running() -> bool:
    return bool(_thread and _thread.is_alive())


def has_pending() -> bool:
    with _lock:
        return bool(_requested)


def _loop():
    time.sleep(STARTUP_DELAY_SECONDS)
    while True:
        _wake.clear()
        with _lock:
            requested = set(_requested)
            _requested.clear()
        # Heavy downloads go last so they never delay quick collectors during catch-up
        for collector in sorted(REGISTRY.values(), key=lambda c: c.heavy):
            if collector.network and connectivity.is_offline():
                continue   # still due: runs once the user is back online
            forced = "*" in requested or collector.name in requested
            state = store.get_state(collector.name)
            if not forced and (not state.get("enabled") or not store.is_due(collector, state)):
                continue
            if not collector.is_configured():
                store.mark_skipped(collector.name, "Not configured (missing API key or settings)")
                continue
            run_collector(collector)
        _wake.wait(TICK_SECONDS)


def run_collector(collector):
    """Run one collector with full bookkeeping. Never raises."""
    global _current
    _current = collector.name
    run_id = store.mark_started(collector.name)
    ctx = CollectorContext(collector)
    t0 = time.perf_counter()
    try:
        message = collector.run(ctx) or f"{ctx.items} new item(s)"
        if not ctx.time_left():
            message += " (time budget reached; will continue next run)"
        if collector.network and connectivity.is_offline():
            store.mark_finished(collector.name, run_id, "interrupted", ctx.items, OFFLINE_STOP)
            return
        store.mark_finished(collector.name, run_id, "ok", ctx.items, message)
        print(f"[scheduler] {collector.name}: ok in {time.perf_counter() - t0:.1f}s, {message}")
    except Exception as exc:
        if collector.network and connectivity.is_offline():
            store.mark_finished(collector.name, run_id, "interrupted", ctx.items, OFFLINE_STOP)
            return
        message = redact(f"{type(exc).__name__}: {exc}")[:500]
        store.mark_finished(collector.name, run_id, "error", ctx.items, message)
        print(f"[scheduler] {collector.name}: FAILED in {time.perf_counter() - t0:.1f}s, {message}")
        print(redact(traceback.format_exc()))
    finally:
        _current = None
