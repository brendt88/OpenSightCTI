"""Catch-up scheduler for collectors.

Designed for a PC that is NOT always on:
  - shortly after the app starts, every enabled collector that is overdue runs (catch-up);
  - while the app stays open, collectors run again whenever their interval elapses;
  - "Collect now" in the UI wakes the scheduler immediately;
  - a paused job is skipped, or stops after the source it is busy with. Resume, or coming back online, continues it.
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

PAUSE_STOP = "Paused part-way. Press Resume to carry on."

_lock = threading.RLock()
_wake = threading.Event()
_thread = None
_current = None      # name of the running collector
_ctx = None          # its CollectorContext: how far it is
_queue = {}          # waiting jobs, in running order: {name: explicit}. explicit = "Run now" on that one job
_held = {}           # jobs cut off or not reached because the user went offline: they continue once back online
_paused = set()      # jobs paused while waiting or running: Resume puts them back
_done = 0            # sources and lists finished since the queue was last empty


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


def _add(name: str, explicit: bool):
    """Queue a job. Heavy downloads go last so they never delay quick collectors."""
    _queue[name] = explicit or _queue.get(name, False)
    order = list(REGISTRY)
    items = sorted(_queue.items(), key=lambda q: (REGISTRY[q[0]].heavy, order.index(q[0])))
    _queue.clear()
    _queue.update(items)


def trigger(name: str = None, explicit: bool = True):
    """Run one collector as soon as possible regardless of its schedule, or all that are not paused (name=None)."""
    with _lock:
        if name:
            if explicit:
                _paused.discard(name)
            _add(name, explicit)
        else:
            for c in REGISTRY.values():
                if store.get_state(c.name).get("enabled", 1):
                    _add(c.name, False)
    _wake.set()
    start()


def pause(name: str):
    """The user paused a job: take it out of the queue, or stop it after the source it is busy with."""
    with _lock:
        if name in _queue or name in _held or name == _current:
            _paused.add(name)
        _queue.pop(name, None)
        _held.pop(name, None)
        if name == _current and _ctx:
            _ctx.stopped = True


def resume(name: str):
    """The user resumed a job: if pausing cut it off, it carries on now. Otherwise it waits for its schedule."""
    with _lock:
        unfinished = name in _paused
        _paused.discard(name)
    if unfinished:
        trigger(name, explicit=False)


def resume_source(name: str, source_id: int):
    """One feed, repository, channel or account was resumed: check it now if it is overdue."""
    if source_id in REGISTRY[name].due_ids():
        trigger(name, explicit=False)


def wake():
    """Back online: catch up on overdue collectors now instead of at the next tick."""
    _wake.set()


def current() -> str:
    return _current


def is_running() -> bool:
    return bool(_thread and _thread.is_alive())


def progress() -> dict:
    """How far collection is, counted in sources: each feed, repository, channel or account is one, and so is every
    other download. Worked out fresh each time, so pausing or resuming something changes the total at once.
    {"active", "done", "total", "jobs": {name: (done, total)} for the running and waiting jobs, "held": sources waiting
    for the internet}"""
    with _lock:
        ctx, running, done = _ctx, _current, _done
        jobs = {}
        busy_ids = set()
        if running:
            due = REGISTRY[running].due_ids()
            if due is None:
                jobs[running] = (0, 1)
            elif ctx is None or ctx.remaining is None:
                jobs[running] = (0, len(due))
                busy_ids = due
            else:
                with ctx.lock:
                    busy_ids = {i for i in ctx.remaining if i in due} | ({ctx.active} if ctx.active is not None else set())
                    jobs[running] = (ctx.done, ctx.done + (0 if ctx.stopped else len(busy_ids)))
        for name, explicit in _queue.items():
            c = REGISTRY[name]
            if not c.is_configured() or not (explicit or store.get_state(name).get("enabled", 1)):
                continue
            due = c.due_ids()
            waiting = 1 if due is None else len(due - busy_ids if name == running else due)
            d, t = jobs.get(name, (0, 0))
            jobs[name] = (d, t + waiting)
        held = sum(1 if ids is None else len(ids) for ids in (REGISTRY[n].due_ids() for n in _held))
        return {"active": bool(jobs), "jobs": jobs, "held": held,
                "done": done + sum(j[0] for j in jobs.values()), "total": done + sum(j[1] for j in jobs.values())}


def _fill():
    """Queue what is due, and what was cut off by going offline."""
    offline = connectivity.is_offline()
    with _lock:
        if not offline:
            for name, explicit in _held.items():
                _add(name, explicit)
            _held.clear()
        for c in REGISTRY.values():
            state = store.get_state(c.name)
            if state.get("enabled") and store.is_due(c, state) and not (offline and c.network):
                _add(c.name, False)


def _next():
    """Take the next job off the queue and make it the current one. None when there is nothing left to run."""
    global _current, _done
    with _lock:
        while _queue:
            name = next(iter(_queue))
            explicit = _queue.pop(name)
            c = REGISTRY[name]
            if not explicit and not store.get_state(name).get("enabled", 1):
                continue
            if not c.is_configured():
                store.mark_skipped(name, "Not configured (missing API key or settings)")
                continue
            if c.network and connectivity.is_offline():
                _held[name] = explicit
                continue
            _current = name
            return c, explicit
        _done = 0
        return None


def _loop():
    time.sleep(STARTUP_DELAY_SECONDS)
    while True:
        _wake.clear()
        _fill()
        while True:
            job = _next()
            if not job:
                break
            run_collector(*job)
        _wake.wait(TICK_SECONDS)


def run_collector(collector, explicit: bool = False):
    """Run one collector with full bookkeeping. Never raises."""
    global _current, _ctx, _done
    ctx = CollectorContext(collector)
    with _lock:
        _current = collector.name
        _ctx = ctx
        ctx.stopped = collector.name in _paused   # paused in the moment before it started
    run_id = store.mark_started(collector.name)
    t0 = time.perf_counter()
    cut_off = False
    try:
        message = collector.run(ctx) or f"{ctx.items} new item(s)"
        if collector.network and connectivity.is_offline():
            cut_off = True
            store.mark_finished(collector.name, run_id, "interrupted", ctx.items, OFFLINE_STOP)
            return
        if ctx.stopped and ctx.unfinished:
            store.mark_finished(collector.name, run_id, "interrupted", ctx.items, PAUSE_STOP)
            return
        if not ctx.stopped and not ctx.time_left():
            message += " (time budget reached; will continue next run)"
        store.mark_finished(collector.name, run_id, "ok", ctx.items, message)
        print(f"[scheduler] {collector.name}: ok in {time.perf_counter() - t0:.1f}s, {message}")
    except Exception as exc:
        if collector.network and connectivity.is_offline():
            cut_off = True
            store.mark_finished(collector.name, run_id, "interrupted", ctx.items, OFFLINE_STOP)
            return
        message = redact(f"{type(exc).__name__}: {exc}")[:500]
        store.mark_finished(collector.name, run_id, "error", ctx.items, message)
        print(f"[scheduler] {collector.name}: FAILED in {time.perf_counter() - t0:.1f}s, {message}")
        print(redact(traceback.format_exc()))
    finally:
        with _lock:
            if cut_off and collector.name not in _paused:
                _held[collector.name] = explicit
            elif not (ctx.stopped and ctx.unfinished):
                _paused.discard(collector.name)   # it got to the end, so Resume has nothing to finish
            if collector.due_ids() is not None:
                _done += ctx.done
            elif not cut_off:
                _done += 1
            _current = _ctx = None
