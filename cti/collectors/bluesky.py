"""Bluesky collector: followed accounts (keyless) and saved searches (needs a free app password)."""
from .. import bluesky
from ..net import redact, SourceRateLimited
from .base import Collector, register


@register
class BlueskyCollector(Collector):
    name = "bluesky"
    label = "Bluesky accounts & searches"
    description = ("Researcher/vendor accounts and saved searches (hxxps, #phishing, IOCs ...) managed on the Sources page. "
                   "Account feeds are read keyless; searches log in with BLUESKY_HANDLE + BLUESKY_APP_PASSWORD "
                   "(an app password, kept in memory only). Only search hits containing indicators are kept.")
    interval_seconds = 30 * 60
    max_run_seconds = 240

    def on_manual_run(self):
        bluesky.mark_all_due()

    def due_ids(self):
        return {s["id"] for s in bluesky.due_sources()}

    def run(self, ctx):
        bluesky.ensure_seeded()
        sources = bluesky.due_sources()
        if not sources:
            return "No accounts or searches due"
        checked = failed = new = iocs = waiting = 0
        login_problem = None
        for s in ctx.each(sources):
            if not ctx.time_left():
                waiting += 1
                bluesky.mark_due(s["id"])
                continue
            if s["kind"] == "search" and login_problem:
                bluesky.mark_needs_login(s, login_problem)
                continue
            try:
                stats = bluesky.check_source(s, ctx)
            except SourceRateLimited as exc:
                ctx.note(str(exc))
                waiting += 1
                bluesky.mark_due(s["id"])
                break
            except PermissionError as exc:   # missing or refused app password: never echo the values
                login_problem = redact(str(exc))
                bluesky.mark_needs_login(s, login_problem)
                continue
            except Exception as exc:
                failed += 1
                bluesky.mark_error(s, redact(f"{type(exc).__name__}: {exc}"))
                continue
            checked += 1
            new += stats["new"]
            iocs += stats["iocs"]
        if failed and not checked:
            raise RuntimeError(f"All {failed} due Bluesky source(s) failed (network down?). See Sources.")
        parts = [f"{checked} source(s) checked", f"{new} new post(s)", f"{iocs} indicator(s)"]
        if login_problem:
            parts.append("searches skipped: " + login_problem)
        if failed:
            parts.append(f"{failed} failed")
        if waiting:
            parts.append(f"{waiting} waiting for the next run")
        return ", ".join(parts)
