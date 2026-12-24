"""RSS/Atom collector: checks the feeds managed on the Sources page (see cti/rss.py for the logic)."""
from .. import rss
from ..net import OfflineMode, redact
from .base import Collector, register
from .store import get_retention_days


@register
class RSSCollector(Collector):
    name = "rss"
    label = "RSS / blog feeds"
    description = ("Security blogs, vendor research and news (managed on the Sources page). New articles are stored "
                   "as searchable text; every indicator in them becomes a sighting, checked against the blocklists.")
    interval_seconds = 30 * 60     # how often it looks for due feeds; each feed has its own interval
    max_run_seconds = 240          # catch-up is spread across runs: unfinished feeds carry on next run

    def on_manual_run(self):
        rss.mark_all_due()

    def due_ids(self):
        return {s["id"] for s in rss.due_feeds()}

    def run(self, ctx):
        rss.ensure_seeded()
        feeds = rss.due_feeds()
        if not feeds:
            return "No feeds due"
        budget = {"pages": rss.MAX_PAGE_FETCHES_PER_RUN}
        retention = get_retention_days()
        checked = failed = new = iocs = pages = backlog = 0
        for feed in ctx.each(feeds):
            if not ctx.time_left():
                backlog += 1
                continue
            try:
                stats = rss.check_feed(feed, ctx, budget, retention)
            except OfflineMode:   # not the feed's fault: leave it due and stop
                backlog += 1
                break
            except Exception as exc:
                failed += 1
                rss.mark_feed_error(feed, redact(f"{type(exc).__name__}: {exc}"))
                ctx.note(f"{feed['label']}: failed")
                continue
            checked += 1
            new += stats["new"]
            iocs += stats["iocs"]
            pages += stats["pages"]
            backlog += stats["backlog"]
        if failed and not checked:
            raise RuntimeError(f"All {failed} due feed(s) failed (network down?). See the Sources page for details.")
        parts = [f"{checked} feed(s) checked", f"{new} new article(s)", f"{iocs} indicator(s)"]
        if pages:
            parts.append(f"{pages} article page(s) fetched")
        if failed:
            parts.append(f"{failed} failed")
        if backlog:
            parts.append(f"{backlog} feed(s) with a backlog continue next run")
        return ", ".join(parts)
