"""Telegram collectors: public channels (content) and the deepdarkCTI channel directory (health data)."""
from .. import telegram
from ..net import redact, SourceRateLimited
from .base import Collector, register


@register
class TelegramCollector(Collector):
    name = "telegram"
    label = "Telegram channels"
    description = ("Public channels managed on the Sources page, read through the keyless t.me/s/ web preview "
                   "(no account or phone number). Posts become searchable; indicators in hacktivist channels are "
                   "recorded as claimed TARGETS, never as malicious.")
    interval_seconds = 30 * 60
    max_run_seconds = 240

    def on_manual_run(self):
        telegram.mark_all_due()

    def due_ids(self):
        return {s["id"] for s in telegram.due_channels()}

    def run(self, ctx):
        telegram.ensure_seeded()
        channels = telegram.due_channels()
        if not channels:
            return "No channels due"
        checked = failed = new = iocs = unavailable = waiting = 0
        for ch in ctx.each(channels):
            if not ctx.time_left():
                waiting += 1
                telegram.mark_due(ch["id"])
                continue
            try:
                stats = telegram.check_channel(ch, ctx)
            except SourceRateLimited as exc:  # t.me asked us to slow down: stop politely, resume next run
                ctx.note(str(exc))
                waiting += 1
                telegram.mark_due(ch["id"])
                break
            except Exception as exc:
                failed += 1
                telegram.mark_error(ch, redact(f"{type(exc).__name__}: {exc}"))
                continue
            checked += 1
            new += stats["new"]
            iocs += stats["iocs"]
            unavailable += stats["unavailable"]
        if failed and not checked:
            raise RuntimeError(f"All {failed} due channel(s) failed (network down, or t.me blocked?). See Sources.")
        parts = [f"{checked} channel(s) checked", f"{new} new post(s)", f"{iocs} indicator(s)"]
        if unavailable:
            parts.append(f"{unavailable} without a public preview (flagged)")
        if failed:
            parts.append(f"{failed} failed")
        if waiting:
            parts.append(f"{waiting} waiting for the next run")
        return ", ".join(parts)


@register
class TelegramDirectoryCollector(Collector):
    name = "telegram_directory"
    label = "deepdarkCTI channel directory"
    description = ("Daily sync of the community-maintained deepdarkCTI list of threat-actor Telegram channels "
                   "(~1,100 entries). Watched channels it marks OFFLINE are flagged on the Sources page, and "
                   "suggested channels show its verdict.")
    interval_seconds = 24 * 3600
    system = True

    def run(self, ctx):
        r = telegram.sync_directory()
        ctx.add_items(r["total"])
        msg = f"{r['total']:,} channels listed ({r['online']:,} ONLINE)"
        if r["offline_watched"]:
            msg += f"; marked offline there: {', '.join('@' + u for u in r['offline_watched'])}"
        return msg
