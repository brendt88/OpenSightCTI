"""Noise-reduction datasets: providers' published IP ranges (daily) and popular domains (weekly)."""
from .. import noise
from .base import Collector, register


@register
class NoiseRangesFeed(Collector):
    name = "noise_ranges"
    label = "Cloud, CDN & service IP ranges"
    description = ("Published IP ranges of AWS, Google, Microsoft 365, Cloudflare, Fastly, Oracle, GitHub, DigitalOcean, "
                   "plus VPN and datacenter lists: tells triage whether an IP is a company's own service, a CDN or rentable cloud.")
    category = "feed"
    interval_seconds = 24 * 3600
    max_run_seconds = 300

    def run(self, ctx):
        total, errors = noise.refresh_ranges(deadline=ctx.deadline)
        if not total and errors:
            raise RuntimeError("; ".join(errors))
        ctx.add_items(total)
        return f"{total:,} ranges stored" + (f" ({len(errors)} source(s) failed, previous copy kept: {'; '.join(errors)})" if errors else "")


@register
class TrancoFeed(Collector):
    name = "tranco"
    label = "Popular domains (Tranco top 100k)"
    description = ("Research-grade ranking of the most visited sites. The top 10,000 are treated as known-good "
                   "infrastructure in triage unless a blocklist says otherwise.")
    category = "feed"
    interval_seconds = 7 * 24 * 3600
    max_run_seconds = 300

    def run(self, ctx):
        n = noise.refresh_popular()
        ctx.add_items(n)
        return f"{n:,} domains stored"
