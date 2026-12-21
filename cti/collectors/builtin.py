"""Built-in system jobs that run through the collector framework."""
from ..vulns import refresh_kev_if_stale, kev_catalog_size
from .base import Collector, register
from .store import get_retention_days, prune


@register
class KEVCatalogCollector(Collector):
    name = "cisa_kev"
    label = "CISA KEV catalog"
    description = ("Downloads CISA's Known Exploited Vulnerabilities catalog daily, so CVE prioritization "
                   "never has to wait for it during a lookup.")
    interval_seconds = 86400
    system = True

    def run(self, ctx):
        error = refresh_kev_if_stale(force=True)
        if error:
            raise RuntimeError(error)
        size = kev_catalog_size()
        ctx.add_items(size)
        return f"{size} exploited CVEs in catalog"


@register
class TLDListCollector(Collector):
    name = "iana_tlds"
    label = "IANA top-level domain list"
    description = ("Downloads the official list of valid domain endings weekly, so indicator extraction can tell "
                   "real domains (evil.top) from look-alikes (readme.txt, obj.method).")
    interval_seconds = 7 * 86400
    system = True

    def run(self, ctx):
        from ..extract import refresh_tlds
        n = refresh_tlds()
        ctx.add_items(n)
        return f"{n} valid top-level domains"


@register
class HousekeepingCollector(Collector):
    name = "housekeeping"
    label = "Housekeeping"
    description = ("Applies the retention policy: deletes raw collected posts/articles older than the "
                   "retention window (extracted indicators and sightings are kept) and trims run history.")
    network = False
    interval_seconds = 86400
    system = True

    def run(self, ctx):
        days = get_retention_days()
        removed = prune(days)
        ctx.add_items(removed["documents"])
        policy = f"keep {days} days" if days > 0 else "keep forever"
        return f"Removed {removed['documents']} old document(s), {removed['runs']} old run log(s) ({policy})"
