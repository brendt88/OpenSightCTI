"""Local blocklist matching as a lookup source: instant, no network, no quota."""
from ..feeds import match_many, describe, feed_counts
from ..models import Sighting
from .base import Connector, register


@register
class LocalFeedsConnector(Connector):
    name = "blocklists"
    label = "Blocklists (local)"
    supported_types = frozenset({"ip", "domain", "url", "hash"})

    def lookup(self, ioc_type, value):
        if not any(feed_counts().values()):
            return {"available": True, "found": False,
                    "note": "No blocklists downloaded yet: run them from the Collection page"}
        matches = match_many([(ioc_type, value)]).get((ioc_type, value), [])
        return {"available": True, "found": bool(matches), "matches": matches}

    def verdict(self, result):
        if any(m["verdict"] == "MALICIOUS" for m in result.get("matches", [])):
            return "MALICIOUS"
        return None

    def summarize(self, result):
        rows = []
        for m in result.get("matches", []):
            level = "danger" if m["verdict"] == "MALICIOUS" else ("warn" if m["how"] == "hosts_listed_urls" else "info")
            rows.append({"label": m["label"], "value": describe(m).split(": ", 1)[-1], "level": level})
        if any(not m["is_evidence"] for m in result.get("matches", [])):
            rows.append({"label": "Note", "value": "Hosting a listed URL is context only: shared platforms host abuse without being malicious",
                         "level": "muted"})
        return rows

    def sightings(self, ioc_type, value, result):
        return [
            Sighting(source=f"feed:{m['feed']}", kind="report", verdict=m["verdict"], context=describe(m),
                     source_ref=m["how"], observed_at=m.get("first_seen"))
            for m in result.get("matches", [])
        ]
