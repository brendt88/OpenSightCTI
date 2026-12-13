"""urlscan.io connector: SEARCH existing public scans only (never submits).

Submitting a scan publicly can tip off an adversary and leak sensitive URLs, so this connector
is read-only by design. Works without a key; uses URLSCAN_API_KEY if one is added later.
"""
import ipaddress
from urllib.parse import urlparse

import requests

from ..config import URLSCAN_API_KEY, DOMAIN_REGEX
from ..models import Sighting, Relationship
from .. import net
from .base import Connector, register

MAX_RESULTS = 10


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _public_ip(value):
    try:
        ip = ipaddress.ip_address(value)
        return not (ip.is_private or ip.is_loopback or ip.is_reserved)
    except (ValueError, TypeError):
        return False


@register
class URLscanConnector(Connector):
    name = "urlscan"
    label = "urlscan.io"
    supported_types = frozenset({"ip", "domain", "url", "hash"})
    URL = "https://urlscan.io/api/v1/search/"

    def lookup(self, ioc_type, value):
        if ioc_type == "ip":
            query = f"page.ip:{_quote(value)}"
        elif ioc_type == "domain":
            query = f"task.domain:{_quote(value)} OR page.domain:{_quote(value)}"
        elif ioc_type == "url":
            query = f"task.url:{_quote(value)} OR page.url:{_quote(value)}"
        elif len(value) == 64:
            query = f"hash:{value}"
        else:
            return {"available": True, "found": False, "note": "urlscan hash search requires SHA256"}

        headers = {"Accept": "application/json"}
        if URLSCAN_API_KEY:
            headers["API-Key"] = URLSCAN_API_KEY
        try:
            resp = net.get(self.name, self.URL, params={"q": query, "size": MAX_RESULTS}, headers=headers)
            if resp.status_code == 429:
                return {"available": False, "error": "urlscan.io rate limited (HTTP 429)"}
            if resp.status_code != 200:
                return {"available": False, "error": f"urlscan.io search error (HTTP {resp.status_code})"}
            raw = resp.json().get("results", [])
        except requests.RequestException as exc:
            return {"available": False, "error": str(exc)}
        except ValueError:
            return {"available": False, "error": "urlscan.io returned invalid JSON"}

        scans = []
        for r in raw[:MAX_RESULTS]:
            task, page = r.get("task") or {}, r.get("page") or {}
            scan_id = r.get("_id")
            if not scan_id:
                continue
            scans.append({
                "id": scan_id,
                "date": (task.get("time") or "")[:10] or None,
                "task_url": task.get("url"),
                "page_url": page.get("url"),
                "domain": (page.get("domain") or "").lower() or None,
                "ip": page.get("ip"),
                "country": page.get("country"),
                "asn": page.get("asnname") or page.get("asn"),
                "status": page.get("status"),
            })

        return {
            "available": True,
            "found": bool(scans),
            "scans": scans,
            "ips": sorted({s["ip"] for s in scans if s["ip"]}),
            "countries": sorted({s["country"] for s in scans if s["country"]}),
            "domains": sorted({s["domain"] for s in scans if s["domain"]}),
        }

    def summarize(self, result):
        scans = result.get("scans", [])
        rows = [
            {"label": "Public scans found", "value": f"{len(scans)}" + (" (showing latest)" if len(scans) >= MAX_RESULTS else "")},
            {"label": "Latest scan", "value": scans[0]["date"] if scans else "N/A"},
            {"label": "Hosting IPs observed", "value": ", ".join(result.get("ips", [])[:6]) or "N/A", "level": "info"},
            {"label": "Countries", "value": ", ".join(result.get("countries", [])) or "N/A"},
        ]
        if len(result.get("domains", [])) > 1:
            rows.append({"label": "Final page domains", "value": ", ".join(result["domains"][:6]), "level": "warn"})
        if scans:
            rows.append({"label": "Reference", "value": "Latest scan on urlscan.io (screenshot, DOM, requests)",
                         "href": f"https://urlscan.io/result/{scans[0]['id']}/"})
        return rows

    def sightings(self, ioc_type, value, result):
        out = []
        for s in result.get("scans", []):
            # A hash match means the file was loaded as a resource by that page, not that the page is the file
            ctx = f"{'Loaded as page resource on' if ioc_type == 'hash' else 'Scanned'} {s['task_url'] or '?'}"
            if s.get("domain"):
                ctx += f" -> {s['domain']}"
            details = ", ".join(str(x) for x in (s.get("ip"), s.get("country"), s.get("asn")) if x)
            if details:
                ctx += f" ({details})"
            out.append(Sighting(source=self.name, kind="report", context=ctx,
                                source_ref=f"scan:{s['id']}", observed_at=s.get("date")))
        return out

    def relationships(self, ioc_type, value, result):
        # Only record links that involve the queried indicator itself. Search results can include
        # unrelated pages (e.g. every site that loaded a common file), which would pollute the graph.
        if ioc_type == "hash":
            return []
        rels = []
        for s in result.get("scans", []):
            domain, ip = s.get("domain"), s.get("ip")
            involves_query = (
                (ioc_type == "domain" and domain == value)
                or (ioc_type == "ip" and ip == value)
                or (ioc_type == "url" and s.get("task_url") == value)
            )
            if involves_query and domain and _public_ip(ip) and DOMAIN_REGEX.match(domain):
                rels.append(Relationship("domain", domain, "resolves_to", "ip", ip, self.name))
            if ioc_type == "url" and s.get("task_url") == value and s.get("page_url") and s["page_url"] != value:
                if urlparse(s["page_url"]).scheme in ("http", "https"):
                    rels.append(Relationship("url", value, "redirects_to", "url", s["page_url"], self.name))
        return rels
