"""GreyNoise Community connector: is this IP mass-scanning the internet, or a known benign service?

Works without a key (low daily allowance); uses GREYNOISE_API_KEY if one is added later.
Key value for analysts: suppresses false positives from opportunistic scanners and big SaaS/CDN IPs.
"""
import requests

from ..config import GREYNOISE_API_KEY
from ..models import Sighting
from .. import net
from .base import Connector, register


@register
class GreyNoiseConnector(Connector):
    name = "greynoise"
    label = "GreyNoise"
    supported_types = frozenset({"ip"})
    URL = "https://api.greynoise.io/v3/community/{ip}"

    def lookup(self, ioc_type, value):
        headers = {"Accept": "application/json"}
        if GREYNOISE_API_KEY:
            headers["key"] = GREYNOISE_API_KEY
        try:
            resp = net.get(self.name, self.URL.format(ip=value), headers=headers)
            if resp.status_code == 404:  # documented: IP not observed by GreyNoise
                return {"available": True, "found": False, "message": "Not observed scanning the internet"}
            if resp.status_code == 429:
                return {"available": False, "error": "GreyNoise community rate limit reached (keyless allowance)"}
            if resp.status_code in (401, 403):
                return {"available": False, "error": f"GreyNoise rejected the request (HTTP {resp.status_code})"}
            if resp.status_code != 200:
                return {"available": False, "error": f"GreyNoise API error (HTTP {resp.status_code})"}
            d = resp.json()
        except requests.RequestException as exc:
            return {"available": False, "error": str(exc)}
        except ValueError:
            return {"available": False, "error": "GreyNoise returned invalid JSON"}

        return {
            "available": True,
            "found": bool(d.get("noise") or d.get("riot")),
            "noise": bool(d.get("noise")),
            "riot": bool(d.get("riot")),
            "classification": d.get("classification") or "unknown",
            "name": d.get("name"),
            "last_seen": d.get("last_seen"),
            "link": d.get("link"),
        }

    def verdict(self, result):
        if result.get("riot") or result.get("classification") == "benign":
            return "CLEAN"
        if result.get("classification") == "malicious":
            return "SUSPICIOUS"  # opportunistic mass scanning: hostile but not targeted
        return None

    def summarize(self, result):
        rows = [
            {"label": "Internet scanner (noise)", "value": "Yes" if result.get("noise") else "No",
             "level": "warn" if result.get("noise") else None},
            {"label": "Known benign service (RIOT)", "value": f"Yes ({result.get('name') or 'unnamed'})" if result.get("riot") else "No",
             "level": "ok" if result.get("riot") else None},
            {"label": "Classification", "value": result.get("classification", "unknown"),
             "level": {"malicious": "danger", "benign": "ok"}.get(result.get("classification"))},
        ]
        if result.get("name") and not result.get("riot"):
            rows.append({"label": "Actor / service", "value": result["name"]})
        if result.get("last_seen"):
            rows.append({"label": "Last seen", "value": result["last_seen"]})
        link = result.get("link") or ""
        if link.startswith("https://viz.greynoise.io/"):
            rows.append({"label": "Reference", "value": "View on GreyNoise", "href": link})
        return rows

    def sightings(self, ioc_type, value, result):
        if result.get("riot"):
            ctx = f"Known benign business service: {result.get('name') or 'unnamed'}"
        else:
            ctx = f"Mass internet scanner, classification: {result.get('classification')}"
            if result.get("name") and result["name"] != "unknown":
                ctx += f" ({result['name']})"
        return [Sighting(source=self.name, kind="assessment", verdict=self.verdict(result), context=ctx,
                         observed_at=result.get("last_seen"))]
