"""AbuseIPDB connector: crowd-sourced IP abuse reports (free: 1,000 checks/day)."""
import requests

from ..config import ABUSEIPDB_API_KEY
from ..models import Sighting
from .. import net
from .base import Connector, register


@register
class AbuseIPDBConnector(Connector):
    name = "abuseipdb"
    label = "AbuseIPDB"
    supported_types = frozenset({"ip"})
    URL = "https://api.abuseipdb.com/api/v2/check"

    def is_configured(self):
        return bool(ABUSEIPDB_API_KEY)

    def lookup(self, ioc_type, value):
        try:
            resp = net.get(self.name, self.URL,
                           params={"ipAddress": value, "maxAgeInDays": 90},
                           headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"})
            if resp.status_code in (401, 403):
                return {"available": False, "error": f"AbuseIPDB rejected the API key (HTTP {resp.status_code})"}
            if resp.status_code == 429:
                return {"available": False, "error": "AbuseIPDB rate limited (daily quota reached)"}
            if resp.status_code != 200:
                return {"available": False, "error": f"AbuseIPDB API error (HTTP {resp.status_code})"}
            d = resp.json().get("data", {})
        except requests.RequestException as exc:
            return {"available": False, "error": str(exc)}
        except ValueError:
            return {"available": False, "error": "AbuseIPDB returned invalid JSON"}

        return {
            "available": True,
            "found": bool(d.get("totalReports") or d.get("isWhitelisted")),   # "known benign" is an answer too
            "score": d.get("abuseConfidenceScore", 0),
            "total_reports": d.get("totalReports", 0),
            "distinct_reporters": d.get("numDistinctUsers", 0),
            "last_reported": (d.get("lastReportedAt") or "")[:10] or None,
            "country": d.get("countryCode"),
            "usage_type": d.get("usageType"),
            "isp": d.get("isp"),
            "domain": d.get("domain"),
            "is_tor": bool(d.get("isTor")),
            "whitelisted": bool(d.get("isWhitelisted")),
        }

    def verdict(self, result):
        if result.get("whitelisted"):
            return "CLEAN"
        score = result.get("score") or 0
        if score >= 75:
            return "MALICIOUS"
        if score >= 25:
            return "SUSPICIOUS"
        return "CLEAN" if not result.get("total_reports") else None

    def summarize(self, result):
        score = result.get("score") or 0
        rows = [
            {"label": "Abuse confidence", "value": f"{score}%",
             "level": "danger" if score >= 75 else ("warn" if score >= 25 else "ok")},
            {"label": "Reports (90 days)", "value": f"{result.get('total_reports', 0)} from {result.get('distinct_reporters', 0)} reporter(s)"},
            {"label": "Last reported", "value": result.get("last_reported") or "Never"},
            {"label": "Usage type / ISP", "value": f"{result.get('usage_type') or 'N/A'} / {result.get('isp') or 'N/A'}"},
        ]
        if result.get("is_tor"):
            rows.append({"label": "Tor exit node", "value": "Yes", "level": "warn"})
        if result.get("whitelisted"):
            rows.append({"label": "Whitelisted", "value": "Yes (known benign)", "level": "ok"})
        return rows

    def sightings(self, ioc_type, value, result):
        ctx = (f"Abuse confidence {result.get('score', 0)}% | {result.get('total_reports', 0)} report(s) "
               f"from {result.get('distinct_reporters', 0)} reporter(s)")
        if result.get("is_tor"):
            ctx += " | Tor exit"
        return [Sighting(source=self.name, kind="assessment", verdict=self.verdict(result), context=ctx,
                         observed_at=result.get("last_reported"))]
