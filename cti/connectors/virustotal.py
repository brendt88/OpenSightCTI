"""VirusTotal v3 connector."""
import base64
import ipaddress
from datetime import datetime, timezone

import requests

from ..config import VT_API_KEY
from ..models import Sighting, Relationship
from .. import net
from .base import Connector, register


def query_virustotal(ioc_type: str, ioc_value: str):
    if not VT_API_KEY:
        return None, "VT_API_KEY environment variable is not set."

    headers = {"x-apikey": VT_API_KEY, "accept": "application/json"}

    if ioc_type == "ip":
        endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc_value}"
    elif ioc_type == "domain":
        endpoint = f"https://www.virustotal.com/api/v3/domains/{ioc_value}"
    elif ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc_value.encode("utf-8")).decode("utf-8").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    elif ioc_type == "hash":
        endpoint = f"https://www.virustotal.com/api/v3/files/{ioc_value}"
    else:
        return None, "Unsupported indicator type."

    try:
        resp = net.get("virustotal", endpoint, headers=headers, timeout=12)
        if resp.status_code == 404:
            return None, "Indicator not found in VirusTotal's dataset."
        if resp.status_code == 429:
            return None, "VirusTotal upstream rate limit hit (4 req/min). Wait 60 seconds."
        if resp.status_code != 200:
            return None, f"VirusTotal API error (HTTP {resp.status_code})."

        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        results = attrs.get("last_analysis_results", {})

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total_engines = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "harmless", "undetected"))

        flagging_vendors = sorted(
            [
                {"engine": engine, "result": details.get("result")}
                for engine, details in results.items()
                if details.get("category") in ("malicious", "suspicious")
            ],
            key=lambda x: x["engine"].lower()
        )

        verdict = "MALICIOUS" if malicious >= 3 else ("SUSPICIOUS" if (malicious > 0 or suspicious > 0) else "CLEAN")
        # For a domain: the address VirusTotal saw in DNS. The app does not ask DNS itself, because the owner of the
        # domain could see that question.
        serving_ip = attrs.get("last_serving_ip_address") or next(
            (r["value"] for r in attrs.get("last_dns_records") or [] if r.get("type") == "A" and _is_public_ip(r.get("value"))), None)

        if ioc_type == "hash":
            context_label = f"{attrs.get('meaningful_name', 'Unknown file')} ({attrs.get('type_description', 'File')})"
        elif ioc_type == "url":
            context_label = f"Serving IP: {serving_ip}" if serving_ip else "N/A"
        else:
            context_label = attrs.get("as_owner", attrs.get("registrar", "N/A"))

        creation_ts = attrs.get("creation_date")
        creation_str = (
            datetime.fromtimestamp(creation_ts, tz=timezone.utc).strftime("%Y-%m-%d")
            if isinstance(creation_ts, (int, float))
            else "N/A"
        )

        return {
            "verdict": verdict,
            "malicious": malicious,
            "suspicious": suspicious,
            "total_engines": total_engines,
            "reputation": attrs.get("reputation", 0),
            "as_owner": context_label,
            "country": attrs.get("magic", "N/A") if ioc_type == "hash" else attrs.get("country", "N/A"),
            "serving_ip": serving_ip,
            "registrar": attrs.get("registrar", "N/A"),
            "creation_date": creation_str,
            "whois_raw": attrs.get("whois", ""),
            "tags": [t.lower() for t in attrs.get("tags", [])],
            "flagging_vendors": flagging_vendors,
        }, None

    except requests.RequestException as exc:
        return None, f"Network error connecting to VirusTotal: {str(exc)}"


def _is_public_ip(value) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return not (ip.is_private or ip.is_loopback or ip.is_reserved)
    except (ValueError, TypeError):
        return False


@register
class VirusTotalConnector(Connector):
    name = "virustotal"
    label = "VirusTotal"
    supported_types = frozenset({"ip", "domain", "url", "hash"})

    def is_configured(self):
        return bool(VT_API_KEY)

    def lookup(self, ioc_type, value):
        data, err = query_virustotal(ioc_type, value)
        if err:
            return {"available": False, "error": err, "not_found": err.startswith("Indicator not found")}
        data["available"] = True
        return data

    def verdict(self, result):
        return result.get("verdict")

    def sightings(self, ioc_type, value, result):
        context = f"{result.get('malicious', 0)}/{result.get('total_engines', 0)} engines flagged"
        labels = sorted({v["result"] for v in result.get("flagging_vendors", []) if v.get("result")})
        if labels:
            context += " | " + ", ".join(labels[:4])
        return [Sighting(source=self.name, kind="assessment", verdict=result.get("verdict"), context=context)]

    def relationships(self, ioc_type, value, result):
        serving_ip = result.get("serving_ip")
        if ioc_type in ("url", "domain") and _is_public_ip(serving_ip):
            return [Relationship(ioc_type, value, "served_from", "ip", serving_ip, self.name)]
        return []
