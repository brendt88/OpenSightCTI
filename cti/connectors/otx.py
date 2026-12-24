"""AlienVault OTX connector."""
import re
from urllib.parse import quote

import requests

from ..config import OTX_API_KEY
from ..models import Sighting
from .. import net
from .base import Connector, register


_NO_NAME = re.compile(r"\s*(?:unknown|unspecified|unattributed|unidentified|none|n/?a|tbd|-+)\b", re.I)


def named_actors(names) -> list:
    """Real actor names only. People also type "Unknown APT Group(s)" there, which attributes it to nobody."""
    return sorted({n.strip() for n in names or [] if n and n.strip() and not _NO_NAME.match(n)})


def query_alienvault_otx(ioc_type: str, ioc_value: str):
    if not OTX_API_KEY:
        return {"available": False, "error": "OTX_API_KEY not configured in .env"}

    headers = {"X-OTX-API-KEY": OTX_API_KEY, "Accept": "application/json"}

    if ioc_type == "ip":
        ip_ver = "IPv6" if ":" in ioc_value else "IPv4"
        general_url = f"https://otx.alienvault.com/api/v1/indicators/{ip_ver}/{ioc_value}/general"
    elif ioc_type == "domain":
        general_url = f"https://otx.alienvault.com/api/v1/indicators/domain/{ioc_value}/general"
    elif ioc_type == "url":
        encoded_url = quote(ioc_value, safe="")
        general_url = f"https://otx.alienvault.com/api/v1/indicators/url/{encoded_url}/general"
    elif ioc_type == "hash":
        general_url = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc_value}/general"
    else:
        return {"available": False, "error": "Unsupported indicator type."}

    try:
        resp = net.get("otx", general_url, headers=headers, timeout=12)
        if resp.status_code == 404:
            return {
                "available": True, "verdict": "CLEAN", "pulse_count": 0,
                "pulses": [], "adversaries": [], "malware_families": [],
                "tags": [], "av_detections": [], "yara_detections": [],
                "file_score": None, "whitelisted": False,
                "country": "N/A", "asn": "N/A",
            }
        if resp.status_code != 200:
            return {"available": False, "error": f"AlienVault OTX API error (HTTP {resp.status_code})"}

        data = resp.json()
        pulse_info = data.get("pulse_info", {})
        pulse_count = pulse_info.get("count", 0)
        raw_pulses = pulse_info.get("pulses", [])

        validations = data.get("validation", [])
        whitelisted = any(v.get("source") == "whitelist" for v in validations if isinstance(v, dict))

        file_score = None
        av_detections = []
        yara_detections = []

        if ioc_type == "hash":
            analysis_url = f"https://otx.alienvault.com/api/v1/indicators/file/{ioc_value}/analysis"
            a_resp = net.get("otx", analysis_url, headers=headers, timeout=12)
            if a_resp.status_code == 200:
                analysis = a_resp.json().get("analysis", {})
                info_results = analysis.get("info", {}).get("results", {})
                file_score = info_results.get("score")

                plugins = analysis.get("plugins", {})
                for plugin_name, plugin_data in plugins.items():
                    if not isinstance(plugin_data, dict):
                        continue
                    p_results = plugin_data.get("results", {})
                    if not isinstance(p_results, dict):
                        continue

                    if "yara" in plugin_name.lower():
                        for match in p_results.get("detection", []):
                            rule = match.get("rule_name") if isinstance(match, dict) else str(match)
                            if rule:
                                yara_detections.append(rule)
                    elif p_results.get("detection"):
                        det = p_results.get("detection")
                        if isinstance(det, str):
                            av_detections.append(f"{plugin_name}: {det}")

        adversaries = named_actors({p.get("adversary") for p in raw_pulses})
        malware_families = sorted({
            mf.get("display_name") if isinstance(mf, dict) else str(mf)
            for p in raw_pulses
            for mf in p.get("malware_families", [])
            if mf
        })
        all_tags = sorted({
            tag.lower()
            for p in raw_pulses
            for tag in p.get("tags", [])
            if tag
        })

        formatted_pulses = [
            {
                "id": p.get("id", ""),
                "name": p.get("name", "Untitled Pulse"),
                "created": (p.get("created") or "")[:10],
                "adversary": p.get("adversary") or "Unspecified",
                "tags": p.get("tags", [])[:5],
            }
            for p in raw_pulses
        ]

        if whitelisted:
            verdict = "CLEAN"
        elif (file_score is not None and file_score >= 7) or pulse_count >= 3 or (av_detections and yara_detections):
            verdict = "MALICIOUS"
        elif (file_score is not None and file_score >= 4) or pulse_count > 0 or av_detections or yara_detections:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return {
            "available": True,
            "verdict": verdict,
            "pulse_count": pulse_count,
            "pulses": formatted_pulses,
            "adversaries": adversaries,
            "malware_families": malware_families,
            "tags": all_tags,
            "file_score": file_score,
            "av_detections": sorted(set(av_detections)),
            "yara_detections": sorted(set(yara_detections)),
            "whitelisted": whitelisted,
            "country": data.get("country_code") or data.get("country_name") or "N/A",
            "asn": data.get("asn") or "N/A",
        }
    except requests.RequestException as exc:
        return {"available": False, "error": f"OTX connection error: {str(exc)}"}


MAX_PULSE_SIGHTINGS = 50


@register
class OTXConnector(Connector):
    name = "otx"
    label = "AlienVault OTX"
    supported_types = frozenset({"ip", "domain", "url", "hash"})

    def is_configured(self):
        return bool(OTX_API_KEY)

    def lookup(self, ioc_type, value):
        return query_alienvault_otx(ioc_type, value)

    def verdict(self, result):
        return result.get("verdict")

    def sightings(self, ioc_type, value, result):
        if result.get("whitelisted"):
            return [Sighting(source=self.name, kind="assessment", verdict="CLEAN",
                             context=f"Whitelisted benign infrastructure ({result.get('pulse_count', 0)} collateral pulses suppressed)")]

        parts = [f"{result.get('pulse_count', 0)} pulse(s)"]
        if result.get("file_score") is not None:
            parts.append(f"file score {result['file_score']}/10")
        if result.get("malware_families"):
            parts.append("malware: " + ", ".join(result["malware_families"][:3]))
        if result.get("adversaries"):
            parts.append("actor: " + ", ".join(result["adversaries"][:3]))
        out = [Sighting(source=self.name, kind="assessment", verdict=result.get("verdict"), context=" | ".join(parts))]

        # Each pulse is a separate published report referencing this indicator
        for p in result.get("pulses", [])[:MAX_PULSE_SIGHTINGS]:
            ctx = p.get("name", "Untitled Pulse")
            if p.get("adversary") and p["adversary"] != "Unspecified":
                ctx += f" (adversary: {p['adversary']})"
            out.append(Sighting(
                source=self.name, kind="report", context=ctx,
                source_ref=f"pulse:{p.get('id') or p.get('name', '')}",
                observed_at=p.get("created") or None,
            ))
        return out
