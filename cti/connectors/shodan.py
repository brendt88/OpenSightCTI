"""Shodan InternetDB connector (free, keyless)."""
import ipaddress

import requests

from ..config import DOMAIN_REGEX
from ..models import Sighting, Relationship
from .. import net
from .base import Connector, register


def query_shodan_internetdb(target_ip: str):
    if not target_ip:
        return {"available": False, "reason": "No target IP available for Shodan lookup."}

    try:
        ip_obj = ipaddress.ip_address(target_ip)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved:
            return {"available": False, "reason": "Private or reserved IP skipped."}
    except ValueError:
        return {"available": False, "reason": "Invalid IP format."}

    try:
        resp = net.get("shodan", f"https://internetdb.shodan.io/{target_ip}", timeout=8)
        if resp.status_code == 404:
            return {
                "available": True,
                "target_ip": target_ip,
                "ports": [],
                "hostnames": [],
                "cpes": [],
                "vulns": [],
                "tags": [],
            }
        if resp.status_code != 200:
            return {"available": False, "reason": f"Shodan InternetDB HTTP {resp.status_code}"}

        data = resp.json()
        return {
            "available": True,
            "target_ip": target_ip,
            "ports": sorted(data.get("ports", [])),
            "hostnames": data.get("hostnames", []),
            "cpes": data.get("cpes", []),
            "vulns": sorted(data.get("vulns", []), reverse=True),
            "tags": data.get("tags", []),
        }
    except requests.RequestException as exc:
        return {"available": False, "reason": f"Shodan connection error: {str(exc)}"}


@register
class ShodanConnector(Connector):
    name = "shodan"
    label = "Shodan InternetDB"
    supported_types = frozenset({"ip"})

    def lookup(self, ioc_type, value):
        return query_shodan_internetdb(value)

    def sightings(self, ioc_type, value, result):
        # Shodan may have been queried for a domain's resolved IP, so attach to target_ip
        target_ip = result.get("target_ip")
        if not target_ip:
            return []
        ports = result.get("ports", [])
        vulns = result.get("vulns", [])
        context = f"{len(ports)} open port(s)"
        if ports:
            context += " (" + ", ".join(str(p) for p in ports[:8]) + (", ..." if len(ports) > 8 else "") + ")"
        context += f" | {len(vulns)} CVE(s)"
        intel = result.get("vuln_intel") or {}
        if intel.get("kev_count"):
            context += f" ({intel['kev_count']} in CISA KEV)"
        if result.get("tags"):
            context += " | tags: " + ", ".join(result["tags"][:4])
        return [Sighting(source=self.name, kind="assessment", context=context,
                         ioc_type="ip", ioc_value=target_ip)]

    def relationships(self, ioc_type, value, result):
        target_ip = result.get("target_ip")
        if not target_ip:
            return []
        return [
            Relationship("ip", target_ip, "has_hostname", "domain", h.lower().rstrip("."), self.name)
            for h in result.get("hostnames", [])[:20]
            if DOMAIN_REGEX.match(h.lower().rstrip("."))
        ]
