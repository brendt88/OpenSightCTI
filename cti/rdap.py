"""Who owns an address, asked straight from the registries (RDAP, the modern WHOIS).

Only a fallback: used when the WHOIS text from VirusTotal is missing or stops at the regional registry
("Allocated to LACNIC", then "Connection refused"). Free, no key. The registry sees the address that is looked
up and nothing else about the case. Only the organisation is kept, never the named contact persons.
"""
import ipaddress
import json
import re
from urllib.parse import urlparse

from . import connectivity, net

START = "https://rdap.arin.net/registry/ip/"   # ARIN forwards to the right registry for the rest of the world
REGISTRIES = {"arin": "ARIN (North America)", "lacnic": "LACNIC (Latin America)", "ripe": "RIPE NCC (Europe, Middle East)",
              "apnic": "APNIC (Asia Pacific)", "afrinic": "AFRINIC (Africa)"}

_ONLY_REGISTRY = re.compile(r"(?im)^NetType:.*\b(?:allocated|transferred) to\b")
# "Not ours, ask another registry" records. They look complete (inetnum, country), but describe nobody
_PLACEHOLDER = re.compile(r"(?im)not allocated by (?:apnic|ripe|afrinic|arin|lacnic)|APNIC-PLACEHOLDER|IRT-STUB-AP"
                          r"|^netname:\s*(?:(?:LACNIC|RIPE|ARIN|AFRINIC|APNIC|IANA)[\w-]*-(?:CIDR-)?BLOCK|NON-RIPE-NCC-MANAGED|IANA-BLK)"
                          r"|^(?:descr|remarks):\s*(?:IPv4 address block not managed by|.{0,80}not registered in the )")
_OWNER = re.compile(r"(?im)^(?:inet6?num|owner|org-name)\s*:|^NetType:\s*(?:direct|reassign|realloc)")
_FAILED = re.compile(r"(?i)socket not responding|connection (?:refused|reset|timed out)|timed? ?out|(?:quota|limit|rate) exceeded"
                     r"|access denied|unable to connect|temporarily unavailable")


def incomplete(kind: str, whois: dict) -> bool:
    """True when the saved WHOIS cannot say who owns it."""
    raw = (whois.get("raw") or "").strip()
    if kind == "ip":
        if not raw:
            return True
        if _PLACEHOLDER.search(raw):
            return True
        return not _OWNER.search(raw) and bool(_ONLY_REGISTRY.search(raw) or _FAILED.search(raw))
    if kind in ("domain", "url"):
        return all(whois.get(k) in (None, "", "N/A") for k in ("registrar", "creation_date")) \
            and (not raw or bool(_FAILED.search(raw)))
    return False


def _card(entity) -> dict:
    out = {}
    for item in (entity.get("vcardArray") or [None, []])[1] or []:
        if isinstance(item, list) and len(item) > 3:
            out.setdefault(item[0], item)
    return out


def _text(v) -> str:
    return re.sub(r"\s+", " ", v.replace('"', "")).strip()[:200] if isinstance(v, str) else ""


def parse_ip(d: dict) -> dict:
    owner = country = ""
    for ent in d.get("entities") or []:
        card = _card(ent)
        if "registrant" in (ent.get("roles") or []) and (card.get("kind") or [None] * 4)[3] == "org" and not owner:
            owner = _text((card.get("fn") or [None] * 4)[3])
            adr = card.get("adr")
            if adr:
                parts = adr[3] if isinstance(adr[3], list) else []
                last = _text(parts[-1]) if parts else ""
                label = (adr[1] or {}).get("label", "") if isinstance(adr[1], dict) else ""
                country = last or _text(str(label).strip().splitlines()[-1] if str(label).strip() else "")
    if not owner:   # APNIC puts the organisation in the remarks
        for rem in d.get("remarks") or []:
            desc = rem.get("description") or []
            if rem.get("title") == "description" and desc:
                owner = _text(desc[0])
                break
    dates = {e.get("eventAction"): str(e.get("eventDate") or "")[:10] for e in d.get("events") or []}
    start, end = _text(d.get("startAddress")), _text(d.get("endAddress"))
    return {"owner": owner or _text(d.get("name")), "country": _text(d.get("country")) or country,
            "range": f"{start} - {end}" if start and end else _text(d.get("handle")),
            "registered": dates.get("registration", ""), "changed": dates.get("last changed", "")}


def lookup_ip(ip: str) -> dict:
    """{'owner', 'country', 'range', 'registered', 'changed', 'registry'} or {'error'}. Never raises."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return {"error": "not a public address"}
        resp = net.get_public("rdap", START + ip, max_bytes=1_000_000, timeout=10, headers={"Accept": "application/rdap+json"})
        if resp.status_code != 200:
            return {"error": f"the registry answered HTTP {resp.status_code}"}
        out = parse_ip(json.loads(resp.content))
        if not out["owner"]:
            return {"error": "the registry has no owner on record"}
        host = urlparse(resp.final_url).hostname or ""
        out["registry"] = next((v for k, v in REGISTRIES.items() if k in host), host)
        return out
    except Exception as exc:   # a missing owner must never break the lookup
        return {"error": f"the registry could not be reached ({net.redact(exc)[:80]})"}


def complete(kind: str, value: str, report: dict) -> bool:
    """Fill the gap in report["whois"] if there is one. True when something was added."""
    whois = report.setdefault("whois", {})
    if connectivity.is_offline() or report.get("offline") or whois.get("rdap") or not incomplete(kind, whois):
        return False
    host = (urlparse(value).hostname or "") if kind == "url" else value
    try:
        ipaddress.ip_address(host)
        found = lookup_ip(host)
    except ValueError:
        if kind == "ip" or not host:
            return False
        from .noise import domain_age
        info = domain_age(host, network=True) or {"error": "the registry could not be asked"}
        if info.get("created") or info.get("registrar"):
            found = {"domain": info["domain"], "registrar": _text(info.get("registrar")), "registered": info.get("created") or ""}
            whois["registrar"] = found["registrar"] or "N/A"
            whois["creation_date"] = found["registered"] or "N/A"
            vt = report.get("vt") or {}
            if kind == "domain":   # also used for the figures at the top and the "registered N days ago" score
                for k in ("registrar", "creation_date"):
                    if vt.get(k) in (None, "", "N/A"):
                        vt[k] = whois[k]
        else:
            found = {"error": info.get("error") or "no answer"}
    if "error" in found:
        whois["rdap_error"] = found["error"]
        return False
    whois.pop("rdap_error", None)
    whois["rdap"], whois["available"] = found, True
    return True
