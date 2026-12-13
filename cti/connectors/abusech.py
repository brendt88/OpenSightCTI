"""abuse.ch connectors (one free Auth-Key covers all three):
  - ThreatFox:     curated IOCs (C2s, payload hosts) with malware family attribution
  - URLhaus:       malware distribution URLs / hosts / payloads
  - MalwareBazaar: malware sample metadata
"""
import requests

from ..config import ABUSECH_AUTH_KEY
from ..models import Sighting, Relationship
from .. import net
from .base import Connector, register

NO_RESULT_STATUSES = ("no_result", "no_results", "hash_not_found", "not_found")
MAX_ITEMS = 25


def _as_list(value):
    if not value:
        return []
    if isinstance(value, str):
        return [value]
    return [v for v in value if v]


class _AbuseChBase(Connector):
    supported_types = frozenset({"ip", "domain", "url", "hash"})

    def is_configured(self):
        return bool(ABUSECH_AUTH_KEY)

    def _headers(self):
        return {"Auth-Key": ABUSECH_AUTH_KEY, "Accept": "application/json"}

    def _post(self, url, **kwargs):
        """POST and return (json_body, error). Normalizes auth/HTTP/no-result handling."""
        resp = net.post(self.name, url, headers=self._headers(), **kwargs)
        if resp.status_code in (401, 403):
            return None, f"{self.label} rejected the Auth-Key (HTTP {resp.status_code})"
        if resp.status_code == 429:
            return None, f"{self.label} rate limited (HTTP 429)"
        if resp.status_code != 200:
            return None, f"{self.label} API error (HTTP {resp.status_code})"
        return resp.json(), None

    def lookup(self, ioc_type, value):
        try:
            return self._lookup(ioc_type, value)
        except requests.RequestException as exc:
            return {"available": False, "error": str(exc)}
        except ValueError:
            return {"available": False, "error": f"{self.label} returned invalid JSON"}

    def _lookup(self, ioc_type, value):
        raise NotImplementedError

    def verdict(self, result):
        return "MALICIOUS" if result.get("found") else None


# --- THREATFOX ---
@register
class ThreatFoxConnector(_AbuseChBase):
    name = "threatfox"
    label = "ThreatFox"
    URL = "https://threatfox-api.abuse.ch/api/v1/"

    def _lookup(self, ioc_type, value):
        if ioc_type == "hash":
            payload = {"query": "search_hash", "hash": value}
        else:
            # ThreatFox stores IPs as "ip:port", so IPs need a non-exact search + filter
            payload = {"query": "search_ioc", "search_term": value, "exact_match": ioc_type != "ip"}

        body, err = self._post(self.URL, json=payload)
        if err:
            return {"available": False, "error": err}
        status = body.get("query_status")
        if status in NO_RESULT_STATUSES:
            return {"available": True, "found": False}
        if status != "ok":
            return {"available": False, "error": f"ThreatFox query_status: {status}"}

        data = body.get("data") if isinstance(body.get("data"), list) else []
        if ioc_type == "ip":
            data = [d for d in data if str(d.get("ioc", "")) == value or str(d.get("ioc", "")).startswith(value + ":")]

        iocs = [{
            "id": d.get("id"),
            "ioc": d.get("ioc"),
            "ioc_type": d.get("ioc_type"),
            "threat_type": d.get("threat_type_desc") or d.get("threat_type"),
            "malware": d.get("malware_printable") or d.get("malware"),
            "confidence": d.get("confidence_level"),
            "first_seen": (d.get("first_seen") or "")[:10] or None,
            "last_seen": (d.get("last_seen") or "")[:10] or None,
            "tags": _as_list(d.get("tags")),
        } for d in data[:MAX_ITEMS]]

        return {
            "available": True,
            "found": bool(iocs),
            "iocs": iocs,
            "malware": sorted({i["malware"] for i in iocs if i["malware"]}),
            "threat_types": sorted({i["threat_type"] for i in iocs if i["threat_type"]}),
            "tags": sorted({t.lower() for i in iocs for t in i["tags"]}),
        }

    def summarize(self, result):
        iocs = result.get("iocs", [])
        first = min((i["first_seen"] for i in iocs if i["first_seen"]), default="N/A")
        rows = [
            {"label": "Malware family", "value": ", ".join(result.get("malware", [])) or "Unattributed", "level": "danger"},
            {"label": "Threat type", "value": ", ".join(result.get("threat_types", [])) or "N/A", "level": "warn"},
            {"label": "IOC entries", "value": f"{len(iocs)} (first seen {first})"},
        ]
        if result.get("tags"):
            rows.append({"label": "Tags", "value": ", ".join(result["tags"][:10])})
        if iocs and iocs[0].get("id"):
            rows.append({"label": "Reference", "value": "View on ThreatFox",
                         "href": f"https://threatfox.abuse.ch/ioc/{iocs[0]['id']}/"})
        return rows

    def sightings(self, ioc_type, value, result):
        out = []
        for i in result.get("iocs", []):
            ctx = f"{i['threat_type'] or 'IOC'}: {i['malware'] or 'unattributed'}"
            if i.get("confidence") is not None:
                ctx += f" (confidence {i['confidence']}%)"
            if i.get("ioc") and i["ioc"] != value:
                ctx += f" as {i['ioc']}"
            out.append(Sighting(source=self.name, kind="report", verdict="MALICIOUS", context=ctx,
                                source_ref=f"ioc:{i.get('id') or i.get('ioc')}", observed_at=i.get("first_seen")))
        return out


# --- URLHAUS ---
@register
class URLhausConnector(_AbuseChBase):
    name = "urlhaus"
    label = "URLhaus"
    BASE = "https://urlhaus-api.abuse.ch/v1/"

    def _lookup(self, ioc_type, value):
        if ioc_type == "url":
            mode, endpoint, form = "url", "url/", {"url": value}
        elif ioc_type in ("ip", "domain"):
            mode, endpoint, form = "host", "host/", {"host": value}
        elif len(value) == 64:
            mode, endpoint, form = "payload", "payload/", {"sha256_hash": value}
        elif len(value) == 32:
            mode, endpoint, form = "payload", "payload/", {"md5_hash": value}
        else:
            return {"available": True, "found": False, "note": "URLhaus only indexes MD5/SHA256 payloads"}

        body, err = self._post(self.BASE + endpoint, data=form)
        if err:
            return {"available": False, "error": err}
        status = body.get("query_status")
        if status in NO_RESULT_STATUSES:
            return {"available": True, "found": False}
        if status != "ok":
            return {"available": False, "error": f"URLhaus query_status: {status}"}

        result = {"available": True, "found": True, "mode": mode, "urls": [], "payloads": []}
        if mode == "url":
            result.update({
                "threat": body.get("threat"),
                "url_status": body.get("url_status"),
                "first_seen": (body.get("date_added") or "")[:10] or None,
                "tags": _as_list(body.get("tags")),
                "reference": body.get("urlhaus_reference"),
                "blacklists": {k: v for k, v in (body.get("blacklists") or {}).items() if v and v != "not listed"},
                "payloads": [{
                    "sha256": p.get("response_sha256"),
                    "file_type": p.get("file_type"),
                    "signature": p.get("signature"),
                    "first_seen": (p.get("firstseen") or "")[:10] or None,
                } for p in (body.get("payloads") or [])[:MAX_ITEMS] if p.get("response_sha256")],
            })
        else:
            urls = [{
                "url": u.get("url"),
                "status": u.get("url_status"),
                "threat": u.get("threat"),
                "first_seen": (u.get("date_added") or u.get("firstseen") or "")[:10] or None,
                "tags": _as_list(u.get("tags")),
            } for u in (body.get("urls") or [])[:MAX_ITEMS] if u.get("url")]
            result.update({
                "urls": urls,
                "url_count": int(body.get("url_count") or len(urls)),
                "online_count": sum(1 for u in urls if u["status"] == "online"),
                "first_seen": (body.get("firstseen") or "")[:10] or None,
                "threat": ", ".join(sorted({u["threat"] for u in urls if u["threat"]})) or None,
                "tags": sorted({t.lower() for u in urls for t in u["tags"]}),
                "signature": body.get("signature"),
                "file_type": body.get("file_type"),
                "reference": (body.get("urls") or [{}])[0].get("urlhaus_reference") if mode == "host" else None,
                "blacklists": {k: v for k, v in (body.get("blacklists") or {}).items() if v and v != "not listed"},
            })
        return result

    def summarize(self, result):
        rows = []
        if result.get("mode") == "url":
            status = result.get("url_status") or "unknown"
            rows.append({"label": "URL status", "value": status, "level": "danger" if status == "online" else "warn"})
            rows.append({"label": "Threat", "value": result.get("threat") or "N/A", "level": "danger"})
            if result.get("payloads"):
                sigs = sorted({p["signature"] for p in result["payloads"] if p.get("signature")})
                rows.append({"label": "Payloads delivered", "value": f"{len(result['payloads'])}" + (f" ({', '.join(sigs[:5])})" if sigs else ""), "level": "danger"})
        else:
            label = "Malware URLs on host" if result.get("mode") == "host" else "Distribution URLs"
            rows.append({"label": label, "value": f"{result.get('url_count', 0)} ({result.get('online_count', 0)} online)",
                         "level": "danger" if result.get("online_count") else "warn"})
            if result.get("signature"):
                rows.append({"label": "Signature", "value": result["signature"], "level": "danger"})
            if result.get("threat"):
                rows.append({"label": "Threat", "value": result["threat"], "level": "warn"})
        if result.get("first_seen"):
            rows.append({"label": "First seen", "value": result["first_seen"]})
        if result.get("tags"):
            rows.append({"label": "Tags", "value": ", ".join(result["tags"][:10])})
        if result.get("blacklists"):
            rows.append({"label": "Blocklists", "value": ", ".join(f"{k}: {v}" for k, v in result["blacklists"].items()), "level": "warn"})
        ref = result.get("reference")
        if ref and str(ref).startswith("https://urlhaus.abuse.ch/"):
            rows.append({"label": "Reference", "value": "View on URLhaus", "href": ref})
        return rows

    def sightings(self, ioc_type, value, result):
        if result.get("mode") == "url":
            ctx = f"Malware URL ({result.get('url_status') or 'status unknown'}): {result.get('threat') or 'unspecified threat'}"
        else:
            ctx = f"{result.get('url_count', 0)} malware URL(s), {result.get('online_count', 0)} online"
            if result.get("signature"):
                ctx += f" | {result['signature']}"
        if result.get("tags"):
            ctx += " | tags: " + ", ".join(result["tags"][:5])
        return [Sighting(source=self.name, kind="report", verdict="MALICIOUS", context=ctx,
                         observed_at=result.get("first_seen"))]

    def relationships(self, ioc_type, value, result):
        rels = []
        if result.get("mode") == "url":
            for p in result.get("payloads", [])[:20]:
                rels.append(Relationship("url", value, "delivers", "hash", p["sha256"].lower(), self.name))
        elif result.get("mode") == "host":
            for u in result.get("urls", [])[:20]:
                rels.append(Relationship("url", u["url"], "hosted_on", ioc_type, value, self.name))
        elif result.get("mode") == "payload":
            for u in result.get("urls", [])[:20]:
                rels.append(Relationship("url", u["url"], "delivers", "hash", value, self.name))
        return rels


# --- MALWAREBAZAAR ---
@register
class MalwareBazaarConnector(_AbuseChBase):
    name = "malwarebazaar"
    label = "MalwareBazaar"
    supported_types = frozenset({"hash"})
    URL = "https://mb-api.abuse.ch/api/v1/"

    def _lookup(self, ioc_type, value):
        body, err = self._post(self.URL, data={"query": "get_info", "hash": value})
        if err:
            return {"available": False, "error": err}
        status = body.get("query_status")
        if status in NO_RESULT_STATUSES:
            return {"available": True, "found": False}
        if status != "ok" or not body.get("data"):
            return {"available": False, "error": f"MalwareBazaar query_status: {status}"}

        d = body["data"][0]
        clamav = (d.get("intelligence") or {}).get("clamav")
        return {
            "available": True,
            "found": True,
            "sha256": d.get("sha256_hash"),
            "file_name": d.get("file_name"),
            "file_type": d.get("file_type"),
            "file_size": d.get("file_size"),
            "signature": d.get("signature"),
            "first_seen": (d.get("first_seen") or "")[:10] or None,
            "last_seen": (d.get("last_seen") or "")[:10] or None,
            "tags": _as_list(d.get("tags")),
            "delivery_method": d.get("delivery_method"),
            "clamav": _as_list(clamav),
        }

    def summarize(self, result):
        rows = [
            {"label": "Signature", "value": result.get("signature") or "Unclassified", "level": "danger"},
            {"label": "File", "value": f"{result.get('file_name') or 'unknown'} ({result.get('file_type') or '?'}, {result.get('file_size') or '?'} bytes)"},
            {"label": "First seen", "value": result.get("first_seen") or "N/A"},
        ]
        if result.get("delivery_method"):
            rows.append({"label": "Delivery", "value": result["delivery_method"], "level": "warn"})
        if result.get("tags"):
            rows.append({"label": "Tags", "value": ", ".join(result["tags"][:10])})
        if result.get("clamav"):
            rows.append({"label": "ClamAV", "value": ", ".join(result["clamav"][:5]), "level": "warn"})
        if result.get("sha256"):
            rows.append({"label": "Reference", "value": "View on MalwareBazaar",
                         "href": f"https://bazaar.abuse.ch/sample/{result['sha256']}/"})
        return rows

    def sightings(self, ioc_type, value, result):
        ctx = f"Known malware sample: {result.get('signature') or 'unclassified'} | {result.get('file_type') or '?'}"
        if result.get("file_name"):
            ctx += f" | {result['file_name']}"
        return [Sighting(source=self.name, kind="report", verdict="MALICIOUS", context=ctx,
                         observed_at=result.get("first_seen"))]
