"""Which addresses can be blocked without breaking something else.

One Cloudflare address serves thousands of websites. A phishing site behind it is a good reason to block the site's name,
but blocking the address also cuts off every other site there. Such addresses stay in the searches (hunting) and are
left out of every "block" step.
"""
from . import noise
from .extract import defang, WELL_KNOWN_IPS


def shared(value: str) -> str:
    """Why an IP address or domain must not be blocked, or "" when it can be."""
    if value in WELL_KNOWN_IPS:
        return "a public DNS service"
    if noise.is_ip(value):
        hit = next((h for h in noise.ip_context(value) if h["category"] in ("cdn", "service")), None)
        if not hit:
            return ""
        return f"{hit['provider']}, used by many websites" if hit["category"] == "cdn" else f"a {hit['provider']} service"
    about = noise.domain_context(value)
    if about["platform"] and not about["user_content"]:
        return f"{about['platform'].split(' (')[0]} itself, used by everybody"
    return "one of the world's most visited sites" if about["popular"] else ""


def split(sel: dict) -> dict:
    """{"ips", "domains": safe to block, "shared": [(value, type, why)]} from export.select()."""
    out = {"ips": [], "domains": [], "shared": []}
    for kind, ioc_type in (("ips", "ip"), ("domains", "domain")):
        for v in sel[kind]:
            why = shared(v)
            if why:
                out["shared"].append((v, ioc_type, why))
            else:
                out[kind].append(v)
    return out


def advice(items: list, limit: int = 3) -> str:
    """The step that replaces "block it"."""
    names = ", ".join(f"{defang(v, t)} ({why})" for v, t, why in items[:limit])
    more = f" and {len(items) - limit} more" if len(items) > limit else ""
    return (f"Do not block {names}{more}: that would also cut off normal websites. Block the exact link or the attacker's own site name "
            f"instead, and report the abuse to the provider.")
