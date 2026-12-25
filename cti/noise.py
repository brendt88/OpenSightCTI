"""Is this noise? Context that separates real threats from everyday infrastructure.

  - Published IP ranges: which company runs an address, and whether it is THEIR service (Google, Microsoft 365,
    GitHub: normal traffic), a CDN (Cloudflare, Fastly, CloudFront: thousands of sites share it), rentable cloud
    (AWS EC2, Google Cloud, Oracle, DigitalOcean: anyone, attackers included, can rent it), a commercial VPN or a
    hosting range. Downloaded daily from the providers' own published lists (collector "noise_ranges").
  - Popular domains: Tranco top 100,000 (research-grade ranking, weekly; collector "tranco").
  - Free hosting platforms (workers.dev, github.io, ngrok...): popular, but anyone can publish there, so
    popularity says nothing about one site on them.
  - Domain age through RDAP, the registries' free public lookup (cached 30 days).

Lookups here are local except domain_age(network=True).
"""
import bisect
import csv
import io
import ipaddress
import json
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone

from . import net
from .db import connect
from .extract import registrable_domain

POPULAR_KEEP = 100_000      # Tranco ranks stored
POPULAR_NOISE_RANK = 10_000  # top sites treated as known-good infrastructure (unless a blocklist says otherwise)
YOUNG_DAYS = 30              # "newly registered"
RECENT_DAYS = 90
AGE_CACHE_SECONDS = 30 * 86400
AGE_ERROR_RETRY_SECONDS = 86400

CATEGORY_TEXT = {
    "service": "the company's own service: normal traffic, rarely worth investigating on its own",
    "cdn": "a shared CDN address: thousands of websites sit behind it, so judge (and block) the domain, not the IP",
    "cloud": "rentable cloud servers: anyone can rent one, attackers included, so this is neither good nor bad on its own",
    "vpn": "a commercial VPN exit: the real user's location and identity are hidden",
    "hosting": "a datacenter / hosting range: servers, not home or office users",
}
CATEGORY_ORDER = {"service": 0, "cdn": 1, "vpn": 2, "cloud": 3, "hosting": 4}

# Free platforms where anyone can publish: the platform is popular, the site on it may not be.
PLATFORMS = {
    "workers.dev": "Cloudflare Workers", "pages.dev": "Cloudflare Pages", "r2.dev": "Cloudflare R2",
    "trycloudflare.com": "Cloudflare Tunnel", "github.io": "GitHub Pages", "githubusercontent.com": "GitHub user content",
    "netlify.app": "Netlify", "vercel.app": "Vercel", "herokuapp.com": "Heroku", "onrender.com": "Render",
    "azurewebsites.net": "Azure App Service", "web.core.windows.net": "Azure Storage website",
    "blob.core.windows.net": "Azure Blob Storage", "firebaseapp.com": "Firebase", "web.app": "Firebase Hosting",
    "appspot.com": "Google App Engine", "storage.googleapis.com": "Google Cloud Storage",
    "firebasestorage.googleapis.com": "Firebase Storage", "s3.amazonaws.com": "Amazon S3",
    "ngrok.io": "ngrok tunnel", "ngrok-free.app": "ngrok tunnel", "ngrok.app": "ngrok tunnel",
    "duckdns.org": "DuckDNS dynamic DNS", "no-ip.com": "No-IP dynamic DNS", "ddns.net": "No-IP dynamic DNS",
    "glitch.me": "Glitch", "repl.co": "Replit", "replit.dev": "Replit", "surge.sh": "Surge",
    "000webhostapp.com": "000webhost", "weebly.com": "Weebly", "wixsite.com": "Wix", "webflow.io": "Webflow",
    "blogspot.com": "Blogger", "sites.google.com": "Google Sites", "docs.google.com": "Google Docs",
    "drive.google.com": "Google Drive", "forms.gle": "Google Forms", "dropboxusercontent.com": "Dropbox",
    "sharepoint.com": "SharePoint / OneDrive", "1drv.ms": "OneDrive", "telegra.ph": "Telegraph",
    "pastebin.com": "Pastebin", "paste.ee": "Paste.ee", "discord.gg": "Discord", "cdn.discordapp.com": "Discord CDN",
    "ipfs.io": "IPFS gateway", "dweb.link": "IPFS gateway", "notion.site": "Notion", "canva.site": "Canva",
    # Sites where the path, not the host, decides whose content it is
    "github.com": "GitHub (user repositories)", "gitlab.com": "GitLab (user repositories)", "bitbucket.org": "Bitbucket",
    "dropbox.com": "Dropbox", "onedrive.live.com": "OneDrive", "box.com": "Box", "wetransfer.com": "WeTransfer",
    "mediafire.com": "MediaFire", "mega.nz": "MEGA", "anonfiles.com": "AnonFiles", "transfer.sh": "transfer.sh",
}


def _meta_get(key, default=None):
    with connect() as conn:
        row = conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
    return row[0] if row else default


def _meta_set(key, value):
    with connect() as conn:
        conn.execute("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (key, str(value)))


# ---------------------------------------------------------------- IP ranges: download

def _json(source, url, max_bytes=8_000_000):
    resp = net.get_public(source, url, max_bytes=max_bytes, timeout=60)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return json.loads(resp.content)


def _lines(source, url, max_bytes=8_000_000):
    resp = net.get_public(source, url, max_bytes=max_bytes, timeout=60)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code}")
    return [l.strip() for l in resp.content.decode("utf-8", "replace").splitlines() if l.strip() and not l.startswith("#")]


_AWS_CATEGORY = {"EC2": ("cloud", "EC2 servers"), "LIGHTSAIL": ("cloud", "Lightsail servers"),
                 "CLOUDFRONT": ("cdn", "CloudFront CDN"), "CLOUDFRONT_ORIGIN_FACING": ("cdn", "CloudFront CDN"),
                 "GLOBALACCELERATOR": ("cdn", "Global Accelerator"), "S3": ("cloud", "S3 storage (anyone can host files)"),
                 "API_GATEWAY": ("cloud", "API Gateway (customer APIs)"), "AMAZON": ("cloud", "Amazon (unspecified service)")}


def _fetch_aws():
    d = _json("ipranges", "https://ip-ranges.amazonaws.com/ip-ranges.json")
    out = []
    for p in d.get("prefixes", []) + d.get("ipv6_prefixes", []):
        svc = p.get("service", "AMAZON")
        cat, label = _AWS_CATEGORY.get(svc, ("service", f"AWS {svc.replace('_', ' ').title()}"))
        out.append(("Amazon Web Services", label, cat, p.get("ip_prefix") or p.get("ipv6_prefix")))
    return out


def _fetch_google():
    out = []
    cloud = _json("ipranges", "https://www.gstatic.com/ipranges/cloud.json")
    for p in cloud.get("prefixes", []):
        out.append(("Google Cloud", "customer servers (Compute Engine, Cloud Run...)", "cloud", p.get("ipv4Prefix") or p.get("ipv6Prefix")))
    goog = _json("ipranges", "https://www.gstatic.com/ipranges/goog.json")
    for p in goog.get("prefixes", []):
        out.append(("Google", "Google services (Search, Gmail, YouTube, DNS...)", "service", p.get("ipv4Prefix") or p.get("ipv6Prefix")))
    return out


def _fetch_m365():
    url = f"https://endpoints.office.com/endpoints/worldwide?clientrequestid={uuid.uuid4()}"
    out = []
    for e in _json("ipranges", url):
        for cidr in e.get("ips", []):
            area = e.get("serviceAreaDisplayName") or e.get("serviceArea", "")
            out.append(("Microsoft", area if area.startswith("Microsoft 365") else f"Microsoft 365 {area}".strip(), "service", cidr))
    return out


def _fetch_cloudflare():
    return [("Cloudflare", "CDN / reverse proxy", "cdn", c)
            for c in _lines("ipranges", "https://www.cloudflare.com/ips-v4") + _lines("ipranges", "https://www.cloudflare.com/ips-v6")]


def _fetch_fastly():
    d = _json("ipranges", "https://api.fastly.com/public-ip-list")
    return [("Fastly", "CDN", "cdn", c) for c in d.get("addresses", []) + d.get("ipv6_addresses", [])]


def _fetch_oracle():
    d = _json("ipranges", "https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json")
    return [("Oracle Cloud", "customer servers", "cloud", c["cidr"]) for r in d.get("regions", []) for c in r.get("cidrs", [])]


def _fetch_github():
    d = _json("github_api", "https://api.github.com/meta")
    out = []
    for key, label in (("hooks", "webhooks"), ("web", "website"), ("api", "API"), ("git", "Git"), ("pages", "Pages"),
                       ("packages", "Packages"), ("importer", "importer"), ("copilot", "Copilot")):
        out += [("GitHub", f"GitHub {label}", "service", c) for c in d.get(key, [])]
    # GitHub Actions runs on Azure: its list is effectively Azure's customer ranges
    out += [("Microsoft Azure", "cloud servers (incl. GitHub Actions runners): anyone can rent them", "cloud", c) for c in d.get("actions", [])]
    return out


def _fetch_digitalocean():
    return [("DigitalOcean", "Droplets (rentable servers)", "cloud", l.split(",")[0])
            for l in _lines("ipranges", "https://digitalocean.com/geo/google.csv")]


def _fetch_x4b_vpn():
    return [("Commercial VPN", "VPN exit (X4BNet list)", "vpn", c)
            for c in _lines("github_raw", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt")]


def _fetch_x4b_dc():
    return [("Datacenter", "hosting / datacenter range (X4BNet list)", "hosting", c)
            for c in _lines("github_raw", "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt")]


RANGE_SOURCES = {
    "aws": ("Amazon Web Services", _fetch_aws), "google": ("Google + Google Cloud", _fetch_google),
    "m365": ("Microsoft 365", _fetch_m365), "cloudflare": ("Cloudflare", _fetch_cloudflare), "fastly": ("Fastly", _fetch_fastly),
    "oracle": ("Oracle Cloud", _fetch_oracle), "github": ("GitHub", _fetch_github), "digitalocean": ("DigitalOcean", _fetch_digitalocean),
    "x4b_vpn": ("VPN exits (X4BNet)", _fetch_x4b_vpn), "x4b_dc": ("Datacenters (X4BNet)", _fetch_x4b_dc),
}


def refresh_ranges(deadline=None):
    """Download every provider's list. A failed source keeps its previous copy. Returns (ranges stored, errors)."""
    total, errors = 0, []
    for source, (label, fetch) in RANGE_SOURCES.items():
        if deadline and time.time() > deadline:
            errors.append(f"{label}: skipped (time budget)")
            continue
        try:
            rows = []
            for provider, service, category, cidr in fetch():
                try:
                    n = ipaddress.ip_network(cidr, strict=False)
                except (ValueError, TypeError):
                    continue
                rows.append((source, provider, service, category, str(n), n.version,
                             str(int(n.network_address)), str(int(n.broadcast_address))))
            if not rows:
                raise RuntimeError("empty list")
        except Exception as exc:  # one provider's outage must not stop the rest
            errors.append(f"{label}: {net.redact(exc)}")
            continue
        with connect() as conn:
            conn.execute("DELETE FROM noise_ranges WHERE source = ?", (source,))
            conn.executemany("INSERT OR IGNORE INTO noise_ranges (source, provider, service, category, cidr, version, start, end) "
                             "VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
        total += len(rows)
    _meta_set("noise_ranges_stamp", time.time())
    return total, errors


# ---------------------------------------------------------------- IP ranges: lookup (in memory)

_lock = threading.Lock()
_cache = {"stamp": None, "groups": []}


def _load_groups():
    """Group ranges by (provider, service, category, version), merged and sorted for bisect lookups."""
    stamp = _meta_get("noise_ranges_stamp")
    if stamp == _cache["stamp"]:
        return _cache["groups"]
    with _lock:
        if stamp == _cache["stamp"]:
            return _cache["groups"]
        raw = {}
        with connect() as conn:
            for source, provider, service, category, version, start, end in conn.execute(
                    "SELECT source, provider, service, category, version, start, end FROM noise_ranges"):
                raw.setdefault((source, provider, service, category, version), []).append((int(start), int(end)))
        groups = []
        for key, spans in raw.items():
            spans.sort()
            merged = []
            for s, e in spans:
                if merged and s <= merged[-1][1] + 1:
                    merged[-1][1] = max(merged[-1][1], e)
                else:
                    merged.append([s, e])
            groups.append((key, [s for s, _ in merged], [e for _, e in merged]))
        _cache.update(stamp=stamp, groups=groups)
        return groups


def ip_context(ip: str):
    """Which published ranges contain this IP, most meaningful first (provider's own service > CDN > VPN > cloud)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return []
    n, hits = int(addr), []
    for (source, provider, service, category, version), starts, ends in _load_groups():
        if version != addr.version:
            continue
        i = bisect.bisect_right(starts, n) - 1
        if i >= 0 and ends[i] >= n:
            hits.append({"source": source, "provider": provider, "service": service, "category": category})
    sources = {h["source"] for h in hits}
    named = [h for h in hits if h["source"] not in ("x4b_dc", "x4b_vpn")]
    if any(h["provider"] == "Google Cloud" for h in hits):   # goog.json also covers Google Cloud's customer ranges
        hits = [h for h in hits if h["provider"] != "Google"]
    if any(h["source"] == "aws" and "unspecified" not in h["service"] for h in hits):
        hits = [h for h in hits if "unspecified" not in h["service"]]
    if named and "x4b_dc" in sources:                      # a named provider says more than "some datacenter"
        hits = [h for h in hits if h["source"] != "x4b_dc"]
    if any(h["category"] == "service" for h in hits):     # e.g. a Microsoft 365 address inside Azure's big blocks
        hits = [h for h in hits if h["category"] not in ("cloud", "hosting")]
    merged = {}
    for h in sorted(hits, key=lambda h: CATEGORY_ORDER[h["category"]]):
        k = (h["provider"], h["category"])
        if k in merged:
            if h["service"] not in merged[k]["services"]:
                merged[k]["services"].append(h["service"])
        else:
            merged[k] = {**h, "services": [h["service"]], "meaning": CATEGORY_TEXT[h["category"]]}
    out = []
    for m in merged.values():
        m["service"] = ", ".join([m["services"][0]] + [x.replace(m["provider"] + " ", "", 1) for x in m["services"][1:4]])
        out.append(m)
    return out


# ---------------------------------------------------------------- popular domains (Tranco)

def refresh_popular():
    resp = net.get_public("tranco", "https://tranco-list.eu/top-1m.csv.zip", max_bytes=40_000_000, timeout=120)
    if resp.status_code != 200:
        raise RuntimeError(f"Tranco download failed (HTTP {resp.status_code})")
    with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
        name = next(n for n in zf.namelist() if n.endswith(".csv"))
        with zf.open(name) as f:
            rows = []
            for rec in csv.reader(io.TextIOWrapper(f, encoding="utf-8", errors="replace")):
                if len(rec) >= 2 and rec[0].isdigit():
                    rows.append((rec[1].strip().lower(), int(rec[0])))
                if len(rows) >= POPULAR_KEEP:
                    break
    if len(rows) < 1000:
        raise RuntimeError("Tranco list looked empty; previous copy kept")
    with connect() as conn:
        conn.execute("DELETE FROM popular_domains")
        conn.executemany("INSERT OR IGNORE INTO popular_domains (domain, rank) VALUES (?, ?)", rows)
    _meta_set("tranco_stamp", time.time())
    return len(rows)


def is_ip(value: str) -> bool:
    try:
        return bool(ipaddress.ip_address(value))
    except ValueError:
        return False


def platform_of(domain: str):
    d = domain.lower().rstrip(".")
    for suffix, name in PLATFORMS.items():
        if d == suffix or d.endswith("." + suffix):
            return name, suffix
    return None


def domain_context(domain: str) -> dict:
    """Popularity and free-hosting platform for a domain (local only)."""
    d = domain.lower().rstrip(".")
    plat = platform_of(d)
    reg = registrable_domain(d)
    rank = None
    with connect() as conn:
        for cand in (d, reg):
            row = conn.execute("SELECT rank FROM popular_domains WHERE domain = ?", (cand,)).fetchone()
            if row:
                rank = row[0]
                break
    user_content = bool(plat) and d != plat[1]   # a site ON the platform, not the platform's own homepage
    return {"rank": rank, "platform": plat[0] if plat else None, "user_content": user_content,
            "popular": bool(rank and rank <= POPULAR_NOISE_RANK and not user_content)}


# ---------------------------------------------------------------- domain age (RDAP)

def _rdap_base(tld: str):
    raw = _meta_get("rdap_bootstrap")
    fetched = float(_meta_get("rdap_bootstrap_at", 0) or 0)
    if not raw or time.time() - fetched > 7 * 86400:
        try:
            resp = net.get_public("rdap_bootstrap", "https://data.iana.org/rdap/dns.json", max_bytes=2_000_000)
            if resp.status_code == 200:
                raw = resp.content.decode("utf-8")
                _meta_set("rdap_bootstrap", raw)
                _meta_set("rdap_bootstrap_at", time.time())
        except Exception:
            pass  # keep the old bootstrap if we have one
    if not raw:
        return None
    for tlds, urls in json.loads(raw).get("services", []):
        if tld in tlds and urls:
            return next((u for u in urls if u.startswith("https://")), urls[0])
    return None


def _age(created_iso):
    try:
        created = datetime.fromisoformat(created_iso.replace("Z", "+00:00"))
        if not created.tzinfo:
            created = created.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - created).days)
    except (ValueError, AttributeError):
        return None


def _describe(info):
    if not info:
        return None
    out = dict(info)
    out["age_days"] = _age(info["created"]) if info.get("created") else None
    out["young"] = out["age_days"] is not None and out["age_days"] < YOUNG_DAYS
    out["recent"] = out["age_days"] is not None and out["age_days"] < RECENT_DAYS
    return out


def domain_age(domain: str, network: bool = False):
    """{'domain', 'created', 'age_days', 'registrar', 'young', 'recent', 'error'} or None if unknown and network=False."""
    reg = registrable_domain(domain.lower().rstrip("."))
    if not reg or "." not in reg:
        return None
    with connect() as conn:
        row = conn.execute("SELECT created, registrar, checked, error FROM domain_info WHERE domain = ?", (reg,)).fetchone()
    if row:
        created, registrar, checked, error = row
        fresh = time.time() - checked < (AGE_ERROR_RETRY_SECONDS if error else AGE_CACHE_SECONDS)
        if fresh or not network:
            return _describe({"domain": reg, "created": created, "registrar": registrar, "error": error})
    if not network or net.connectivity.is_offline():   # offline: don't record a failure, just stay unknown
        return None
    created = registrar = error = None
    try:
        base = _rdap_base(reg.rsplit(".", 1)[-1])
        if not base:
            error = "this domain ending has no public RDAP service"
        else:
            resp = net.get_public("rdap", base.rstrip("/") + "/domain/" + reg, max_bytes=1_000_000, timeout=15,
                                  headers={"Accept": "application/rdap+json"})
            if resp.status_code == 404:
                error = "not found in the registry (unregistered or deleted)"
            elif resp.status_code != 200:
                error = f"registry answered HTTP {resp.status_code}"
            else:
                d = json.loads(resp.content)
                for ev in d.get("events", []):
                    if ev.get("eventAction") == "registration" and ev.get("eventDate"):
                        created = ev["eventDate"][:10]
                for ent in d.get("entities", []):
                    if "registrar" in (ent.get("roles") or []):
                        for item in (ent.get("vcardArray") or [None, []])[1]:
                            if item and item[0] == "fn":
                                registrar = item[3]
                if not created:
                    error = "the registry does not publish a creation date"
    except Exception as exc:  # network / parse problems: remember briefly, never break triage
        error = f"lookup failed ({net.redact(exc)[:80]})"
    with connect() as conn:
        conn.execute("""INSERT INTO domain_info (domain, created, registrar, checked, error) VALUES (?, ?, ?, ?, ?)
                        ON CONFLICT(domain) DO UPDATE SET created = excluded.created, registrar = excluded.registrar,
                        checked = excluded.checked, error = excluded.error""",
                     (reg, created, registrar, time.time(), error))
    return _describe({"domain": reg, "created": created, "registrar": registrar, "error": error})


def counts():
    with connect() as conn:
        ranges = dict(conn.execute("SELECT source, COUNT(*) FROM noise_ranges GROUP BY source").fetchall())
        popular = conn.execute("SELECT COUNT(*) FROM popular_domains").fetchone()[0]
        ages = conn.execute("SELECT COUNT(*) FROM domain_info").fetchone()[0]
    return {"ranges": ranges, "popular": popular, "ages": ages}
