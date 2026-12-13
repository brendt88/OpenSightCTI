"""Blocklist feed collectors: bulk downloads stored locally (see cti/feeds.py for storage + matching)."""
import ipaddress
import json

from .. import net
from ..config import ABUSECH_AUTH_KEY
from ..feeds import FeedRecord, store_feed, store_netblocks, url_host, read_abusech_csv, FEED_INFO
from .base import Collector, register


class FeedCollector(Collector):
    category = "feed"
    max_run_seconds = 600       # a feed is one atomic download; the catch-up time budget doesn't apply
    mode = "replace"            # replace (snapshot) | merge (rolling window)
    source_key = "feed"         # rate-limit bucket in config.RATE_LIMITS
    url = ""

    def fetch(self):
        """Return a list of FeedRecord."""
        raise NotImplementedError

    def download(self, url=None, timeout=60):
        resp = net.get(self.source_key, url or self.url, timeout=timeout)
        if resp.status_code != 200:
            raise RuntimeError(f"{self.label} download failed (HTTP {resp.status_code})")
        return resp

    def run(self, ctx):
        records = self.fetch()
        if not records:
            # Never wipe a good local copy because of an empty/broken download
            raise RuntimeError("Download contained no indicators (outage or format change); previous copy kept")
        total, new = store_feed(self.name, records, self.mode)
        ctx.add_items(new)
        return f"{total:,} indicators stored ({new:,} new)"


@register
class FeodoFeed(FeedCollector):
    name = "feodo"
    label = FEED_INFO["feodo"]["label"]
    description = "abuse.ch Feodo Tracker: botnet C2 servers (QakBot, Emotet, Dridex, Pikabot...) that are online now. Keyless."
    interval_seconds = 6 * 3600
    source_key = "feodo"
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"

    def fetch(self):
        rows = self.download().json()
        return [FeedRecord("ip", r["ip_address"], threat="botnet C2", malware=r.get("malware"),
                           first_seen=r.get("first_seen"), tags=f"port {r.get('port')}" if r.get("port") else None)
                for r in rows if r.get("ip_address")]


@register
class OpenPhishFeed(FeedCollector):
    name = "openphish"
    label = FEED_INFO["openphish"]["label"]
    description = "OpenPhish community feed: phishing URLs currently live (refreshed every 12 h by OpenPhish). Keyless."
    interval_seconds = 12 * 3600
    source_key = "openphish"
    url = "https://openphish.com/feed.txt"

    def fetch(self):
        urls = [l.strip() for l in self.download().text.splitlines() if l.strip().startswith(("http://", "https://"))]
        return [FeedRecord("url", u, threat="phishing", host=url_host(u)) for u in urls]


@register
class TorExitFeed(FeedCollector):
    name = "tor_exits"
    label = FEED_INFO["tor_exits"]["label"]
    description = "Tor Project's list of current Tor exit IPs. Context only (not scored as malicious): traffic could be anyone."
    interval_seconds = 24 * 3600
    source_key = "torproject"
    url = "https://check.torproject.org/torbulkexitlist"

    def fetch(self):
        ips = [l.strip() for l in self.download().text.splitlines() if l.strip() and not l.startswith("#")]
        return [FeedRecord("ip", ip, threat="Tor exit node") for ip in ips]


@register
class SpamhausDropFeed(FeedCollector):
    name = "spamhaus_drop"
    label = FEED_INFO["spamhaus_drop"]["label"]
    description = ("Spamhaus Don't Route Or Peer list: netblocks hijacked or run by criminals. Any IP inside one is "
                   "high-risk. Free for this use; Spamhaus asks for at most one download per hour.")
    interval_seconds = 24 * 3600
    source_key = "spamhaus"
    url = "https://www.spamhaus.org/drop/drop_v4.json"

    def run(self, ctx):
        blocks = []
        for line in self.download().text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("cidr"):
                blocks.append((row["cidr"], row.get("sblid")))
        if not blocks:
            raise RuntimeError("Download contained no netblocks (outage or format change); previous copy kept")
        total, new = store_netblocks(self.name, blocks)
        ctx.add_items(new)
        return f"{total:,} netblocks stored ({new:,} new)"


# --- abuse.ch exports (need the free Auth-Key, which abuse.ch requires IN THE URL PATH) ---
class AbuseChExportFeed(FeedCollector):
    mode = "merge"              # "recent" exports are rolling windows; merge keeps ~90 days locally
    source_key = "abusech_export"
    host = ""
    filename = "recent.csv"

    def is_configured(self):
        return bool(ABUSECH_AUTH_KEY)

    def fetch_rows(self):
        url = f"https://{self.host}/v2/files/exports/{ABUSECH_AUTH_KEY}/{self.filename}"
        resp = self.download(url, timeout=180)  # errors pass through net.redact(), so the key never surfaces
        return read_abusech_csv(resp.text)


THREATFOX_TYPES = {"ip:port": "ip", "domain": "domain", "url": "url",
                   "md5_hash": "hash", "sha1_hash": "hash", "sha256_hash": "hash"}


@register
class ThreatFoxExportFeed(AbuseChExportFeed):
    name = "threatfox_export"
    label = FEED_INFO["threatfox_export"]["label"]
    description = "ThreatFox recent IOCs (C2s, payload hosts, malware hashes; ~13k rows, 3 MB). Needs ABUSECH_AUTH_KEY."
    interval_seconds = 12 * 3600
    host = "threatfox-api.abuse.ch"

    def fetch(self):
        out = []
        for r in self.fetch_rows():
            ioc_type = THREATFOX_TYPES.get(r.get("ioc_type", ""))
            value = (r.get("ioc_value") or "").strip()
            if not ioc_type or not value:
                continue
            port = None
            if ioc_type == "ip":
                value, _, port = value.rpartition(":") if value.count(":") == 1 else (value, "", None)
            elif ioc_type == "hash":
                value = value.lower()
            elif ioc_type == "domain":
                value = value.lower().rstrip(".")
            tags = r.get("tags") or None
            if port:
                tags = f"port {port}" + (f", {tags}" if tags else "")
            out.append(FeedRecord(
                ioc_type, value,
                threat=r.get("threat_type"), malware=r.get("malware_printable"), tags=tags,
                first_seen=r.get("first_seen_utc"),
                reference=f"https://threatfox.abuse.ch/ioc/{r['ioc_id']}/" if r.get("ioc_id") else None,
                host=url_host(value) if ioc_type == "url" else None,
            ))
        return out


@register
class URLhausExportFeed(AbuseChExportFeed):
    name = "urlhaus_export"
    label = FEED_INFO["urlhaus_export"]["label"]
    description = ("URLhaus malware distribution from the last 30 days (30 MB download, daily). Most of it is IoT "
                   "botnet URLs on bare IPs, so those are stored as one row per IP; URLs on domains are kept "
                   "individually. Needs ABUSECH_AUTH_KEY.")
    interval_seconds = 24 * 3600
    heavy = True                # abuse.ch serves this 30 MB file slowly (~4 min)
    host = "urlhaus-api.abuse.ch"

    MAX_URLS_PER_HOST = 500  # one campaign put ~90k URLs on raw.githubusercontent.com; the live API covers the rest

    def fetch(self):
        out, ip_hosts, domain_urls = [], {}, {}
        for r in self.fetch_rows():
            url = r.get("url")
            host = url_host(url) if url else None
            if not host:
                continue
            try:
                ipaddress.ip_address(host)
            except ValueError:  # domain-hosted URL: keep the URL itself (newest N per host)
                domain_urls.setdefault(host, []).append(r)
                continue
            agg = ip_hosts.setdefault(host, {"total": 0, "online": 0, "first": None, "tags": {}})
            agg["total"] += 1
            agg["online"] += r.get("url_status") == "online"
            if r.get("dateadded") and (agg["first"] is None or r["dateadded"] < agg["first"]):
                agg["first"] = r["dateadded"]
            for tag in (r.get("tags") or "").split(","):
                if tag.strip():
                    agg["tags"][tag.strip()] = agg["tags"].get(tag.strip(), 0) + 1
        for host, rows in domain_urls.items():
            rows.sort(key=lambda r: r.get("dateadded") or "", reverse=True)
            for r in rows[:self.MAX_URLS_PER_HOST]:
                out.append(FeedRecord("url", r["url"], threat=r.get("threat"), tags=r.get("tags") or None,
                                      first_seen=r.get("dateadded"), reference=r.get("urlhaus_link"), host=host,
                                      malware=f"status: {r.get('url_status')}" if r.get("url_status") else None))
        for ip, agg in ip_hosts.items():
            top_tags = sorted(agg["tags"], key=agg["tags"].get, reverse=True)[:4]
            out.append(FeedRecord("ip", ip, threat=f"serving {agg['total']} malware URL(s), {agg['online']} online",
                                  malware=", ".join(top_tags) or None, first_seen=agg["first"],
                                  reference=f"https://urlhaus.abuse.ch/host/{ip}/"))
        return out


@register
class BazaarExportFeed(AbuseChExportFeed):
    name = "bazaar_export"
    label = FEED_INFO["bazaar_export"]["label"]
    description = "MalwareBazaar recent malware samples (SHA256/SHA1/MD5, ~1.5k samples). Needs ABUSECH_AUTH_KEY."
    interval_seconds = 12 * 3600
    host = "mb-api.abuse.ch"

    def fetch(self):
        out = []
        for r in self.fetch_rows():
            sig = r.get("signature") if r.get("signature") not in (None, "", "n/a") else None
            meta = dict(threat=f"malware sample ({r.get('file_type_guess') or 'unknown type'})", malware=sig,
                        first_seen=r.get("first_seen_utc"), tags=r.get("file_name") or None)
            if r.get("sha256_hash"):
                meta["reference"] = f"https://bazaar.abuse.ch/sample/{r['sha256_hash'].lower()}/"
            for col in ("sha256_hash", "sha1_hash", "md5_hash"):
                if r.get(col):
                    out.append(FeedRecord("hash", r[col].lower(), **meta))
        return out
