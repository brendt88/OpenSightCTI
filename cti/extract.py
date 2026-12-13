"""Indicator extraction from free text (reports, blog posts, Telegram/Bluesky messages).

Pipeline:
  1. Refang defanged notation (hxxp, [.], (dot), [:], [@] ...), remembering which tokens were defanged.
  2. Extract in priority order, claiming text spans so nothing is double-counted:
       URLs -> emails -> Telegram links -> hashes -> CVEs -> ATT&CK IDs -> IPs -> domains
  3. Filter false positives, but keep them (with a reason) so the analyst can see what was dropped:
       file names that look like domains (readme.md, invoice.zip), version numbers that look like
       IPs (v10.2.3.4), code (window.location, obj.method()), private IPs, invalid TLDs,
       reference/vendor domains (github.com, mitre.org...), the source's own domain.
"""
import ipaddress
import re
import time
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

import requests

from . import net
from .db import connect

MAX_INPUT_CHARS = 500_000
CONTEXT_CHARS = 70
TLD_URL = "https://data.iana.org/TLD/tlds-alpha-by-domain.txt"

# Things that end in a real TLD but are almost always file names when not defanged
FILE_EXTENSIONS = {
    "md", "zip", "mov", "py", "sh", "rs", "pl", "ps", "cs", "so", "do", "sx", "gz", "bz", "ai", "ms", "mp", "tv",
    "exe", "dll", "js", "ts", "json", "xml", "html", "htm", "php", "asp", "aspx", "jsp", "txt", "log", "cfg", "ini",
    "dat", "bin", "tmp", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "png", "jpg", "jpeg", "gif", "svg",
    "csv", "yml", "yaml", "lnk", "iso", "img", "vbs", "bat", "ps1", "msi", "jar", "apk", "dmg", "rar", "7z", "tar",
}
CODE_IDENTIFIERS = {
    "self", "this", "window", "document", "console", "os", "sys", "math", "json", "obj", "req", "res",
    "request", "response", "process", "module", "exports", "navigator", "location", "string", "system", "e", "i",
}
# Reference / citation / vendor domains that appear in almost every report. Hosting platforms
# that attackers abuse (amazonaws, github.io, pages.dev, ngrok, ...) are deliberately NOT here.
REFERENCE_DOMAINS = {
    "example.com", "example.org", "example.net",
    "github.com", "githubusercontent.com", "gitlab.com", "twitter.com", "x.com", "t.me", "telegram.org",
    "linkedin.com", "facebook.com", "instagram.com", "youtube.com", "youtu.be", "reddit.com", "medium.com",
    "wikipedia.org", "mitre.org", "cisa.gov", "nist.gov", "first.org", "virustotal.com", "abuse.ch",
    "alienvault.com", "shodan.io", "urlscan.io", "any.run", "hybrid-analysis.com", "joesandbox.com",
    "bleepingcomputer.com", "thehackernews.com", "securityweek.com", "darkreading.com", "therecord.media",
    "talosintelligence.com", "paloaltonetworks.com", "mandiant.com", "crowdstrike.com", "sentinelone.com",
    "kaspersky.com", "securelist.com", "eset.com", "welivesecurity.com", "trendmicro.com", "sophos.com",
    "proofpoint.com", "checkpoint.com", "recordedfuture.com", "microsoft.com", "google.com", "apple.com",
    "w3.org", "schema.org", "mozilla.org", "cloudflare.com", "bsky.app", "infosec.exchange",
    "thedfirreport.com", "greynoise.io", "check-host.net", "check-host.cc", "host-tracker.com", "downforeveryoneorjustme.com", "isitdownrightnow.com",
    "asp.net", "vb.net", "microsoft.net", "go.dev", "python.org", "nodejs.org", "php.net", "abuseipdb.com", "opencti.io", "misp-project.org",
}
# Windows COM ProgIDs that malware analyses quote constantly (and that end in real TLDs: .stream, .shell...)
COM_PROGIDS = {
    "adodb.stream", "adodb.connection", "adodb.recordset", "wscript.shell", "wscript.network", "shell.application",
    "scripting.filesystemobject", "scripting.dictionary", "msxml2.xmlhttp", "msxml2.serverxmlhttp",
    "msxml2.domdocument", "microsoft.xmlhttp", "microsoft.xmldom", "winhttp.winhttprequest", "excel.application",
    "word.application", "outlook.application", "schedule.service", "internetexplorer.application",
}
# CSS selectors look like domains when the TLD is real: ul.menu, div.app, a.link
HTML_TAGS = {"a", "p", "ul", "ol", "li", "div", "span", "nav", "body", "html", "table", "tr", "td", "th", "img",
             "input", "button", "form", "section", "header", "footer", "main", "article", "label", "select", "svg"}
# Antivirus detection names look like domains: W32.F4B1F888F2-95.SBX.TG, Win.Trojan.Agent-123, Trojan.Win32.x
AV_NAME_PREFIXES = {
    "w32", "w64", "win", "win32", "win64", "trojan", "backdoor", "worm", "pua", "andr", "osx", "unix", "multios",
    "heur", "heuristic", "generic", "trojandownloader", "trojanspy", "ransom", "hacktool", "riskware", "exploit",
}
AV_NAME_RE = re.compile(r"\.sbx\.tg$|^(?:win|w32|w64)\.[a-z0-9]+-\d+", re.I)
WELL_KNOWN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
                  "208.67.222.222", "208.67.220.220"}
SECOND_LEVEL_LABELS = {"co", "com", "org", "net", "gov", "ac", "edu", "or", "ne", "go", "mil"}

# --- Refanging ---
_REFANG_RULES = [
    (re.compile(r"\bh(?:xx|XX|xX|Xx|\*\*|__)p(s?)", re.I), r"http\1"),
    (re.compile(r"\bfxp\b", re.I), "ftp"),
    (re.compile(r"\[://\]|\(://\)"), "://"),
    (re.compile(r"\[:\]|\(:\)|\{:\}"), ":"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}|\\\.", re.I), "."),
    (re.compile(r"\[@\]|\(@\)|\[at\]|\(at\)|\{at\}", re.I), "@"),
    (re.compile(r"\[/\]"), "/"),
]
_SPACED_BRACKET_DOT = re.compile(r"\[\s+\.\s+\]|\[\s*\.\s+\]|\[\s+\.\s*\]")

# --- Patterns (run on refanged text) ---
URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s<>\"'`{}|\\^\[\]]+", re.I)
EMAIL_RE = re.compile(r"\b[a-z0-9._%+-]{1,64}@(?:[a-z0-9-]+\.)+[a-z][a-z0-9-]{1,62}\b", re.I)
TELEGRAM_RE = re.compile(r"\b(?:https?://)?(?:t|telegram)\.me/(?:s/)?(\+[\w-]{8,}|joinchat/[\w-]+|[A-Za-z][A-Za-z0-9_]{4,31})\b", re.I)
HASH_RE = re.compile(r"(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
ATTACK_RE = re.compile(r"\b(?:T1\d{3}(?:\.\d{3})?|TA00\d{2})\b")
IPV4_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\w|\.\d)")  # not inside identifiers: App_1.0.7.0_x64
IPV6_RE = re.compile(r"(?<![\w:.])(?=[0-9a-f:]*:[0-9a-f:]*:)[0-9a-f:]{2,39}(?![\w:])", re.I)
DOMAIN_RE = re.compile(r"(?<![\w@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62})(?![\w-]|\.[a-z0-9])", re.I)
VERSION_CONTEXT_RE = re.compile(r"(?:\bv|version|ver\.?|build|release|rev\.?)\s*$", re.I)
HASH_LABEL = {32: "md5", 40: "sha1", 64: "sha256"}

LOOKUP_TYPES = {"ip", "domain", "url", "hash"}  # types the enrichment pipeline accepts


@dataclass
class Extracted:
    type: str                       # ip | domain | url | hash | email | cve | attack | telegram
    value: str                      # normalized (refanged, lowercased where appropriate)
    subtype: Optional[str] = None   # ipv4/ipv6, md5/sha1/sha256, invite/channel
    count: int = 0
    defanged_in_source: bool = False
    first_pos: int = 0
    context: str = ""
    host: Optional[str] = None      # for URLs
    suppressed: Optional[str] = None  # reason, if filtered as likely benign / false positive

    @property
    def lookupable(self) -> bool:
        return self.type in LOOKUP_TYPES and not self.suppressed

    def to_dict(self):
        d = asdict(self)
        d["defanged"] = defang(self.value, self.type)
        d["lookupable"] = self.lookupable
        return d


@dataclass
class ExtractionResult:
    items: List[Extracted] = field(default_factory=list)
    truncated: bool = False
    chars: int = 0
    seconds: float = 0.0

    @property
    def kept(self):
        return [i for i in self.items if not i.suppressed]

    @property
    def suppressed(self):
        return [i for i in self.items if i.suppressed]

    def counts(self) -> Dict[str, int]:
        out = {}
        for i in self.kept:
            out[i.type] = out.get(i.type, 0) + 1
        return out


# --- TLD list (IANA, refreshed weekly by a system job; falls back to a permissive check) ---
_tld_cache = {"tlds": None, "loaded": 0.0}


def refresh_tlds() -> int:
    resp = net.get("iana", TLD_URL, timeout=20)
    resp.raise_for_status()
    tlds = sorted({l.strip().lower() for l in resp.text.splitlines() if l.strip() and not l.startswith("#")})
    if len(tlds) < 500:
        raise ValueError(f"IANA TLD list looks truncated ({len(tlds)} entries)")
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('iana_tlds', ?)", (" ".join(tlds),))
    _tld_cache.update(tlds=set(tlds), loaded=time.time())
    return len(tlds)


def _tlds():
    if _tld_cache["tlds"] is None or time.time() - _tld_cache["loaded"] > 3600:
        with connect() as conn:
            row = conn.execute("SELECT value FROM meta WHERE key = 'iana_tlds'").fetchone()
        _tld_cache.update(tlds=set(row[0].split()) if row else set(), loaded=time.time())
    return _tld_cache["tlds"]


def valid_tld(tld: str) -> bool:
    tld = tld.lower()
    known = _tlds()
    if known:
        return tld in known
    return tld.isalpha() and 2 <= len(tld) <= 24  # fallback until the list has been downloaded


# --- Helpers ---
def registrable_domain(domain: str) -> str:
    """Approximate eTLD+1 (good enough for allow-listing without the full public suffix list)."""
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL_LABELS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_reference_domain(domain: str, extra=()) -> bool:
    d = domain.lower()
    return any(d == r or d.endswith("." + r) for r in (*REFERENCE_DOMAINS, *extra))


def defang(value: str, ioc_type: str) -> str:
    if ioc_type in ("domain", "ip", "email"):
        return value.replace(".", "[.]").replace("@", "[@]")
    if ioc_type == "url":
        m = re.match(r"^(https?|ftp)://([^/?#]+)(.*)$", value, re.I)
        if not m:
            return value
        scheme = {"http": "hxxp", "https": "hxxps", "ftp": "fxp"}[m.group(1).lower()]
        return f"{scheme}://{m.group(2).replace('.', '[.]')}{m.group(3)}"
    return value


def refang_text(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Refang token by token. Returns (refanged_text, spans_of_tokens_that_were_defanged)."""
    text = _SPACED_BRACKET_DOT.sub("[.]", text)
    out, spans, pos = [], [], 0
    for m in re.finditer(r"\S+|\s+", text):
        tok = m.group(0)
        new = tok
        if not tok.isspace():
            for pattern, repl in _REFANG_RULES:
                new = pattern.sub(repl, new)
        if new != tok:
            spans.append((pos, pos + len(new)))
        out.append(new)
        pos += len(new)
    return "".join(out), spans


class _Extractor:
    def __init__(self, text: str, ignore_domains=()):
        self.text, self.defanged_spans = refang_text(text)
        self.ignore_domains = tuple(d.lower().strip(".") for d in ignore_domains if d)
        self.claimed: List[Tuple[int, int]] = []
        self.items: Dict[Tuple[str, str], Extracted] = {}

    def _overlaps(self, start, end):
        return any(s < end and start < e for s, e in self.claimed)

    def _was_defanged(self, start, end):
        return any(s < end and start < e for s, e in self.defanged_spans)

    def _context(self, start, end):
        a, b = max(0, start - CONTEXT_CHARS), min(len(self.text), end + CONTEXT_CHARS)
        snippet = re.sub(r"\s+", " ", self.text[a:b]).strip()
        return ("…" if a > 0 else "") + snippet + ("…" if b < len(self.text) else "")

    def add(self, ioc_type, value, start, end, subtype=None, host=None, suppressed=None, claim=True):
        if claim:
            self.claimed.append((start, end))
        key = (ioc_type, value)
        item = self.items.get(key)
        if item is None:
            item = Extracted(ioc_type, value, subtype=subtype, first_pos=start, host=host,
                             context=self._context(start, end), suppressed=suppressed)
            self.items[key] = item
        item.count += 1
        if self._was_defanged(start, end):
            item.defanged_in_source = True
            item.suppressed = None if item.suppressed and "file name" in item.suppressed else item.suppressed

    def domain_problem(self, domain: str, start: int, end: int, in_url: bool = False) -> Optional[str]:
        labels = domain.split(".")
        tld = labels[-1]
        if not valid_tld(tld):
            return "not a real top-level domain"
        defanged = self._was_defanged(start, end)
        if not defanged and not in_url:
            if tld in FILE_EXTENSIONS and len(labels) == 2:
                return "looks like a file name"
            if labels[0] in CODE_IDENTIFIERS and len(labels) == 2:
                return "looks like code"
            if labels[0] in HTML_TAGS and len(labels) == 2:
                return "looks like a CSS selector"
            if domain in COM_PROGIDS:
                return "Windows COM object name (code, not a domain)"
            if AV_NAME_RE.search(domain) or (labels[0] in AV_NAME_PREFIXES and len(labels) >= 3):
                return "looks like an antivirus detection name"
            if end < len(self.text) and self.text[end] == "(":
                return "looks like code (function call)"
        if self.ignore_domains and _is_reference_domain(domain, self.ignore_domains) and not _is_reference_domain(domain):
            return "the source's own domain"
        if _is_reference_domain(domain):
            return "reference / vendor domain"
        return None

    def run(self):
        t = self.text

        for m in URL_RE.finditer(t):
            raw = m.group(0).rstrip(".,;:!?'\")>]")
            if raw.count("(") < raw.count(")"):
                raw = raw.rstrip(")")
            start, end = m.start(), m.start() + len(raw)
            try:
                host = (urlparse(raw).hostname or "").lower()
            except ValueError:
                continue
            if not host:
                continue
            problem = None
            try:
                ip = ipaddress.ip_address(host)
                if not ip.is_global:
                    problem = "private / reserved address"
            except ValueError:
                problem = self.domain_problem(host, start, end, in_url=True)
            if host in ("t.me", "telegram.me", "www.t.me", "telegram.dog"):
                problem = "Telegram link (listed under Telegram references)"
            self.add("url", raw, start, end, host=host, suppressed=problem)

        for m in EMAIL_RE.finditer(t):
            if self._overlaps(m.start(), m.end()):
                continue
            value = m.group(0).lower()
            domain = value.split("@", 1)[1]
            problem = None if valid_tld(domain.rsplit(".", 1)[-1]) else "not a real top-level domain"
            self.add("email", value, m.start(), m.end(), suppressed=problem)

        for m in TELEGRAM_RE.finditer(t):
            handle = m.group(1)
            subtype = "invite" if handle.startswith(("+", "joinchat")) else "channel"
            value = handle if subtype == "invite" else handle.lower()
            self.add("telegram", value, m.start(), m.end(), subtype=subtype)

        for m in HASH_RE.finditer(t):
            if self._overlaps(m.start(), m.end()):
                continue
            value = m.group(0).lower()
            problem = None
            if len(set(value)) <= 2 or value.isdigit():
                problem = "placeholder / not a real hash"
            elif re.search(r"commit\W{0,3}$", t[max(0, m.start() - 12):m.start()], re.I):
                problem = "git commit id"
            self.add("hash", value, m.start(), m.end(), subtype=HASH_LABEL[len(value)], suppressed=problem)

        for m in CVE_RE.finditer(t):
            self.add("cve", m.group(0).upper(), m.start(), m.end())

        for m in ATTACK_RE.finditer(t):
            self.add("attack", m.group(0), m.start(), m.end())

        for m in IPV4_RE.finditer(t):
            if self._overlaps(m.start(), m.end()):
                continue
            value = m.group(0)
            ip = ipaddress.ip_address(value)
            problem = None
            if VERSION_CONTEXT_RE.search(t[max(0, m.start() - 10):m.start()]):
                problem = "looks like a version number"
            elif not ip.is_global:
                problem = "private / reserved address"
            elif value in WELL_KNOWN_IPS:
                problem = "well-known public DNS resolver"
            self.add("ip", value, m.start(), m.end(), subtype="ipv4", suppressed=problem)

        for m in IPV6_RE.finditer(t):
            if self._overlaps(m.start(), m.end()):
                continue
            try:
                ip = ipaddress.ip_address(m.group(0))
            except ValueError:
                continue
            self.add("ip", str(ip), m.start(), m.end(), subtype="ipv6",
                     suppressed=None if ip.is_global else "private / reserved address")

        for m in DOMAIN_RE.finditer(t):
            if self._overlaps(m.start(), m.end()):
                continue
            value = m.group(1).lower()
            if value.replace(".", "").isdigit():
                continue
            self.add("domain", value, m.start(), m.end(), suppressed=self.domain_problem(value, m.start(), m.end()))

        return sorted(self.items.values(), key=lambda i: i.first_pos)


def extract_iocs(text: str, ignore_domains=()) -> ExtractionResult:
    """Extract indicators from text. ignore_domains: e.g. the blog's own domain."""
    t0 = time.perf_counter()
    text = text or ""
    truncated = len(text) > MAX_INPUT_CHARS
    text = text[:MAX_INPUT_CHARS]
    items = _Extractor(text, ignore_domains).run()
    return ExtractionResult(items=items, truncated=truncated, chars=len(text), seconds=time.perf_counter() - t0)
