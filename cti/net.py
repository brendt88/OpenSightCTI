"""Polite outbound HTTP: every upstream request goes through here.

Per source it enforces:
  - a minimum interval between requests (requests queue briefly rather than burst),
  - a daily request cap (persisted in SQLite, so restarts don't reset it),
  - a cooldown after HTTP 429, honouring Retry-After.
There are no automatic retries: a refused/limited request fails fast and the lookup
continues with the other sources. In offline mode every request is refused before anything is sent.
"""
import ipaddress
import socket
import threading
import time
from urllib.parse import urljoin, urlparse

import requests
from urllib3.connectionpool import HTTPConnectionPool, HTTPSConnectionPool

from . import config, connectivity
from .config import (
    USER_AGENT, HTTP_TIMEOUT, MAX_LIMITER_WAIT, DEFAULT_429_COOLDOWN,
    RATE_LIMITS, DEFAULT_RATE_LIMIT,
)
from .db import get_source_usage_today, increment_source_usage

_SECRET_NAMES = (
    "VT_API_KEY", "OTX_API_KEY", "GEMINI_API_KEY", "ABUSECH_AUTH_KEY", "GREYNOISE_API_KEY",
    "ABUSEIPDB_API_KEY", "URLSCAN_API_KEY", "TELEGRAM_API_HASH", "BLUESKY_APP_PASSWORD", "GITHUB_TOKEN",
)


def redact(text) -> str:
    """Replace any configured secret in text with [REDACTED]. Some providers (abuse.ch exports) put the
    key in the URL path, and request errors include the URL, so every error message passes through here."""
    text = str(text)
    for name in _SECRET_NAMES:
        secret = (getattr(config, name, None) or "").strip()
        if len(secret) >= 8:
            text = text.replace(secret, "[REDACTED]")
    return text


class SourceRateLimited(requests.RequestException):
    """Raised instead of sending a request that would break a source's limits.

    Subclasses RequestException so existing `except requests.RequestException` handlers catch it.
    """


class OfflineMode(SourceRateLimited):
    """Raised instead of sending anything while offline mode is on. Handled like "ask again later", so
    collectors stop politely and no source is marked as failing."""


def guard():
    if connectivity.is_offline():
        raise OfflineMode(connectivity.MESSAGE)


class SourceLimiter:
    def __init__(self, source: str, min_interval: float, daily_cap):
        self.source = source
        self.min_interval = min_interval
        self.daily_cap = daily_cap
        self._lock = threading.Lock()
        self._next_slot = 0.0
        self._cooldown_until = 0.0

    def acquire(self):
        with self._lock:
            now = time.monotonic()
            if now < self._cooldown_until:
                raise SourceRateLimited(
                    f"{self.source} rate limited: backing off for {int(self._cooldown_until - now)}s after HTTP 429"
                )
            if self.daily_cap is not None and get_source_usage_today(self.source) >= self.daily_cap:
                raise SourceRateLimited(f"{self.source} daily request cap ({self.daily_cap}) reached; resets 00:00 UTC")
            wait = max(0.0, self._next_slot - now)
            if wait > MAX_LIMITER_WAIT:
                raise SourceRateLimited(f"{self.source} rate limited: request queue is full, try again shortly")
            self._next_slot = max(now, self._next_slot) + self.min_interval
        if wait:
            time.sleep(wait)
        increment_source_usage(self.source)

    def cooldown(self, seconds: float):
        with self._lock:
            self._cooldown_until = max(self._cooldown_until, time.monotonic() + seconds)


_limiters = {}
_limiters_lock = threading.Lock()


def limiter_for(source: str) -> SourceLimiter:
    with _limiters_lock:
        if source not in _limiters:
            # "rss:blog.example.com" falls back to the "rss:*" family rule, then the global default
            family = source.split(":", 1)[0] + ":*" if ":" in source else None
            interval, cap = RATE_LIMITS.get(source) or RATE_LIMITS.get(family) or DEFAULT_RATE_LIMIT
            _limiters[source] = SourceLimiter(source, interval, cap)
        return _limiters[source]


def _retry_after_seconds(resp) -> float:
    try:
        return min(max(float(resp.headers.get("Retry-After", "")), 1.0), 3600.0)
    except ValueError:
        return float(DEFAULT_429_COOLDOWN)


def request(source: str, method: str, url: str, public_only: bool = False, **kwargs) -> requests.Response:
    guard()
    limiter = limiter_for(source)
    limiter.acquire()
    guard()   # acquire() may have waited in the queue while the user switched to offline
    headers = {"User-Agent": USER_AGENT}
    headers.update(kwargs.pop("headers", None) or {})
    kwargs.setdefault("timeout", HTTP_TIMEOUT)
    try:
        resp = (_public_request if public_only else requests.request)(method, url, headers=headers, **kwargs)
    except requests.RequestException as exc:
        if isinstance(exc, (requests.ConnectionError, requests.Timeout)):
            connectivity.note_failure(source)
        # Re-raise without the original (URL-bearing) exception attached, so no key can leak via tracebacks
        raise requests.RequestException(f"{type(exc).__name__}: {redact(exc)}") from None
    connectivity.note_success()
    if resp.status_code == 429:
        limiter.cooldown(_retry_after_seconds(resp))
    return resp


def get(source: str, url: str, **kwargs) -> requests.Response:
    return request(source, "GET", url, **kwargs)


def post(source: str, url: str, **kwargs) -> requests.Response:
    return request(source, "POST", url, **kwargs)


# --- FETCHING USER/THIRD-PARTY SUPPLIED URLS (RSS feeds, article pages) ---
class UnsafeURL(ValueError):
    pass


_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def ensure_public_url(url: str):
    """Refuse anything that isn't http(s) to a public internet address. Feed and article URLs come from
    users and from third-party feeds, so this stops them pointing the app at the local network."""
    try:
        parsed = urlparse(url)
        parsed.port
    except ValueError:
        raise UnsafeURL("that is not a valid web address") from None
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise UnsafeURL("only http(s) URLs are allowed")
    try:
        infos = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80),
                                   proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError):
        raise UnsafeURL(f"cannot resolve host {parsed.hostname}") from None
    for info in infos:
        if not _is_public(info[4][0]):
            raise UnsafeURL(f"{parsed.hostname} resolves to a non-public address; refusing to fetch")


def _is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if ip.version == 6 and ip in _NAT64:   # an IPv4 address in IPv6 clothing: judge the IPv4 one
        ip = ipaddress.ip_address(int(ip) & 0xFFFFFFFF)
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


# ensure_public_url asks DNS, and connecting asks DNS a second time. A hostile DNS server can answer "public" first and
# "192.168.1.1" the second time (DNS rebinding), so the address that was really connected to is checked as well, before
# anything is sent.
class _CheckPeer:
    def _new_conn(self):
        sock = super()._new_conn()
        try:
            address = sock.getpeername()[0]
            if not _is_public(address):
                raise UnsafeURL(f"{self.host} led to a non-public address; refusing to fetch")
        except (OSError, UnsafeURL):
            sock.close()
            raise
        return sock


class _HTTPPool(HTTPConnectionPool):
    ConnectionCls = type("CheckedHTTP", (_CheckPeer, HTTPConnectionPool.ConnectionCls), {})


class _HTTPSPool(HTTPSConnectionPool):
    ConnectionCls = type("CheckedHTTPS", (_CheckPeer, HTTPSConnectionPool.ConnectionCls), {})


class _PublicOnly(requests.adapters.HTTPAdapter):
    """Behind a company proxy the proxy makes the connection, so there only ensure_public_url can check."""
    def init_poolmanager(self, *args, **kwargs):
        super().init_poolmanager(*args, **kwargs)
        self.poolmanager.pool_classes_by_scheme = {"http": _HTTPPool, "https": _HTTPSPool}


def _public_request(method: str, url: str, **kwargs) -> requests.Response:
    with requests.Session() as session:
        for scheme in ("http://", "https://"):
            session.mount(scheme, _PublicOnly())
        return session.request(method, url, **kwargs)


def get_public(source: str, url: str, *, max_bytes: int = 5_000_000, timeout: float = 20,
               headers=None, max_redirects: int = 5) -> requests.Response:
    """GET a public URL with a size cap; every redirect hop is re-checked with ensure_public_url.
    The returned response has .content loaded and .final_url set (304 responses have empty content)."""
    for _ in range(max_redirects + 1):
        guard()   # before ensure_public_url: that one asks DNS
        try:
            ensure_public_url(url)
        except UnsafeURL as exc:
            if "cannot resolve" in str(exc):
                connectivity.note_failure(source)
            raise
        resp = request(source, "GET", url, public_only=True, headers=headers, timeout=timeout, stream=True, allow_redirects=False)
        location = resp.headers.get("Location")
        if resp.status_code in (301, 302, 303, 307, 308) and location:
            resp.close()
            url = urljoin(url, location)
            continue
        chunks, size = [], 0
        try:
            for chunk in resp.iter_content(65536):
                guard()   # going offline also stops a download that is under way
                size += len(chunk)
                if size > max_bytes:
                    raise ValueError(f"response larger than {max_bytes // 1_000_000} MB; skipped")
                chunks.append(chunk)
        except requests.RequestException as exc:
            raise requests.RequestException(f"{type(exc).__name__}: {redact(exc)}") from None
        finally:
            resp.close()
        resp._content = b"".join(chunks)
        resp.final_url = url
        return resp
    raise requests.RequestException("too many redirects")
