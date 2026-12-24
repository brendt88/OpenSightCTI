"""IOC normalization (refanging), classification and validation."""
import re
import socket
import ipaddress
from urllib.parse import urlparse

from . import connectivity
from .config import DOMAIN_REGEX, HASH_REGEX


def refang_ioc(raw_input: str) -> str:
    cleaned = raw_input.strip()
    cleaned = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    cleaned = re.sub(r"^hxxp://", "http://", cleaned, flags=re.IGNORECASE)
    return cleaned.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")


def classify_and_validate_ioc(raw_input: str):
    if not raw_input or len(raw_input) > 2048:
        return None, None, "Input must be between 1 and 2048 characters."

    ioc = refang_ioc(raw_input)

    if HASH_REGEX.match(ioc):
        return "hash", ioc.lower(), None

    try:
        ip_obj = ipaddress.ip_address(ioc)
        if not ip_obj.is_global or ip_obj.is_multicast:
            return None, None, f"{ioc} is an internal or reserved address. No outside source can know it, so only public addresses can be looked up."
        return "ip", str(ip_obj), None
    except ValueError:
        pass

    if ioc.lower().startswith(("http://", "https://")):
        try:
            parsed = urlparse(ioc)
            hostname = parsed.hostname or ""
            parsed.port   # raises for a port that is not 0-65535
        except ValueError:
            return None, None, "Malformed URL or invalid target hostname."
        is_valid_host = False
        try:
            host_ip = ipaddress.ip_address(hostname)
            if host_ip.is_global and not host_ip.is_multicast:
                is_valid_host = True
        except ValueError:
            if DOMAIN_REGEX.match(hostname):
                is_valid_host = True

        if parsed.scheme in ("http", "https") and is_valid_host:
            return "url", ioc, None
        return None, None, "Malformed URL or invalid target hostname."

    domain_candidate = ioc.lower().rstrip(".")
    if DOMAIN_REGEX.match(domain_candidate):
        return "domain", domain_candidate, None

    return None, None, "That is not something the app can look up. Enter a public IP address, domain, http(s) link, MD5/SHA1/SHA256 hash or CVE ID such as CVE-2024-3400."


def resolve_hostname_to_ip(hostname: str):
    if not hostname or connectivity.is_offline():   # a DNS lookup is also traffic
        return None
    try:
        ip_str = socket.gethostbyname(hostname)
        ip_obj = ipaddress.ip_address(ip_str)
        if not (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
            return ip_str
    except (socket.gaierror, ValueError):
        pass
    return None
