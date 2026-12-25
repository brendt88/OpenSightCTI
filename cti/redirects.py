"""Links that only pass the visitor on: google.com/url?q=..., Outlook Safe Links, URL Defense.

The address that matters is the one inside. Only services whose job is to pass visitors on are listed: a link such as
twitter.com/share?url=... also has an address inside it, but that one is a page somebody wanted to share.
"""
import base64
import binascii
import re
from urllib.parse import parse_qs, unquote, urlsplit

MAX_STEPS = 3       # a redirect inside a redirect
_LINK = re.compile(r"(?i)^https?://[^\s/]+\.[^\s/]+")
_GOOGLE = re.compile(r"(?:www\.|m\.)?google\.(?:com?\.)?[a-z]{2,3}")

# (host, start of the path, names of the parameters that hold the target)
_QUERY = [
    (_GOOGLE, "/url", ("q", "url")),
    (re.compile(r"(?:www\.)?googleadservices\.com|adclick\.g\.doubleclick\.net|googleads\.g\.doubleclick\.net"), "/", ("adurl",)),
    (re.compile(r"lm?\.(?:facebook|instagram)\.com"), "/", ("u",)),
    (re.compile(r"(?:www\.)?facebook\.com"), "/l.php", ("u",)),
    (re.compile(r"(?:www\.)?linkedin\.com"), "/redir/", ("url",)),
    (re.compile(r"(?:www\.|m\.)?youtube\.com"), "/redirect", ("q",)),
    (re.compile(r"(?:[\w-]+\.)?safelinks\.protection\.(?:outlook\.com|office365\.us)|statics\.teams\.cdn\.office\.net"), "/", ("url",)),
    (re.compile(r"slack-redir\.net"), "/link", ("url",)),
    (re.compile(r"(?:www\.)?duckduckgo\.com"), "/l/", ("uddg",)),
    (re.compile(r"out\.reddit\.com"), "/", ("url",)),
    (re.compile(r"steamcommunity\.com"), "/linkfilter", ("url", "u")),
    (re.compile(r"(?:m\.)?vk\.com"), "/away.php", ("to",)),
    (re.compile(r"t\.umblr\.com"), "/redirect", ("z",)),
]


def _inside(url: str) -> str:
    parts = urlsplit(url)
    host, path = (parts.hostname or "").lower(), parts.path or "/"
    for rx, start, names in _QUERY:
        if rx.fullmatch(host) and path.lower().startswith(start):
            query = parse_qs(parts.query.replace("&amp;", "&"))
            for n in names:
                if query.get(n):
                    return query[n][0]
    if _GOOGLE.fullmatch(host) and path.startswith("/amp/"):
        rest = path[5:].removeprefix("s/")
        return f"https://{rest}" if "." in rest.split("/")[0] else ""
    if host in ("bing.com", "www.bing.com") and path.startswith("/ck/a"):
        code = (parse_qs(parts.query.replace("&amp;", "&")).get("u") or [""])[0]
        if code.startswith("a1"):
            raw = code[2:].replace("-", "+").replace("_", "/")
            try:
                return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8")
            except (binascii.Error, ValueError):
                return ""
    if host in ("urldefense.com", "urldefense.us") and path.startswith("/v3/__"):
        inner = url.split("/v3/__", 1)[1].split("__;", 1)[0].rstrip("_")
        return re.sub(r"^(https?):/(?!/)", r"\1://", inner)
    if host == "urldefense.proofpoint.com" and path.startswith(("/v1/url", "/v2/url")):
        code = (parse_qs(parts.query).get("u") or [""])[0]
        return unquote(code.replace("-", "%").replace("_", "/")) if path.startswith("/v2") else code
    return ""


def target(url: str) -> str:
    """The address behind a redirect link, or "" when it is no such link."""
    found = ""
    for _ in range(MAX_STEPS):
        try:
            inner = _inside(found or url).strip()
        except ValueError:
            break
        if not _LINK.match(inner):
            break
        found = re.split(r"[\s<>\"'`]", inner)[0]
    return found
