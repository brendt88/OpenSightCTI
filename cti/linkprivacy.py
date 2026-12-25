"""Takes personal details out of a link before it is looked up or saved.

A link from an alert often names the victim: https://site.top/reset?user=jane@company.com&token=S3cret. Looking it up
as it is would hand the address and the token to every outside source, and keep them in the database. So the parts that
look personal or secret are left out, and the page says so. What stays: the site, the path and ordinary parameters
(?id=5, ?file=a.exe), because a malware link is only recognised by its exact address.

A link that a blocklist or a followed source has already published is public, so it is looked up unchanged.
"""
import base64
import binascii
import re
from urllib.parse import quote, unquote, unquote_plus, urlsplit

from .db import connect, get_cached_report

EMAIL, ACCOUNT, TOKEN, NUMBER = "email address", "account or name", "login token", "long number"
MAX_DEPTH = 3       # a link inside a link inside a link

_EMAIL = re.compile(r"[A-Za-z0-9._%+'-]{1,64}(?:@|%40)(?:[A-Za-z0-9-]{1,63}\.){1,6}[A-Za-z]{2,24}(?![A-Za-z0-9])", re.I)
_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}")
_LINK = re.compile(r"(?:https?:)?//[^\s/]+\.", re.I)
# Parameter names, without punctuation and in lower case
_ACCOUNT_NAMES = re.compile(r"(?:e?mail|emailaddress|user|username|userid|uname|uid|login|loginhint|loginid|account|accountid|acct|customer|customerid|clientid|"
                            r"member|memberid|employee|employeeid|staffid|firstname|lastname|fullname|surname|phone|phonenumber|mobile|tel|address|dob|birthday|"
                            r"ssn|iban|recipient|upn|victim|to|cc|bcc)")
_SECRET_NAMES = re.compile(r"(?:.*token|.*secret|.*password|.*signature|.*credential|.*sessionid|jwt|session|sess|sid|phpsessid|jsessionid|auth|authkey|authorization|"
                           r"key|apikey|accesskey|pass|passwd|pwd|pin|otp|mfa|code|authcode|sig|hmac|nonce|state|assertion|samlrequest|samlresponse|relaystate|"
                           r"ticket|invite|invitation|resetkey|magic|cookie)")
# .../reset/<something long> in the path
_SECRET_PATH = re.compile(r"(?:reset|verify|verification|confirm|confirmation|activate|activation|invite|invitation|unsubscribe|magic|magiclink|token|session|sso|optout)", re.I)


def _hidden_email(value: str) -> bool:
    """Phishing links often carry the victim's address as Base64."""
    raw = value.rstrip("=")
    if not 8 <= len(raw) <= 400 or not re.fullmatch(r"[A-Za-z0-9+/_-]+", raw):
        return False
    try:
        text = base64.b64decode(raw.replace("-", "+").replace("_", "/") + "=" * (-len(raw) % 4), validate=True).decode("ascii")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return bool(_EMAIL.search(text))


def _random(value: str) -> bool:
    """Long and mixed, like a session key: letters and digits, no words."""
    plain = re.sub(r"[-_.~+/=]", "", value)
    return len(plain) >= 20 and plain.isalnum() and any(c.isdigit() for c in plain) and any(c.isalpha() for c in plain)


def _personal(name: str, value: str) -> str:
    """What is personal about one parameter, or "" when it can stay."""
    text = unquote_plus(unquote_plus(value))
    key = re.sub(r"[^a-z]", "", unquote_plus(name).lower().removeprefix("amp;"))
    if _EMAIL.search(text) or _hidden_email(text):
        return EMAIL
    if not text:
        return ""
    if _SECRET_NAMES.fullmatch(key) or _JWT.search(text):
        return TOKEN
    if _ACCOUNT_NAMES.fullmatch(key):
        return ACCOUNT
    if re.fullmatch(r"\+?[\d ().-]{8,}", text) and sum(c.isdigit() for c in text) >= 8:
        return NUMBER
    return TOKEN if _random(text) else ""


def _parameters(text: str, removed: list, depth: int) -> str:
    """a=1&user=x -> a=1. Also a query or fragment without names: #jane@company.com"""
    kept = []
    for part in text.split("&"):
        name, eq, value = part.partition("=")
        if not eq:
            name, value = "", part
        plain = unquote(value)
        if _LINK.match(plain) and depth < MAX_DEPTH:           # a redirect: the target matters, its own personal parts do not
            inner, gone = clean(plain, depth + 1)
            removed += gone
            part = name + eq + (value if not gone else quote(inner, safe="") if plain != value else inner)
        elif what := _personal(name, value):
            removed.append(what)
            continue
        kept.append(part)
    return "&".join(kept)


def _path(path: str, removed: list) -> str:
    out, before = [], ""
    for part in path.split("/"):
        part, semi, rest = part.partition(";")                 # /page;jsessionid=...
        if semi:
            stays = [p for p in rest.split(";") if "=" not in p or not _personal(*p.split("=", 1))]
            if len(stays) < rest.count(";") + 1:
                removed.append(TOKEN)
            rest = ";".join(stays)
        text = unquote(part)
        what = EMAIL if _EMAIL.search(text) or _hidden_email(text) else TOKEN if _JWT.search(text) or (_SECRET_PATH.fullmatch(before) and _random(text)) else ""
        if what:
            removed.append(what)
        out.append(("" if what else part) + (";" + rest if semi and rest else ""))
        before = text
    return "/".join(out)


def clean(url: str, depth: int = 0) -> tuple:
    """(link without personal parts, [what was left out]). A link without any comes back exactly as it was."""
    removed = []
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, removed
    site = parts.netloc
    if "@" in site:
        site = site.rsplit("@", 1)[1]
        removed.append(ACCOUNT)
    path = _path(parts.path, removed)
    query = _parameters(parts.query, removed, depth) if parts.query else ""
    fragment = _parameters(parts.fragment, removed, depth) if parts.fragment else ""
    if not removed:
        return url, removed
    return (f"{parts.scheme}:" if parts.scheme else "") + f"//{site}{path}" + (f"?{query}" if query else "") + (f"#{fragment}" if fragment else ""), list(dict.fromkeys(removed))


def _published(url: str) -> bool:
    """On a blocklist, or reported by a source the user follows: everybody can read it already."""
    from .publishers import KIND_SQL
    with connect() as conn:
        return bool(conn.execute("SELECT 1 FROM feed_indicators WHERE type = 'url' AND value = ? LIMIT 1", (url,)).fetchone() or conn.execute(
            f"""SELECT 1 FROM observables o JOIN sightings s ON s.observable_id = o.id
                WHERE o.type = 'url' AND o.value = ? AND {KIND_SQL} = 'report' AND s.source LIKE '%:%' LIMIT 1""", (url,)).fetchone())


def for_lookup(ioc_type: str, value: str) -> tuple:
    """(what may be looked up and saved, [what was left out]) for any indicator."""
    if ioc_type != "url":
        return value, []
    safe, removed = clean(value)
    if removed and _published(value):
        return value, []
    return safe, removed


def saved(ioc_type: str, value: str, exact: bool = False):
    """The saved lookup of an indicator, or None. report["left_out"] says what the looked-up link did not contain."""
    safe, removed = (value, []) if exact else for_lookup(ioc_type, value)
    report = get_cached_report(f"{ioc_type}:{safe}")
    if report:
        report["left_out"] = removed
    return report
