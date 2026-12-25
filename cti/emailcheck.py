"""Email analyser: paste a suspicious email's raw source (or upload the .eml) and see who really sent it.

  - Sender identity: display name vs real address, Reply-To, Return-Path, brand impersonation and look-alike domains
  - Authentication: SPF / DKIM / DMARC (and Microsoft compauth) as recorded by the receiving mail server, with alignment
  - Delivery path: every Received hop, oldest first, the originating IP and delays between hops
  - Content: links whose text shows a different site than they go to, risky attachments (with SHA256), pressure language
  - ZIP attachments: the names inside are listed, nothing is unpacked
  - Every sender domain, originating IP, link and attachment hash goes through Alert Triage for a verdict

Text processing only: no links are opened, no attachments are run, nothing is stored.
"""
import hashlib
import io
import ipaddress
import re
import zipfile
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parsedate_to_datetime

from lxml import etree, html as lxml_html

from . import redirects
from .extract import refang_text, registrable_domain
from .feeds import url_host
from .lookalike import BRANDS, FREE_MAIL, brand_claims as _brand_claims, lookalike as _lookalike

MAX_BYTES = 10 * 1024 * 1024
MAX_REPLY_TO = 20      # real emails have one; many more is itself a warning sign
MAX_HOPS = 60
MAX_ADDRESS_LINE = 20_000   # hundreds of addresses. The email parser gets very slow on endless ones

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
              "rb.gy", "tiny.cc", "t.ly", "s.id"}
RISKY_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "msi", "dll",
             "jar", "iso", "img", "vhd", "vhdx", "one", "html", "htm", "shtml", "svg", "xll", "docm", "xlsm", "pptm", "dotm",
             "xlam", "chm", "reg", "url", "cpl"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "cab", "ace", "arj", "xz"}
PRESSURE = [
    r"verify (your|the) (account|identity|mailbox)", r"(password|account|mailbox) (will )?(expire|be suspended|be (de)?activated|be closed)",
    r"within \d+ ?(hours|hrs|days)", r"\burgent(ly)?\b", r"immediate(ly)? action", r"action required", r"mailbox (is )?(full|storage)",
    r"unusual (sign-?in|activity)", r"confirm your (details|payment|password)", r"(update|change) (of )?(bank|payment) details",
    r"wire transfer", r"gift ?cards?", r"invoice (is )?(attached|overdue)", r"payment (failed|declined|overdue)",
    r"click (here|below) to", r"(shared|sent) you a (document|file)", r"voice ?mail", r"you have (\d+ )?(pending|undelivered) (messages|emails)",
]
_DOMAIN_IN_TEXT = re.compile(r"(?i)\b(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,24})\b")
_IP_IN_BRACKETS = re.compile(r"\[(?:IPv6:)?([0-9a-fA-F:.]{7,45})\]")
_IP_BARE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")
_TAGS = re.compile(r"<[^<>]+>")
_ADDRESS_LINES = re.compile(rb"(?im)^(?:from|reply-to|return-path|sender|to|cc|message-id):[^\n]*(?:\n[ \t][^\n]*)*")
_DOC_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "txt", "csv"}
_FILE_NAME = r"[^\s\\/:*?\"<>|,;()\[\]][^\\/:*?\"<>|,;()\[\]\r\n]{0,150}?\.[A-Za-z0-9]{1,8}(?![\w.])"
# "Attachment: Invoice.html (SHA256 4a3f...)" in a forwarded or copied email, where the file itself is missing
_NAMED_IN_TEXT = re.compile(r"(?im)^[ \t>*-]{0,10}(?:e-?mail[ \t]+)?attach(?:ment|ed file)s?(?:[ \t]*name)?[ \t]*[:=][ \t]*([^\r\n]{3,1000})")
_HASHES = {"sha256": re.compile(r"(?<![0-9a-zA-Z])[0-9a-fA-F]{64}(?![0-9a-zA-Z])"), "md5": re.compile(r"(?<![0-9a-zA-Z])[0-9a-fA-F]{32}(?![0-9a-zA-Z])")}
_CUT_OUT = re.compile(rb"(?i)truncat|removed|stripped|omitted|redacted|not included")
MAX_INSIDE = 200       # file names read from one ZIP


def _dom(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].strip().strip(">").lower() if "@" in (addr or "") else ""


def _reg(domain: str) -> str:
    return registrable_domain(domain) if domain else ""


def _clean(value) -> str:
    return re.sub(r"\s+", " ", str(value or "")).strip()


def _public_ip(s: str):
    try:
        ip = ipaddress.ip_address(s)
        return str(ip) if ip.is_global else None
    except ValueError:
        return None


def _header(msg, name) -> str:
    """One header as clean text. Python's parser can crash on deliberately broken headers: use the raw text then."""
    try:
        return _clean(msg.get(name, ""))
    except Exception:
        return _clean(next((v for k, v in msg.raw_items() if k.lower() == name.lower()), ""))


def _all_headers(msg, name) -> list:
    try:
        return [str(v) for v in msg.get_all(name) or []]
    except Exception:
        return [str(v) for k, v in msg.raw_items() if k.lower() == name.lower()]


def _addresses(value: str) -> list:
    """[(name, address), ...] from an address header, however malformed."""
    try:
        return getaddresses([value[:20_000]])
    except (RecursionError, ValueError, IndexError):
        return [("", a) for a in re.findall(r"[\w.+-]{1,64}@[\w.-]{1,253}", value[:20_000])]


def _html_links(markup: str) -> list:
    """[(address, visible text), ...] for every link, read the way a browser would (quoted or not)."""
    if not markup.strip():
        return []
    try:
        root = lxml_html.document_fromstring(markup.encode("utf-8", "replace"), parser=lxml_html.HTMLParser(encoding="utf-8"))
    except (etree.LxmlError, ValueError):
        return []
    return [(re.sub(r"[\t\r\n]", "", a.get("href")).strip(), _clean(" ".join(a.itertext()))[:2000])
            for a in root.iter("a", "area") if a.get("href")]


def _parse_auth(results: str) -> dict:
    """Authentication-Results -> {'spf': {...}, 'dkim': [..], 'dmarc': {...}, 'compauth': {...}}."""
    out = {"raw": results, "dkim": []}
    for part in results.split(";"):
        m = re.match(r"\s*(spf|dkim|dmarc|compauth|arc)\s*=\s*([a-z]+)(.*)", part, re.I | re.S)
        if not m:
            continue
        mech, result, rest = m.group(1).lower(), m.group(2).lower(), _clean(m.group(3))
        props = dict((k.lower(), v.strip('"')) for k, v in re.findall(r"([\w.]+)=(\"[^\"]*\"|[^\s;()]+)", rest))
        entry = {"result": result, "detail": rest, "props": props}
        if mech == "dkim":
            out["dkim"].append(entry)
        elif mech not in out:
            out[mech] = entry
    return out


def _extension(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower().strip() if "." in name else ""


def _names_in_zip(data: bytes) -> list:
    """The file names inside a ZIP. Only its table of contents is read: nothing is unpacked, so a ZIP bomb is harmless."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            return [i.filename[:200] for i in z.infolist()[:MAX_INSIDE] if not i.is_dir()]
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError, EOFError, IndexError):
        return []


def _attachment(part, filename, ctype, data) -> dict:
    """One attached file. Mail gateways sometimes cut the file out and leave a note, so its hash must not be
    taken from the note: use the one the gateway wrote in the headers, if there is one."""
    found = {"name": filename or "(no name)", "type": ctype, "size": len(data) if data else 0, "sha256": None, "md5": None,
             "inside": [], "note": ""}
    reported, inside = "", []
    for name, value in list(part.raw_items())[:50]:
        value = str(value)[:5000]
        if re.search(r"(?i)sha-?256|md5|hash", name):
            reported += " " + value
        elif re.search(r"(?i)attachment.*(?:contents|files)", name):
            inside += re.findall(_FILE_NAME, value)
    cut = bool(data) and len(data) < 3000 and _extension(found["name"]) not in ("txt", "csv", "html", "htm") \
        and data.isascii() and bool(_CUT_OUT.search(data))
    if data and not cut:
        found.update(sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest())
        inside = _names_in_zip(data) or inside if data.startswith(b"PK") else inside
    else:
        found["size"] = None
        for algo, pattern in _HASHES.items():
            m = pattern.search(reported)
            found[algo] = m.group(0).lower() if m else None
        found["note"] = "The file was cut out of this email" + (
            ". Hash as written in its headers, not checked" if found["sha256"] or found["md5"] else ", so there is no hash")
    found["inside"] = list(dict.fromkeys(n.strip() for n in inside))[:MAX_INSIDE]
    return found


def _named_in_text(text: str, known) -> list:
    """Attachments that are only mentioned in the text. The hash belongs to a file only if it follows that name."""
    out, seen = [], {n.lower() for n in known}
    for line in list(_NAMED_IN_TEXT.finditer(text[:500_000]))[:20]:
        names = [m for m in re.finditer(_FILE_NAME, line.group(1)) if _extension(m.group(0)) in RISKY_EXT | ARCHIVE_EXT | _DOC_EXT]
        for m, after in zip(names, names[1:] + [None]):
            name = m.group(0).strip()
            if name.lower() in seen or len(out) >= 20:
                continue
            seen.add(name.lower())
            rest = line.group(1)[m.end():after.start() if after else None]
            hashes = {a: (p.search(rest) or [None])[0] for a, p in _HASHES.items()}
            out.append({"name": name, "type": "—", "size": None, **{a: h.lower() if h else None for a, h in hashes.items()}, "inside": [],
                        "note": "Only named in the text: the file is not in what was pasted" + (". Hash as written there, not checked" if any(hashes.values()) else "")})
    return out


def _received_hops(headers):
    hops = []
    for raw in reversed(headers):  # oldest first
        h = _clean(raw)
        body, _, date_part = h.rpartition(";")
        if not body:
            body, date_part = h, ""
        frm = re.search(r"\bfrom\s+(\S+)", body, re.I)
        by = re.search(r"\bby\s+(\S+)", body, re.I)
        with_ = re.search(r"\bwith\s+(\S+)", body, re.I)
        from_part = body[frm.start():by.start()] if frm and by and by.start() > frm.start() else (body[frm.start():] if frm else "")
        ips = [ip for ip in _IP_IN_BRACKETS.findall(from_part) + _IP_BARE.findall(from_part)]
        when = None
        try:
            when = parsedate_to_datetime(date_part.strip()) if date_part.strip() else None
        except (TypeError, ValueError, IndexError):
            when = None
        hops.append({"from": frm.group(1) if frm else "", "by": by.group(1).rstrip(";") if by else "",
                     "with": with_.group(1) if with_ else "", "ips": list(dict.fromkeys(ips)),
                     "public_ip": next((p for p in map(_public_ip, ips) if p), None),
                     "time": when, "raw": h})
    prev = None
    for hop in hops:
        hop["delay"] = None
        if prev and hop["time"] and prev["time"]:
            try:
                hop["delay"] = int((hop["time"] - prev["time"]).total_seconds())
            except TypeError:  # naive vs aware datetimes
                hop["delay"] = None
        if hop["time"]:
            prev = hop
    return hops


def _body_parts(msg):
    texts, htmls, attachments = [], [], []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        filename = part.get_filename()
        disposition = (part.get_content_disposition() or "").lower()
        if filename or disposition == "attachment" or (ctype.startswith(("application/", "image/", "audio/", "video/"))
                                                       and ctype not in ("application/pgp-signature",)):
            data = None
            try:
                data = part.get_payload(decode=True)
            except Exception:  # malformed encodings: still list the attachment
                data = None
            attachments.append(_attachment(part, filename, ctype, data))
            continue
        try:
            content = part.get_content()
        except Exception:
            payload = part.get_payload(decode=True)
            content = payload.decode("utf-8", "replace") if isinstance(payload, bytes) else str(part.get_payload())
        if not isinstance(content, str):
            continue
        (htmls if ctype == "text/html" else texts).append(content)
    return "\n".join(texts), "\n".join(htmls), attachments


def _flag(findings, severity, title, detail):
    findings.append({"severity": severity, "title": title, "detail": detail})


# At least one of these must be present: a PDF, picture or program is not an email, whatever its file name says
KNOWN_HEADERS = {"from", "to", "subject", "date", "received", "return-path", "message-id", "reply-to", "sender",
                 "authentication-results", "received-spf", "delivered-to", "dkim-signature", "mime-version", "cc"}


# Written by mail programs, never by hand: one is enough. Otherwise "Subject: cake" above a note would count as an email.
MACHINE_HEADERS = KNOWN_HEADERS - {"from", "to", "cc", "subject", "date", "sender", "reply-to"}


def _is_email(msg) -> bool:
    names = {k.lower() for k in msg.keys()}
    has_address = any(re.search(r"[^\s@]@[^\s@]", _header(msg, h)) for h in ("From", "Sender", "Reply-To", "To"))
    # "Sent" is how Outlook prints the date when an email is copied as text
    return bool(names & MACHINE_HEADERS) or has_address or len(names & (KNOWN_HEADERS | {"sent"})) >= 3


def upload_problem(filename: str, start: bytes):
    """Why an uploaded file is refused, or None. The browser's file filter is only a hint, so the server decides."""
    name = filename.lower().strip()
    if name.endswith(".msg") or start.startswith(b"\xd0\xcf\x11\xe0"):
        return "That is an Outlook .msg file, which cannot be read here. In Outlook use Save as > .eml, or paste the message source."
    if not name.endswith(".eml"):
        return "Only .eml files can be uploaded. For anything else, paste the email's source text into the box."
    return None if start.strip() else "That file is empty."


def analyse(raw) -> dict:
    """Raw email (str or bytes) -> identity, authentication, hops, content, findings and indicators for triage."""
    try:
        return _analyse(raw)
    except RecursionError:
        return {"error": "This email has too many parts nested inside each other to read. Real emails do not look like "
                         "that: treat it as suspicious."}


def _analyse(raw) -> dict:
    if isinstance(raw, str):
        raw = raw.replace("\r\n", "\n").lstrip("\n ").encode("utf-8", "replace")
    raw = raw[:MAX_BYTES].removeprefix(b"\xef\xbb\xbf")   # some programs save an invisible marker first
    # Shared samples are often defanged (name[@]site[.]com), which the email parser cannot read as an address
    head, gap, body = raw.partition(b"\n\n")
    raw = _ADDRESS_LINES.sub(lambda m: refang_text(m.group(0)[:MAX_ADDRESS_LINE].decode("latin-1"))[0].encode("latin-1"), head) + gap + body
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    if not _is_email(msg):
        return {"error": "This does not look like an email: no sender address or mail server headers were found. Paste the "
                         "message source starting at the first header line (for example Received:, Return-Path: or From:). "
                         "For an alert or a ticket, use Alert Triage."}

    findings = []
    get = lambda name: _header(msg, name)
    from_name, from_addr = next(iter(_addresses(get("From"))), ("", ""))
    from_dom = _dom(from_addr)
    reply_to = [a for _, a in _addresses(get("Reply-To")) if a]
    if len(reply_to) > MAX_REPLY_TO:
        _flag(findings, "medium", "Unusual number of Reply-To addresses",
              f"{len(reply_to):,} or more addresses (normal is one). Only the first {MAX_REPLY_TO} were checked.")
        reply_to = reply_to[:MAX_REPLY_TO]
    return_path = get("Return-Path").strip("<>")
    sender = get("Sender")
    msg_id_dom = _dom(get("Message-ID").strip("<>"))
    subject = get("Subject")

    # --- Authentication (topmost header = added by the receiving server, the one to trust) ---
    auth_headers = _all_headers(msg, "Authentication-Results") or _all_headers(msg, "ARC-Authentication-Results")
    auth = _parse_auth(_clean(auth_headers[0])) if auth_headers else None
    received_spf = get("Received-SPF")
    spf = (auth or {}).get("spf") or ({"result": received_spf.split()[0].lower(), "detail": received_spf, "props": {}}
                                       if received_spf else None)
    dmarc = (auth or {}).get("dmarc")
    compauth = (auth or {}).get("compauth")
    dkims = (auth or {}).get("dkim", [])
    spf_domain = (spf or {}).get("props", {}).get("smtp.mailfrom", "") or return_path
    spf_domain = _dom(spf_domain) or spf_domain.lower()
    dkim_domains = [d["props"].get("header.d", "") or _dom(d["props"].get("header.i", "")) for d in dkims if d["result"] == "pass"]
    dkim_domains = [d for d in dkim_domains if d and d != "none"]
    spf_aligned = bool(from_dom and spf_domain and _reg(spf_domain) == _reg(from_dom))
    dkim_aligned = any(_reg(d) == _reg(from_dom) for d in dkim_domains if d) if from_dom else False

    checks = []
    if auth or spf:
        checks.append({"name": "SPF", "result": (spf or {}).get("result", "none"),
                       "meaning": "Is the sending server allowed to send for the envelope domain?",
                       "domain": spf_domain, "aligned": spf_aligned})
        dk = dkims[0] if dkims else None
        checks.append({"name": "DKIM", "result": ("pass" if dkim_domains else (dk["result"] if dk else "none")),
                       "meaning": "Was the message signed by the domain, and unchanged in transit?",
                       "domain": ", ".join(dkim_domains) or (dk["props"].get("header.d", "").replace("none", "") if dk else ""),
                       "aligned": dkim_aligned})
        checks.append({"name": "DMARC", "result": (dmarc or {}).get("result", "none"),
                       "meaning": "Does the visible From domain's owner vouch for it (SPF or DKIM passing for that same domain)?",
                       "domain": (dmarc or {}).get("props", {}).get("header.from", from_dom), "aligned": None})
        if compauth:
            checks.append({"name": "Microsoft compauth", "result": compauth["result"],
                           "meaning": "Microsoft 365's combined verdict (it also uses its own reputation data).",
                           "domain": compauth["props"].get("reason", ""), "aligned": None})

        if (dmarc or {}).get("result") in ("fail", "permerror"):
            _flag(findings, "high", "DMARC failed",
                  f"The owner of {from_dom or 'the From domain'} does not vouch for this message: the visible sender is very likely forged.")
        if (compauth or {}).get("result") == "fail":
            _flag(findings, "high", "Microsoft composite authentication failed",
                  "Microsoft 365 judged the sender as not authenticated (compauth=fail): treat the From address as untrusted.")
        if (spf or {}).get("result") in ("fail", "softfail"):
            _flag(findings, "high" if spf["result"] == "fail" else "medium", f"SPF {spf['result']}",
                  f"The server that delivered it is not on {spf_domain or 'the domain'}'s list of allowed senders.")
        if dkims and not dkim_domains and any(d["result"] in ("fail", "neutral", "permerror") for d in dkims):
            _flag(findings, "medium", "DKIM signature failed", "The signature does not verify: the message was altered or the signature is fake.")
        if (dmarc or {}).get("result") in (None, "none") and (spf or dkims):
            _flag(findings, "low", "No DMARC result",
                  f"{from_dom or 'The From domain'} publishes no DMARC policy (or it was not checked), so forged copies are not blocked.")
        if from_dom and (spf or {}).get("result") == "pass" and not spf_aligned and not dkim_aligned:
            _flag(findings, "medium", "Authentication passed for a different domain",
                  f"SPF passed for {spf_domain}, but the visible sender is {from_dom}. Passing checks only prove who sent it "
                  f"({spf_domain}), not that {from_dom} did.")
    else:
        _flag(findings, "info", "No authentication results in the pasted headers",
              "Paste the full original headers (Outlook: File > Properties > Internet headers; Gmail: ⋮ > Show original) "
              "to check SPF, DKIM and DMARC.")

    # --- Identity ---
    claimed = _brand_claims(f"{from_name} {from_addr.split('@')[0]}")
    for brand in claimed:
        official = BRANDS[brand][1]
        if from_dom and _reg(from_dom) not in official:
            free = _reg(from_dom) in FREE_MAIL
            _flag(findings, "high", f"Display name impersonates {brand}",
                  f"Shows as \"{from_name or from_addr}\" but the real address is {from_addr}"
                  + (", a free mailbox anyone can create." if free else f", which is not a {brand} domain."))
    if from_name and "@" in from_name:
        shown = re.search(r"[\w.+-]+@[\w.-]+", from_name)
        if shown and shown.group(0).lower() != from_addr.lower():
            _flag(findings, "high", "Display name shows a different email address",
                  f"The name shows {shown.group(0)} but the message really comes from {from_addr}.")
    for rt in reply_to:
        rt_dom = _dom(rt)
        if rt_dom and from_dom and _reg(rt_dom) != _reg(from_dom):
            free = _reg(rt_dom) in FREE_MAIL
            _flag(findings, "high" if free else "medium", "Replies go somewhere else",
                  f"Reply-To is {rt} but the sender is {from_addr}: answers go to "
                  + ("a free mailbox (classic invoice / CEO fraud)." if free else "a different organisation."))
    if return_path and from_dom and _dom(return_path) and _reg(_dom(return_path)) != _reg(from_dom):
        _flag(findings, "low", "Envelope sender differs from From",
              f"Return-Path is {return_path}. Common for newsletters and mailing services, but also for spoofing.")
    if from_dom and _reg(from_dom) in FREE_MAIL and not claimed and re.search(r"(?i)invoice|payment|bank|payroll|ceo|director", f"{from_name} {subject}"):
        _flag(findings, "medium", "Business request from a free mailbox",
              f"A payment / business topic sent from {from_dom}: verify with the person through a known channel.")
    if (msg_id_dom and from_dom and (dmarc or {}).get("result") != "pass" and _reg(msg_id_dom) != _reg(from_dom)
            and msg_id_dom.split(".")[-1] not in ("mail", "local", "localdomain")
            and not any(f["severity"] == "high" for f in findings)):
        _flag(findings, "low", "Message-ID from another domain",
              f"The Message-ID was created by {msg_id_dom}, not {from_dom}. Normal for mailing services; worth a look otherwise.")

    sender_domains = {d for d in [from_dom, *(_dom(r) for r in reply_to), _dom(return_path), _dom(sender)] if d}
    lookalikes = []
    for d in sorted(sender_domains):
        hit = _lookalike(d)
        if hit:
            lookalikes.append(d)
            _flag(findings, "high", f"Look-alike {hit[0]} domain", f"{d} {hit[1]}.")
        if "xn--" in d:
            _flag(findings, "medium", "Internationalised (punycode) domain",
                  f"{d} uses non-Latin characters, which can imitate a real domain letter for letter.")

    # --- Delivery path ---
    received = _all_headers(msg, "Received")
    if len(received) > MAX_HOPS:
        _flag(findings, "medium", "Unusually long delivery path",
              f"{len(received):,} Received headers (normal is under 15). Only the {MAX_HOPS // 2} newest and oldest were checked.")
        received = received[:MAX_HOPS // 2] + received[-(MAX_HOPS // 2):]
    hops = _received_hops(received)
    origin_ip = next((h["public_ip"] for h in hops if h["public_ip"]), None)
    client_ip = None
    for name in ("X-Originating-IP", "X-Sender-IP", "X-Source-IP", "X-Client-IP"):
        m = re.search(r"[0-9a-fA-F:.]{7,45}", get(name))
        if m and _public_ip(m.group(0).strip("[]")):
            client_ip = _public_ip(m.group(0).strip("[]"))
            break
    if any(h["delay"] is not None and h["delay"] < -300 for h in hops):
        _flag(findings, "low", "Hop times go backwards",
              "A server's timestamp is earlier than the one before it: clocks can be wrong, but forged Received lines look like this too.")
    total = sum(h["delay"] for h in hops if h["delay"] and h["delay"] > 0)
    if total > 3600:
        _flag(findings, "info", "Slow delivery", f"About {total // 60} minutes between the first and last hop (queued or greylisted).")

    # --- Content ---
    text_body, html_body, attachments = _body_parts(msg)
    links, mismatched = [], []
    for href, visible in _html_links(html_body):
        host = (url_host(href) or "") if href.lower().startswith(("http://", "https://")) else ""
        if not host:
            continue
        behind = redirects.target(href)     # google.com/url?q=...: judge the address behind it
        if behind:
            href, host = behind, url_host(behind) or host
        links.append(href)
        shown = _DOMAIN_IN_TEXT.search(visible)
        if shown and "." in shown.group(1) and _reg(shown.group(1).lower()) != _reg(host):
            mismatched.append((visible, host))
    for visible, host in mismatched[:5]:
        _flag(findings, "high", "Link text shows a different site",
              f"The link reads \"{visible[:80]}\" but actually goes to {host}.")
    attachments += _named_in_text(f"{text_body}\n{_TAGS.sub(' ', html_body)}", [a["name"] for a in attachments])
    all_text = f"{subject}\n{text_body}\n{_TAGS.sub(' ', html_body)}"
    url_hosts = {url_host(redirects.target(u) or u) or "" for u in links + re.findall(r"https?://[^\s\"'<>)]+", all_text)}
    url_hosts.discard("")
    for h in sorted(url_hosts):
        if _public_ip(h) or re.fullmatch(r"[\d.]+", h):
            _flag(findings, "medium", "Link to a bare IP address", f"A link points straight at {h}: legitimate companies use domain names.")
        elif _reg(h) in SHORTENERS:
            _flag(findings, "low", "Shortened link", f"{h} hides the real destination until clicked.")
        elif h not in sender_domains and _lookalike(h):
            brand, why = _lookalike(h)
            _flag(findings, "high", f"Link to a look-alike {brand} site", f"{h} {why}.")
    pressure = sorted({re.search(p, all_text, re.I).group(0).lower() for p in PRESSURE if re.search(p, all_text, re.I)})
    if pressure:
        _flag(findings, "medium" if len(pressure) >= 2 else "low", "Pressure / phishing language",
              "Uses typical social-engineering phrases: " + ", ".join(f"\"{p}\"" for p in pressure[:6]) + ".")
    for a in attachments:
        name = a["name"].lower()
        exts = name.split(".")[1:]
        ext = exts[-1] if exts else ""
        if len(exts) >= 2 and exts[-2] in ("pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt") and ext in RISKY_EXT | ARCHIVE_EXT:
            _flag(findings, "high", "Double file extension", f"{a['name']} pretends to be a .{exts[-2]} but is really a .{ext}.")
        elif ext in RISKY_EXT:
            _flag(findings, "high", f"Risky attachment type (.{ext})",
                  f"{a['name']}: " + ("HTML attachments are a common way to deliver fake login pages." if ext in ("html", "htm", "shtml", "svg")
                                       else "this file type can run code when opened."))
        elif ext in ARCHIVE_EXT:
            _flag(findings, "medium", f"Archive attachment (.{ext})", f"{a['name']}: archives are used to sneak executables past filters.")
        programs = [n for n in a["inside"] if _extension(n) in RISKY_EXT]
        if programs:
            _flag(findings, "high", "Archive contains files that can run", f"Inside {a['name']}: " + ", ".join(programs[:6])
                  + (f" and {len(programs) - 6} more" if len(programs) > 6 else "") + ".")

    # --- Indicators for triage, with the role each one plays in the email ---
    roles = {}

    def role(value, label):
        if value:
            roles.setdefault(value.lower(), [])
            if label not in roles[value.lower()]:
                roles[value.lower()].append(label)

    role(from_dom, "sender domain")
    for r in reply_to:
        role(_dom(r), "reply-to domain")
    role(_dom(return_path), "envelope sender domain")
    role(origin_ip, "first external server (originating IP)")
    role(client_ip, "sender's own IP (X-Originating-IP)")
    for u in links:
        role(u, "link in the email")
    for a in attachments:
        role(a["sha256"] or a["md5"], f"attachment {a['name']}")
    triage_text = "\n".join([*roles.keys(), text_body, _TAGS.sub(" ", html_body), *links])

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    findings.sort(key=lambda f: order[f["severity"]])
    return {
        "error": None,
        "identity": {"from_name": from_name, "from_addr": from_addr, "from_domain": from_dom, "reply_to": reply_to,
                     "return_path": return_path, "sender": sender, "subject": subject, "date": get("Date"),
                     "to": get("To"), "message_id": get("Message-ID"), "mailer": get("X-Mailer") or get("User-Agent")},
        "checks": checks, "auth_raw": _clean(auth_headers[0]) if auth_headers else "",
        "hops": hops, "origin_ip": origin_ip, "client_ip": client_ip,
        "attachments": attachments, "links": links[:50], "findings": findings, "lookalikes": lookalikes,
        "triage_text": triage_text, "roles": roles,
        "counts": {s: sum(1 for f in findings if f["severity"] == s) for s in order},
        "verdict": _verdict(findings, checks),
    }


def _verdict(findings, checks):
    """Header/content verdict before indicator lookups: (level, text). Indicator verdicts can only raise it."""
    high = [f for f in findings if f["severity"] == "high"]
    medium = [f for f in findings if f["severity"] == "medium"]
    if len(high) >= 3:
        return "MALICIOUS", f"Phishing: {len(high)} strong red flags ({', '.join(f['title'].lower() for f in high[:3])}). Block the sender and links, check who clicked"
    if high:
        return "SUSPICIOUS", f"Likely phishing or spoofing: {high[0]['title'].lower()}" + (f" and {len(high) - 1} more red flag(s)" if len(high) > 1 else "") + ". Verify before anyone acts on it"
    if medium:
        return "SUSPICIOUS", f"Some red flags ({', '.join(f['title'].lower() for f in medium[:2])}): verify with the sender through a known channel"
    auth = {c["name"]: c["result"] for c in checks}
    if auth.get("DMARC") == "pass":
        return "CLEAN", "Authenticated (DMARC pass) and no red flags in the headers or content. Still check the links and attachments below"
    return "UNKNOWN", "No red flags found, but authentication could not be confirmed: check the indicators below"


def add_network_context(result, limit=4):
    """Optional network step: registration age (RDAP) of sender and link domains, plus who runs the originating IP.
    Brand-new or non-existent domains become red flags. Popular sites, free mailboxes and free-hosting
    platforms are skipped: their age says nothing about this email."""
    from . import noise
    i = result["identity"]
    candidates = [(i["from_domain"], "Sender domain")] + [(_dom(r), "Reply-To domain") for r in i["reply_to"]] \
        + [(_dom(i["return_path"]), "Envelope sender domain")] + [(url_host(u) or "", "Link domain") for u in result["links"]]
    seen, ages = set(), []
    for domain, label in candidates:
        reg = _reg(domain)
        if not domain or not reg or reg in seen or reg in FREE_MAIL or _public_ip(domain) \
                or reg.rsplit(".", 1)[-1] in ("example", "invalid", "test", "localhost", "local"):
            continue
        seen.add(reg)
        ctx = noise.domain_context(domain)
        if ctx["popular"] or ctx["user_content"]:
            continue
        if len(ages) >= limit:
            break
        age = noise.domain_age(domain, network=True)
        if not age and noise.net.connectivity.is_offline():
            result["age_skipped"] = True
        if not age:
            continue
        ages.append({**age, "label": label})
        if age.get("young"):
            _flag(result["findings"], "high", f"{label} is brand new",
                  f"{reg} was registered {age['age_days']} day(s) ago ({age['created']}). Phishing domains are usually days old.")
        elif age.get("recent"):
            _flag(result["findings"], "medium", f"{label} is recently registered",
                  f"{reg} was registered {age['age_days']} days ago ({age['created']}).")
        elif (age.get("error") or "").startswith("not found"):
            _flag(result["findings"], "medium", f"{label} does not exist",
                  f"{reg} is not in the domain registry: the address is forged, or the domain was already taken down.")
    result["ages"] = ages
    result["origin_context"] = noise.ip_context(result["origin_ip"]) if result.get("origin_ip") else []
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    result["findings"].sort(key=lambda f: order[f["severity"]])
    result["counts"] = {sev: sum(1 for f in result["findings"] if f["severity"] == sev) for sev in order}
    result["verdict"] = _verdict(result["findings"], result["checks"])
    return result

