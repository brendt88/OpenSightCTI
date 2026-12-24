"""The Export button: turns the result shown on a page into a Markdown file, and into clean blocks to print as PDF.

static/js/report.js reads the page and posts simple blocks (headings, tables, lists, text). Here every string is
made safe to share (links and addresses defanged) and, if asked, internal details are masked with the same code that
protects the Gemini buttons. Nothing is stored and nothing leaves this computer.
"""
import json
import re
from datetime import datetime, timezone

from .export import clean_asset
from .extract import defang, extract_iocs
from .soc_draft import make_scrubber

MAX_BYTES = 6_000_000
MAX_BLOCKS, MAX_ROWS, MAX_COLS, MAX_CELL, MAX_PRE = 1500, 600, 8, 3000, 40_000
KINDS = ("h", "p", "list", "table", "pre")
# facts left out with "Leave out internal details", and what the file then says was left out
INTERNAL_FACTS = {"Host": "affected host name", "User": "user names", "Internal IP": "internal addresses", "Analyst notes": "analyst notes"}
_PLAIN = {"user name": "user names", "DOMAIN\\user account": "user names", "user profile path": "user names",
          "internal IP": "internal addresses", "internal IPs": "internal addresses", "URL query strings": "link parameters",
          "recipient / internal e-mail addresses": "email addresses", "your organisation's e-mail addresses": "email addresses"}

# Names of services that look like web addresses. They are sources, not indicators, so they stay readable
_SERVICES = ("urlscan.io", "abuse.ch", "virustotal.com", "shodan.io", "greynoise.io", "abuseipdb.com", "alphamountain.ai",
             "scumware.org", "malwares.com", "desenmascara.me", "benkow.cc")
_SERVICE = re.compile("|".join(re.escape(s).replace(r"\.", r"\[\.\]") for s in _SERVICES), re.I)
_MAY_HOLD_ADDRESS = re.compile(r"[.:@\\]")


def _defang(s):
    """Real indicators only: user names (j.tan) and file names (a.exe) that merely look like web addresses stay as they are."""
    if not _MAY_HOLD_ADDRESS.search(s):
        return s
    for item in sorted(extract_iocs(s).items, key=lambda i: -len(i.value)):
        if item.type in ("url", "domain", "email", "ip") and not item.suppressed and not item.defanged_in_source:
            s = re.sub(r"(?<![\w.@\\-])" + re.escape(item.value) + r"(?![\w-])", lambda m: defang(m.group(0), item.type), s, flags=re.I)
    return s


_USER_IN_TEXT = re.compile(r"[a-z]:\\{1,4}users\\{1,4}([\w.-]{3,40})\\|(?<![\\\w:])[A-Z][A-Z0-9-]{1,14}\\{1,2}([a-z][\w-]*\.[\w.-]*\w)(?![\\\w])", re.I)
_FILE_NAME = re.compile(r"\.(?:exe|dll|ps1|bat|cmd|vbs|js|hta|lnk|sys|tmp|zip|txt|docx?|xlsx?|pdf|dat|bin|msi|scr|jar|py)$", re.I)
_HOST_IN_TEXT = re.compile(r"\b([a-z0-9-]*[0-9-][a-z0-9-]*)(?:\.[a-z0-9-]+)*\.(?:local|internal|lan|corp|intranet|localdomain)\b", re.I)
_SHARED_ACCOUNTS = {"public", "default", "administrator", "admin", "all", "guest", "system", "user"}


def _internal_names(data):
    """User and computer names the page shows in full somewhere (C:\\Users\\j.tan, wks-017.corp.local), so that the
    short form is hidden as well. Pages such as Bulk Extract have no Host or User field to go by."""
    text = json.dumps(data, ensure_ascii=False).replace("[.]", ".")
    users = {(a or b).lower() for a, b in _USER_IN_TEXT.findall(text) if not _FILE_NAME.search(b)} - _SHARED_ACCOUNTS
    hosts = {h.lower() for h in _HOST_IN_TEXT.findall(text) if len(h) > 4}
    return [(re.compile(r"(?<![\w.@/-])" + re.escape(n) + r"(?![\w-]|\.\w)", re.I), label, what)
            for names, label, what in ((users, "[user]", "user names"), (hosts, "[internal host]", "internal host names"))
            for n in sorted(names, key=len, reverse=True)[:50]]


class Cleaner:
    def __init__(self, ctx, hide, names=()):
        self.names, self.named = names, set()
        self.scrub = make_scrubber(ctx)[0] if hide else None
        if self.scrub:
            self.scrub.defang = _defang
        self.seen = {}

    def __call__(self, text, limit=MAX_CELL):
        text = str(text if isinstance(text, (str, int, float)) else "")
        text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", text.replace("\r\n", "\n"))
        if len(text) > limit:
            text = text[:limit] + " … (shortened)"
        if text not in self.seen:
            out = text
            if self.scrub:
                # Some pages already write wks-01[.]corp[.]local: undo that first, or the name is not recognised as internal
                out = self.scrub(out.replace("[.]", ".").replace("[@]", "@"))
                for rx, label, what in self.names:
                    out, n = rx.subn(label, out)
                    if n:
                        self.named.add(what)
            else:
                out = _defang(out)
            out = re.sub(r"(?i)\bhttp(s?)://", r"hxxp\1://", out)
            self.seen[text] = _SERVICE.sub(lambda m: m.group(0).replace("[.]", "."), out)
        return self.seen[text]

    @property
    def hidden(self):
        return {_PLAIN.get(x, x) for x in self.scrub.removed} | self.named if self.scrub else set()


def _link(url):
    """Only for the articles and posts a page cites, never for an indicator."""
    url = url if isinstance(url, str) else ""
    return url if re.fullmatch(r"https?://[^\s<>\"'()\[\]\\]{4,900}", url) else ""


def _cell(c, clean):
    if isinstance(c, dict):
        return {"t": clean(c.get("t")), "u": _link(c.get("u"))}
    return {"t": clean(c), "u": ""}


def _row(cells):
    """A version number or log field name is no address, so it is not written like one: 8.11.0.2, not 8[.]11[.]0[.]2."""
    if any(c["t"].startswith(("Looks like a version number", "Log field name")) for c in cells[2:]):
        for c in cells:
            c["t"] = c["t"].replace("[.]", ".")
    return cells


def _block(b, clean):
    k = b.get("k") if isinstance(b, dict) else None
    if k == "h":
        return {"k": k, "l": 3 if b.get("l") == 3 else 2, "t": clean(b.get("t"), 300)}
    if k == "p":
        return {"k": k, "t": clean(b.get("t"))}
    if k == "pre":
        return {"k": k, "t": clean(b.get("t"), MAX_PRE)}
    if k == "list" and isinstance(b.get("items"), list):
        return {"k": k, "items": [_cell(i, clean) for i in b["items"][:MAX_ROWS]]}
    if k == "table" and isinstance(b.get("rows"), list):
        head = b.get("head") if isinstance(b.get("head"), list) else []
        rows = [r for r in b["rows"] if isinstance(r, list)][:MAX_ROWS]
        return {"k": k, "head": [clean(h, 200) for h in head[:MAX_COLS]],
                "rows": [_row([_cell(c, clean) for c in r[:MAX_COLS]]) for r in rows]}
    return None


def _md(text, table=False):
    """Text from a page or an alert, without any formatting, link or HTML of its own."""
    text = re.sub(r"\s*\n\s*", "; " if table else "  \n", text.strip())
    text = re.sub(r"\\(?=[!-/:-@\[-`{-~])", r"\\\\", text)   # C:\Users stays readable: only \* and the like need it
    text = re.sub(r"([*`<])", r"\\\1", text).replace("](", "] (")
    if table:
        return text.replace("|", "\\|")
    return re.sub(r"(?m)^(\s*)([#>+=-]|\d+\.\s)", r"\1\\\2", text)


def _md_cell(c, table=False):
    text = _md(c["t"], table)
    return f"{text} ([source]({c['u']}))" if c["u"] else text


def markdown(doc):
    out = [f"# {_md(doc['title'], True)}", ""]
    out += [f"- **{_md(k, True)}:** {_md(v, True)}" for k, v in doc["facts"]]
    for b in doc["blocks"]:
        out.append("")
        if b["k"] == "h":
            out.append("#" * b["l"] + " " + _md(b["t"], True))
        elif b["k"] == "p":
            out.append(_md(b["t"]))
        elif b["k"] == "list":
            out += ["- " + _md_cell(i, True) for i in b["items"]]
        elif b["k"] == "pre":
            fence = "`" * max(3, max((len(x) for x in re.findall(r"`+", b["t"])), default=0) + 1)
            out += [fence + "text", b["t"], fence]
        else:
            width = max([len(b["head"])] + [len(r) for r in b["rows"]] or [0])
            if not width:
                continue
            row = lambda cells: "| " + " | ".join(cells + [""] * (width - len(cells))) + " |"
            out += [row([_md(h, True) for h in b["head"]]), "|" + " --- |" * width]
            out += [row([_md_cell(c, True) for c in r]) for r in b["rows"]]
    return "\n".join(out).rstrip() + "\n"


def _file_name(page, subject):
    subject = re.sub(r"[^A-Za-z0-9-]+", "_", subject.replace("[.]", ".")).strip("_")[:60].strip("_")
    page = re.sub(r"[^A-Za-z0-9]+", "_", page).strip("_")
    return "_".join(x for x in (page, subject, f"{datetime.now(timezone.utc):%Y-%m-%d}") if x)


def build(data: dict, ctx: dict) -> dict:
    hide = bool(data.get("hide"))
    ctx = dict(ctx, asset=clean_asset(ctx.get("asset")))
    clean = Cleaner(ctx, hide, _internal_names([data.get("subject"), data.get("facts"), data.get("blocks")]) if hide else ())
    page, subject = clean(data.get("page") or "Report", 60), clean(data.get("subject"), 200)
    facts, dropped = [], set()
    for f in (data.get("facts") if isinstance(data.get("facts"), list) else [])[:40]:
        if not (isinstance(f, list) and len(f) == 2 and str(f[1]).strip()):
            continue
        if hide and f[0] in INTERNAL_FACTS:
            dropped.add(INTERNAL_FACTS[f[0]])
        else:
            facts.append([clean(f[0], 60), clean(f[1])])
    facts.append(["Exported", f"{datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC, OpenSightCTI"])
    blocks = [x for x in (_block(b, clean) for b in (data.get("blocks") if isinstance(data.get("blocks"), list) else [])[:MAX_BLOCKS]) if x]
    # a heading with nothing under it says nothing
    blocks = [b for i, b in enumerate(blocks) if b["k"] != "h" or
              (i + 1 < len(blocks) and (blocks[i + 1]["k"] != "h" or blocks[i + 1]["l"] > b["l"]))]
    if hide:
        left_out = sorted(clean.hidden | dropped)
        facts.append(["Left out", "Internal details: " + ", ".join(left_out) if left_out else "Nothing: no internal details were found"])
    doc = {"title": f"{page}: {subject}" if subject else page, "facts": facts, "blocks": blocks}
    return {**doc, "file": _file_name(page, subject), "markdown": markdown(doc)}
