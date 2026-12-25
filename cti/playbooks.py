"""Response playbooks for SOC pages: pick the best-fitting checklist for a case and fill in its details.

Playbooks are plain JSON files in /playbooks (one per incident type), so a new one needs no code:
  id, title, summary
  triggers: [{"if": <fact>, "score": n}]   -> the playbook with the highest total is suggested
  phases:   [{"name": ..., "steps": [{"id", "text", optional "when": <fact>, "decision", "critical", "query"}]}]
Step text may use {placeholders} (see _vars); a missing value falls back to plain words ("the affected host").
Facts come from the page's current results (rows, behaviours, red flags, analyst verdict, affected asset), so
the suggestion follows enrichment. Everything is local: nothing is stored or sent.
"""
import json
import re
from pathlib import Path

from . import blocking
from .export import select, clean_asset, _clean_rows
from .extract import defang

PLAYBOOK_DIR = Path(__file__).resolve().parent.parent / "playbooks"
_cache = {"mtime": None, "books": []}

FACT_LABELS = {
    "email": "this is an email", "email_bad": "a malicious / suspicious email", "red_flags": "high-severity email red flags", "email_link": "links in the email",
    "bad_hash": "a known-bad file hash", "c2": "a command-and-control server", "payload": "a malware download address",
    "bad_ip": "malicious / suspicious IPs", "bad_domain": "malicious / suspicious domains", "malicious": "a MALICIOUS verdict",
    "script": "script / macro attacker behaviour", "hidden": "addresses hidden inside encoded commands",
    "persistence": "persistence created by the commands", "credential_theft": "credential theft behaviour",
    "signal:login": "sign-in / logon alert wording", "signal:mailbox": "mailbox rule / forwarding wording",
    "verdict:false_positive": "your verdict: false positive", "verdict:benign_true_positive": "your verdict: benign true positive",
    "harmless": "only known-good services and well-known sites, and nothing that reports an attack",
    "signal:credential": "the alert reports stolen passwords", "signal:ransomware": "the alert reports ransomware",
    "signal:exfil": "the alert reports data leaving", "signal:malware": "the alert reports malware",
    "signal:privilege": "the alert reports new administrator rights", "signal:lateral": "the alert reports movement between computers",
    "signal:phish": "the alert describes phishing", "signal:script": "a command window that opened by itself",
    "signal:cve": "vulnerabilities named in the text",
}
SCRIPT_TECHNIQUES = ("T1059", "T1204.002", "T1027", "T1140")
PAYLOAD_EXT = re.compile(r"\.(exe|dll|scr|msi|ps1|psm1|bat|cmd|vbs|vbe|js|jse|hta|wsf|lnk|iso|img|zip|rar|7z|jar)(\?|$)", re.I)
C2_WORDS = re.compile(r"\b(c2|c&c|command-and-control|botnet_cc|botnet|beacon\w*|cobalt ?strike|rat|remote access trojan)\b", re.I)

# Alert wording that points at an identity problem rather than a file / network one (case-insensitive).
TEXT_SIGNALS = {
    "login": re.compile(r"impossible travel|atypical travel|unfamiliar sign-?in|risky sign-?in|sign-?in from|anonymous ip|"
                        r"mfa (?:fatigue|push|spam|denied)|password spray|brute.?force|multiple failed (?:log ?ons?|logins?|sign-?ins?)|"
                        r"\b(?:4625|4771)\b|token (?:theft|replay)|legacy auth|suspicious (?:log ?on|login|sign-?in)", re.I),
    "email": re.compile(r"(?im)^(?:from|subject|reply-to|return-path)\s*:.+(?:\r?\n(?:.*\r?\n){0,5}?)"
                        r"^(?:to|subject|from|reply-to|date)\s*:|\bsender\w*[\"']?\s*[:=][^\n]{1,200}@[\s\S]{1,300}?\bsubject[\"']?\s*[:=]|"
                        r"reported (?:phishing|suspicious) (?:email|message)|user[- ]reported phish"),
    "mailbox": re.compile(r"inbox rule|mail forwarding|forwarding rule|new-inboxrule|set-mailbox|oauth (?:app|consent)", re.I),
}


def text_signals(text):
    """Signals read from the pasted alert itself (the text is not kept)."""
    return sorted(name for name, rx in TEXT_SIGNALS.items() if rx.search(text or ""))


def load():
    """All playbooks, re-read when a file in /playbooks changes."""
    files = sorted(PLAYBOOK_DIR.glob("*.json"))
    mtime = max((f.stat().st_mtime for f in files), default=0), len(files)
    if _cache["mtime"] != mtime:
        books = []
        for f in files:
            try:
                book = json.loads(f.read_text(encoding="utf-8"))
                if book.get("id") and book.get("phases"):
                    books.append(book)
            except (OSError, ValueError) as exc:
                print(f"[playbooks] skipped {f.name}: {exc}")
        _cache.update(mtime=mtime, books=books)
    return _cache["books"]


def facts(ctx):
    rows = _clean_rows(ctx.get("rows"))
    sel = select(rows, False, ctx.get("level"))
    bad = [r for r in rows if r["level"] in ("MALICIOUS", "SUSPICIOUS")]
    techniques = [str(b.get("technique") or "") for b in ctx.get("behaviours") or [] if isinstance(b, dict)]
    findings = [f for f in ctx.get("findings") or [] if isinstance(f, dict)]
    email = ctx.get("email") if isinstance(ctx.get("email"), dict) else {}
    asset = clean_asset(ctx.get("asset"))
    verdict = ctx.get("verdict") or "undecided"
    reasons = " ".join(" ".join(r.get("reasons") or []) + " " + (r.get("basis") or "") for r in bad)
    roles = " ".join(" ".join(r.get("roles") or []) for r in rows)
    f = {
        "email": ctx.get("kind") == "email" or "email" in (ctx.get("signals") or []),
        "email_bad": (ctx.get("kind") == "email" or "email" in (ctx.get("signals") or []))
                     and ctx.get("level") in ("MALICIOUS", "SUSPICIOUS"),
        "red_flags": any(x.get("severity") == "high" for x in findings),
        "email_link": "link in the email" in roles,
        "bad_hash": any(r["type"] == "hash" for r in bad),
        "bad_ip": bool(sel["ips"]), "bad_domain": bool(sel["domains"]),
        "has_urls": bool(sel["urls"]),
        "c2": bool(C2_WORDS.search(reasons)),
        "payload": "payload_delivery" in reasons or any(PAYLOAD_EXT.search(u) for u in sel["urls"]),
        "malicious": ctx.get("level") == "MALICIOUS", # "Nothing found" is no reason to call an alert false: something has to be known-good
        "harmless": ctx.get("level") == "CLEAN" and not techniques and not ctx.get("signals")
                    and ctx.get("severity") not in ("High", "Critical"),
        "script": any(t.startswith(SCRIPT_TECHNIQUES) for t in techniques),
        "persistence": any(t in ("T1053.005", "T1547.001", "T1543.003") for t in techniques),
        "credential_theft": any(t.startswith(("T1003", "T1555", "T1056")) for t in techniques),
        "hidden": any(r.get("hidden") for r in rows),
        "has_unknowns": any(r["level"] == "UNKNOWN" for r in rows),
        "has_host": bool(asset["host"]), "has_user": bool(asset["user"]),
        "has_sender_domains": bool(email.get("sender_domains")), "has_sender_addresses": bool(email.get("sender_addresses")),
        "has_reply_to": bool(email.get("reply_to")), "has_attachments": bool(email.get("attachments")),
        f"verdict:{verdict}": True,
    }
    for t in techniques:
        f[f"behaviour:{t}"] = True
    for s in ctx.get("signals") or []:
        if isinstance(s, str):
            f[f"signal:{s}"] = True
    return f, sel, asset, email


def _list(values, ioc_type=None, limit=4):
    vals = [defang(v, ioc_type) if ioc_type else v for v in values]
    if not vals:
        return ""
    more = f" (+{len(vals) - limit} more)" if len(vals) > limit else ""
    return ", ".join(vals[:limit]) + more


def _vars(sel, asset, email, block):
    hashes = [h for v in sel["hashes"].values() for h in v]
    sender = email.get("from") or ""
    m = re.search(r"[\w.+-]+@[\w.-]+", sender)
    return {
        "host": asset["host"] or "the affected host", "user": asset["user"] or "the affected user",
        "internal_ip": asset["ip"] or "the host's IP", "alert_time": asset["time"] or "the alert time",
        # Every playbook uses these two in a "block" step, so shared addresses are not in them (cti/blocking.py)
        "bad_ips": _list(block["ips"], "ip") or "the malicious IPs",
        "bad_domains": _list(block["domains"], "domain") or "the malicious domains",
        "urls": _list(sel["urls"], "url", 3) or "the download addresses",
        "hashes": _list([h[:16] + "…" for h in hashes], None, 3) or "the file hash",
        "sender": defang(m.group(0), "email") if m else "the sender",
        "subject": (email.get("subject") or "")[:90] or "the same subject",
        "sender_domains": _list(email.get("sender_domains") or [], "domain") or "the sender domain",
        "sender_addresses": _list(email.get("sender_addresses") or [], "email") or "the sender address",
        "reply_to": _list(email.get("reply_to") or [], "email") or "the reply address",
        "attachments": _list(email.get("attachments") or [], None, 3) or "the attachment",
    }


def _label(fact):
    if fact.startswith("behaviour:"):
        return "ATT&CK " + fact.split(":", 1)[1]
    return FACT_LABELS.get(fact, fact)


class _Safe(dict):
    def __missing__(self, key):
        return "{" + key + "}"


def recommend(ctx, chosen=None):
    f, sel, asset, email = facts(ctx)
    books = load()
    scored = []
    for i, book in enumerate(books):
        hits = [t for t in book.get("triggers", []) if f.get(t.get("if"))]
        score = sum(int(t.get("score", 1)) for t in hits)
        scored.append((score, -i, book, [_label(t["if"]) for t in hits]))
    scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
    if scored and scored[0][0] <= 0:   # nothing fits: general steps, not whichever playbook happens to come first
        scored.sort(key=lambda x: not x[2].get("fallback"))
    options = [{"id": b["id"], "title": b["title"], "score": s, "why": why} for s, _, b, why in scored]
    if not options:
        return {"options": [], "playbook": None}
    pick = next((o for o in options if o["id"] == chosen), None) or options[0]
    book = next(b for b in books if b["id"] == pick["id"])
    block = blocking.split(sel)
    values = _Safe(_vars(sel, asset, email, block))
    # The steps to show. "bad_ip" chose the playbook; a block step needs an address that can be blocked
    show = {**f, "bad_ip": bool(block["ips"]), "bad_domain": bool(block["domains"])}
    warn = bool(block["shared"])
    phases = []
    for ph in book["phases"]:
        blocks = any("{bad_ips}" in st["text"] or "{bad_domains}" in st["text"] for st in ph.get("steps", []))
        steps = [{"id": st["id"], "text": st["text"].format_map(values), "decision": bool(st.get("decision")),
                  "critical": bool(st.get("critical")), "query": st.get("query") if st.get("query") in ("kql", "spl") else None}
                 for st in ph.get("steps", []) if not st.get("when") or show.get(st["when"])]
        if warn and blocks:
            steps.append({"id": "shared_address", "text": blocking.advice(block["shared"]), "decision": False, "critical": True, "query": None})
            warn = False
        if steps:
            phases.append({"name": ph["name"], "steps": steps})
    return {"options": options, "suggested": options[0]["id"],
            "playbook": {"id": book["id"], "title": book["title"], "summary": book.get("summary", ""),
                         "why": pick["why"], "phases": phases}}


def ticket_lines(pb):
    """PLAYBOOK section for the ticket from the page's checklist state: {title, steps: [{phase, text, done}]}."""
    if not isinstance(pb, dict) or not isinstance(pb.get("steps"), list) or not pb["steps"]:
        return []
    steps = [s for s in pb["steps"] if isinstance(s, dict)][:60]
    done = sum(1 for s in steps if s.get("done"))
    lines = ["", f"RESPONSE PLAYBOOK: {str(pb.get('title') or '')[:80]} ({done} of {len(steps)} steps done)"]
    phase = None
    for s in steps:
        if s.get("phase") != phase:
            phase = s.get("phase")
            lines.append(f"  {str(phase)[:40]}")
        ai = " (AI-suggested)" if s.get("ai") else ""
        lines.append(f"    [{'x' if s.get('done') else ' '}] {str(s.get('text') or '')[:300]}{ai}")
    return lines
