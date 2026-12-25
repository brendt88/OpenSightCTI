"""Decoder: reveal what attackers hide by encoding it, so triage can see the real indicators.

Finds encoded content in pasted text, decodes it layer by layer (encoded content inside encoded
content is common), and flags the behaviours the decoded commands reveal, mapped to MITRE ATT&CK.

Handles:
  - PowerShell -EncodedCommand (any accepted abbreviation: -e, -ec, -enc, ...) -> Base64 of UTF-16LE text
  - [Convert]::FromBase64String('...') and long standalone Base64 strings
  - Gzip / raw Deflate payloads inside Base64 (PowerShell GzipStream / DeflateStream loaders)
  - Hex: \\x41\\x42 escapes and long plain hex runs (not hash-length ones)
  - URL encoding (%68%74%74%70), unicode escapes (\\u0068), HTML entities (&#104;) and [char]104 + [char]116
  - Links in ROT13 (uggc://), written backwards (//:ptth), or with the IP as one number, hex or octal (http://3325256746/)
  - String concatenation ('ht' + 'tp://' + ...) and PowerShell backtick / cmd caret escapes (i`e`x, p^o^w^e^r)

Pure text processing: nothing is executed, fetched or stored.
"""
import base64
import binascii
import codecs
import html
import re
import urllib.parse
import zlib

MAX_INPUT = 500_000      # characters scanned
MAX_DECODED = 500_000    # bytes unpacked per piece: a tiny "zip bomb" can unpack to gigabytes
MAX_TOTAL = 1_500_000    # characters decoded per paste
MAX_DEPTH = 6            # nested layers followed
MAX_LAYERS = 40          # decoded pieces kept per paste
MIN_ASCII_RATIO = 0.85   # decoded output must be mostly readable text to count
HASH_HEX_LENGTHS = {32, 40, 64, 128}  # MD5 / SHA1 / SHA256 / SHA512: hashes, not encoded data

_PS_FLAG = re.compile(r"(?i)(?<![\w-])[-/](e[a-z]*|ec)\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64 = re.compile(r"(?i)FromBase64String\(\s*[\"']([A-Za-z0-9+/=\s]{8,})[\"']")
_B64 = re.compile(r"(?<![A-Za-z0-9+/_.-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=_-])")
# Shorter ones are mostly ordinary words, so they only count when a link, address or command comes out
_B64_SHORT = re.compile(r"(?<![A-Za-z0-9+/_.-])([A-Za-z0-9+/]{16,39}={0,2})(?![A-Za-z0-9+/=_-])")
_UNICODE_ESC = re.compile(r"(?:(?:\\|%)u[0-9a-fA-F]{4}){4,}")
_ENTITIES = re.compile(r"(?:&#(?:[xX][0-9a-fA-F]{1,6}|[0-9]{1,7});){4,}")
_CHAR = r"\[char\]\s{0,3}(?:0x[0-9a-f]{1,4}|[0-9]{1,5})"
_CHARS = re.compile(_CHAR + r"(?:\s{0,3}\+\s{0,3}" + _CHAR + r"){2,}", re.I)
_ROT13_LINK = re.compile(r"(?<![A-Za-z])(?:uggcf?|ukkcf?|sgc)://[^\s\"'<>]{4,2000}", re.I)
_LINK = re.compile(r"(?<![A-Za-z])h(?:tt|xx)ps?://[^\s\"'<>]{4,2000}", re.I)
# "name=" in front of a backwards link, but not the end of its own query string (99=di?php.a/...)
_KEY_BEFORE_REVERSED = re.compile(r"[A-Za-z_][\w-]{0,40}=(?![^/?&]*[?&])")
_PART = r"(?:0x[0-9a-f]{1,8}|[0-9]{1,10})"
# One number, or exactly four parts. What follows must end the host: "149.104.111[.]71" is a defanged address, not three parts
_ODD_IP_LINK = re.compile(r"\b(h(?:tt|xx)ps?://)(?:[^\s/@\"'<>]{1,200}@)?(" + _PART + r"(?:(?:\." + _PART + r"){3})?)(?=[/?#:\s\"'<>,;)]|\Z)([^\s\"'<>]{0,2000})", re.I)
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_RUN = re.compile(r"(?<![0-9a-fA-Fx])((?:[0-9a-fA-F]{2}){12,})(?![0-9a-fA-F])")
_URLENC = re.compile(r"%[0-9A-Fa-f]{2}")
_QUOTED = re.compile(r"""(['"])([^'"\n]{0,200})\1""")
_PLUS = re.compile(r"\s*\+\s*")
_ESCAPES = re.compile(r"(?<=[A-Za-z])[`^](?=[A-Za-z])")

KIND_LABELS = {
    "ps_enc": "PowerShell -EncodedCommand (Base64, UTF-16)",
    "from_b64": "FromBase64String() in a script",
    "base64": "Base64 string",
    "hex_escape": "Hex escapes (\\x..)",
    "hex": "Hex string",
    "unicode": "Unicode escapes (\\u....)",
    "entities": "HTML entities (&#..;)",
    "chars": "[char] codes joined together",
    "rot13": "ROT13 link (each letter moved 13 places)",
    "reversed": "Link written backwards",
    "odd_ip": "IP address written as a number, hex or octal",
    "urlenc": "URL encoding (%..)",
    "concat": "String concatenation ('a' + 'b')",
    "escapes": "Backtick / caret escapes",
}

# (pattern, what it means in plain words, ATT&CK technique id, technique name, severity)
BEHAVIOURS = [
    # Short names such as iex, irm and curl are also ordinary words and abbreviations: they only count when used as a command
    (r"\binvoke-expression\b|\biex\s*[(\[{$&\"'.@]|\biex\s+(irm|iwr|curl|wget)\b|[|;&]\s*iex\b|['\"]iex['\"]", "Runs code directly in memory (Invoke-Expression)",
     "T1059.001", "Command and Scripting Interpreter: PowerShell", "high"),
    (r"download(string|file|data)\b|invoke-webrequest|invoke-restmethod|"
     r"\b(iwr|irm)\s+(-\w|[\"'$(]|h\w\wps?:|[\w.-]{1,100}/)|"
     r"start-bitstransfer|net\.webclient"
     r"|bitsadmin(\.exe)?\s+/transfer|certutil(\.exe)?\s+.{0,300}-urlcache|\bcurl(\.exe)?\s+(-{1,2}\w|[\"']?h\w\wps?:)|\bwget\s+http",
     "Downloads something from the internet", "T1105", "Ingress Tool Transfer", "high"),
    (r"(?<![\w-])-w\w*\s+hidden\b|(?<![\w-])-w\w*\s+1\s+-\w|\b(powershell|pwsh)\b[^\n]{0,300}\s-w\w*\s+1\b", "Hides its window from the user", "T1564.003", "Hide Artifacts: Hidden Window", "medium"),
    (r"(?<![\w-])-(ep|ex\w*)\s+(bypass|unrestricted)\b|set-executionpolicy\s+(bypass|unrestricted)",
     "Bypasses the PowerShell execution policy", "T1059.001", "Command and Scripting Interpreter: PowerShell", "medium"),
    (r"frombase64string|certutil(\.exe)?\s+.{0,300}-decode\b", "Decodes hidden data while running",
     "T1140", "Deobfuscate/Decode Files or Information", "medium"),
    (r"gzipstream|deflatestream|io\.compression", "Unpacks a compressed hidden payload",
     "T1140", "Deobfuscate/Decode Files or Information", "medium"),
    (r"reflection\.assembly\]::load|assembly\]::load\(|\[reflection\.assembly\]", "Loads a program straight into memory (no file on disk)",
     "T1620", "Reflective Code Loading", "high"),
    (r"amsiutils|amsiinitfailed|amsiscanbuffer|amsi\.dll", "Tampers with AMSI, Windows' script malware scanning",
     "T1562.001", "Impair Defenses: Disable or Modify Tools", "high"),
    (r"(set|add)-mppreference|disablerealtimemonitoring|-exclusionpath", "Weakens Microsoft Defender",
     "T1562.001", "Impair Defenses: Disable or Modify Tools", "high"),
    (r"schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtask", "Creates a scheduled task to survive reboots",
     "T1053.005", "Scheduled Task/Job: Scheduled Task", "high"),
    (r"\\currentversion\\run(once)?\b", "Adds itself to a Run key to start automatically",
     "T1547.001", "Boot or Logon Autostart: Registry Run Keys", "high"),
    (r"\b(mshta|rundll32|regsvr32)(\.exe)?\b", "Uses a trusted Windows program to run its code",
     "T1218", "System Binary Proxy Execution", "medium"),
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete",
     "Deletes backups / shadow copies (typical right before ransomware)", "T1490", "Inhibit System Recovery", "high"),
    (r"\bwhoami(?:\.exe)?(?![\w.@-])", "Checks which user it is running as (whoami)",
     "T1033", "System Owner/User Discovery", "medium"),
    (r"net\.sockets\.tcpclient|system\.net\.sockets", "Opens a raw network connection (possible reverse shell)",
     "T1095", "Non-Application Layer Protocol", "high"),
    (r"\breg(?:\.exe)?\s+save\s+(?:hklm|hkey_local_machine)\\{1,2}(?:sam|security|system)\b|\bntdsutil\b|\bntds\.dit\b", "Copies the Windows password database",
     "T1003.002", "OS Credential Dumping: Security Account Manager", "high"),
    (r"\bnet1?(?:\.exe)?\s+(?:user|localgroup|group)\s[^\n]{1,120}\s/add\b", "Creates an account or adds one to a group",
     "T1136", "Create Account", "high"),
    (r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|\bclear-eventlog\b", "Clears the Windows logs to hide its tracks",
     "T1070.001", "Indicator Removal: Clear Windows Event Logs", "high"),
    (r"\b(?:w3wp|httpd|nginx|apache2|tomcat\d{0,2}|php-cgi|php-fpm)(?:\.exe)?\b[^\n]{0,20}(?:->|=>|\u2192|spawned|started|launched)[^\n]{0,40}\b(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?(?![\w-])|"
     r"\bparent\w{0,20}[\"']?\s*[:=]\s*[\"']?[^\"'\n]{0,150}\b(?:w3wp|httpd|nginx|apache2|tomcat\d{0,2}|php-cgi|php-fpm)(?:\.exe)?[\"']?[\s,;]{1,12}[\"']?\w{0,30}[\"']?\s*[:=]\s*[\"']?[^\"'\n]{0,150}\b(?:cmd|powershell|pwsh|bash)\b",
     "A website program started a command window (possible web shell)", "T1505.003", "Server Software Component: Web Shell", "high"),
    (r"\bnet1?(?:\.exe)?\s+(?:user|group|accounts)\b[^\n]{0,80}\s/dom(?:ain)?\b", "Lists the accounts of the company network",
     "T1087.002", "Account Discovery: Domain Account", "medium"),
    (r"\brclone(?:\.exe)?\s+(?:copy|sync|move|config)\b", "Copies files to cloud storage with rclone",
     "T1567.002", "Exfiltration Over Web Service: Exfiltration to Cloud Storage", "high"),
    # lsass.exe on its own is a normal Windows program: only reading or dumping it is an attack
    (r"mimikatz|sekurlsa|\bcomsvcs(?:\.dll)?\b[^\n]{0,40}(?:minidump|#[+-]?24)|\blsass\b[^\n]{0,60}(?:\bdump|\bminidump|\bmemory\b|\baccess|\.dmp\b)|"
     r"\b(?:procdump\w*|dump\w*|access(?:ed|ing)?)\b[^\n]{0,60}\blsass\b", "Goes after stored credentials (LSASS / Mimikatz)",
     "T1003.001", "OS Credential Dumping: LSASS Memory", "high"),
]
_OFFICE = re.compile(r"(?i)\b(winword|excel|powerpnt|outlook|onenote)\.exe\b")
_LOOKS_ACTIVE = re.compile(r"(?i)://|\b(?:\d{1,3}\.){3}\d{1,3}\b|\b(?:bash|whoami|wget|curl|chmod|certutil|schtasks|net1?\s+(?:user|group|localgroup))\b|"
                           r"/bin/|/dev/tcp/|\w\.(?:exe|dll|ps1|bat|cmd|vbs|hta|sh)\b|\bHK(?:LM|CU)\b")
_SCRIPT_ENGINE = re.compile(r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta)(\.exe)?\b")


def _ascii_ratio(s: str) -> float:
    if not s:
        return 0.0
    good = sum(1 for c in s if 32 <= ord(c) < 127 or c in "\r\n\t")
    return good / len(s)


def _readable(s: str) -> bool:
    return len(s.strip()) >= 4 and _ascii_ratio(s) >= MIN_ASCII_RATIO


def _unpack(b: bytes, wbits: int, notes: list, label: str):
    """Decompress at most MAX_DECODED bytes. None if it is not a complete compressed stream."""
    d = zlib.decompressobj(wbits)
    try:
        out = d.decompress(b, MAX_DECODED)
    except zlib.error:
        return None
    if not d.eof and len(out) < MAX_DECODED:
        return None
    notes.append(label if d.eof else f"{label}, only the first {MAX_DECODED:,} bytes unpacked")
    return out


def _bytes_to_text(b: bytes, notes: list):
    """Bytes -> readable text, unpacking gzip/deflate and handling UTF-16. None if it is not text."""
    if len(notes) > MAX_DEPTH:   # compressed inside compressed inside...
        return None
    if b[:2] == b"\x1f\x8b":
        inner = _unpack(b, 31, notes, "gzip-compressed")
        return None if inner is None else _bytes_to_text(inner, notes)
    if len(b) >= 4:
        odd = b[1::2]
        if odd.count(0) >= len(odd) * 0.6:  # UTF-16LE: every second byte is zero for plain ASCII
            try:
                s = b.decode("utf-16-le")
                if _readable(s):
                    notes.append("UTF-16 text")
                    return s
            except UnicodeDecodeError:
                pass
            s = b.replace(b"\x00", b"").decode("utf-8", "replace")  # mixed / damaged encodings
            if _readable(s):
                notes.append("UTF-16 text (partly damaged, recovered)")
                return s
    s = b.decode("utf-8", "replace")
    if _readable(s):
        return s
    for wbits in (-15, 15):  # raw deflate (PowerShell DeflateStream), then zlib
        inner = _unpack(b, wbits, notes, "deflate-compressed")
        if inner is not None:
            return _bytes_to_text(inner, notes)
    return None


def _b64(s: str, notes: list):
    s = re.sub(r"\s+", "", s)
    if len(s) % 4 == 1:
        s = s[:-1]
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return None
    return _bytes_to_text(raw, notes)


def _normal_ip(host: str):
    """'3325256746', '0xC633642A' or '0306.063.0144.052' -> '198.51.100.42', the way browsers read them.
    None for an address that is already written normally, or that cannot be one."""
    try:
        parts = [int(p, 16) if p[:2].lower() == "0x" else int(p, 8) if len(p) > 1 and p[0] == "0" else int(p)
                 for p in host.split(".")]
    except ValueError:
        return None
    *first, last = parts
    if any(p > 255 for p in first) or last >= 256 ** (4 - len(first)):
        return None
    number = last + sum(p << (24 - 8 * i) for i, p in enumerate(first))
    ip = ".".join(str(number >> s & 255) for s in (24, 16, 8, 0))
    return ip if ip != host and 0 < number >> 24 < 224 else None


def _concatenations(text: str):
    """(whole expression, joined text) for every 'a' + 'b' + ... chain. One pass, however long the text is."""
    pos = 0
    while True:
        first = _QUOTED.search(text, pos)
        if not first:
            return
        parts, end = [first.group(2)], first.end()
        while (plus := _PLUS.match(text, end)) and (nxt := _QUOTED.match(text, plus.end())):
            parts.append(nxt.group(2))
            end = nxt.end()
        if len(parts) > 1:
            yield text[first.start():end], "".join(parts)
            pos = end
        else:
            pos = first.start() + 1


def _candidates(text: str):
    """Yield (kind, encoded, decoded, notes) for every decodable piece in the text."""
    used = set()

    def emit(kind, raw, decoded, notes):
        if decoded and raw not in used and decoded.strip() != raw.strip():
            used.add(raw)
            return [(kind, raw, decoded, notes)]
        return []

    out = []
    for m in _PS_FLAG.finditer(text):
        flag, blob = m.group(1).lower(), m.group(2)
        if flag == "ec" or "encodedcommand".startswith(flag):
            notes = []
            out += emit("ps_enc", blob, _b64(blob, notes), notes)
    for m in _FROM_B64.finditer(text):
        notes = []
        out += emit("from_b64", m.group(1), _b64(m.group(1), notes), notes)
    for m in _B64.finditer(text):
        blob = m.group(1)
        if blob in used or re.fullmatch(r"[0-9a-fA-F]+", blob):
            continue  # hex-only runs are hashes or hex data, handled below
        notes = []
        out += emit("base64", blob, _b64(blob, notes), notes)
    for m in _B64_SHORT.finditer(text):
        blob, notes = m.group(1), []
        decoded = None if blob in used else _b64(blob, notes)
        if decoded and _ascii_ratio(decoded) == 1 and _LOOKS_ACTIVE.search(decoded):
            out += emit("base64", blob, decoded, notes)
    for m in _UNICODE_ESC.finditer(text):
        dec = "".join(chr(int(x, 16)) for x in re.findall(r"u([0-9a-fA-F]{4})", m.group(0)))
        out += emit("unicode", m.group(0), dec if _readable(dec) else None, [])
    for m in _ENTITIES.finditer(text):
        dec = html.unescape(m.group(0))
        out += emit("entities", m.group(0), dec if _readable(dec) else None, [])
    for m in _CHARS.finditer(text):
        codes = [int(x, 0) if x.lower().startswith("0x") else int(x) for x in re.findall(r"(?i)\]\s*(0x[0-9a-f]+|[0-9]+)", m.group(0))]
        dec = "".join(chr(n) for n in codes if n < 0xD800)
        out += emit("chars", m.group(0), dec if _ascii_ratio(dec) >= MIN_ASCII_RATIO else None, [])
    for m in _ROT13_LINK.finditer(text):
        out += emit("rot13", m.group(0), codecs.decode(m.group(0), "rot13"), [])
    for m in _LINK.finditer(text[::-1]) if "//:" in text else ():
        raw = _KEY_BEFORE_REVERSED.sub("", m.group(0)[::-1], count=1) if _KEY_BEFORE_REVERSED.match(m.group(0)[::-1]) else m.group(0)[::-1]
        out += emit("reversed", raw, raw[::-1], [])
    for m in _ODD_IP_LINK.finditer(text):
        ip = _normal_ip(m.group(2))
        out += emit("odd_ip", m.group(0), m.group(1) + ip + m.group(3) if ip else None, [])
    for m in _HEX_ESC.finditer(text):
        notes = []
        raw = bytes.fromhex(m.group(0).replace("\\x", ""))
        out += emit("hex_escape", m.group(0), _bytes_to_text(raw, notes), notes)
    for m in _HEX_RUN.finditer(text):
        blob = m.group(1)
        if len(blob) in HASH_HEX_LENGTHS:
            continue
        notes = []
        out += emit("hex", blob, _bytes_to_text(bytes.fromhex(blob), notes), notes)
    for m in re.finditer(r"\S+", text) if "%" in text else ():
        tok = m.group(0)
        if len(_URLENC.findall(tok)) < 3:
            continue
        dec = urllib.parse.unquote(tok)
        out += emit("urlenc", tok, dec if _readable(dec) else None, [])
    for whole, joined in _concatenations(text):
        if len(joined) >= 6:
            out += emit("concat", whole, joined, [])
    if len(_ESCAPES.findall(text)) >= 3:
        cleaned = _ESCAPES.sub("", text)
        out += emit("escapes", text, cleaned, [])
    return out


def _evidence(piece: str, m) -> str:
    """The matched words with a little context, kept on the same line."""
    line_start = piece.rfind("\n", 0, m.start()) + 1
    line_end = piece.find("\n", m.end())
    line_end = len(piece) if line_end == -1 else line_end
    start, end = max(line_start, m.start() - 40), min(line_end, m.end() + 50)
    return ("…" if start > line_start else "") + piece[start:end].strip() + ("…" if end < line_end else "")


def _behaviours(text: str, layers: list):
    # Prefer evidence from the most decoded layer: that is the readable command the analyst needs to see.
    # Each piece is (where it is, text): a layer index, or "src" for the pasted text itself. The location and the
    # match offsets let the page jump to the full command and highlight the exact words.
    order = sorted(range(len(layers)), key=lambda i: -layers[i]["depth"])
    pieces = [(i, layers[i]["decoded"]) for i in order] + [("src", text)]
    found, seen = [], set()

    def hit(m, where, piece):
        return {"evidence": _evidence(piece, m), "where": where, "start": m.start(), "end": m.end(), "match": m.group(0)}

    for pattern, label, tid, tname, sev in BEHAVIOURS:
        if label in seen:
            continue
        for where, piece in pieces:
            m = re.search(pattern, piece, re.I)
            if m:
                seen.add(label)
                found.append({"label": label, "technique": tid, "technique_name": tname, "severity": sev,
                              **hit(m, where, piece)})
                break
    engine = next((m for _, p in pieces for m in [_SCRIPT_ENGINE.search(p)] if m), None)
    # Base64, joined strings and backticks are normal in files, code and text: they only hide something if there is a
    # command, a link or an address inside, or if it was encoded twice
    if any(l["kind"] in ("ps_enc", "from_b64", "rot13", "reversed", "odd_ip", "chars")
           or l["kind"] in ("base64", "unicode", "entities", "hex_escape") and (found or engine or l["depth"] > 1 or _LOOKS_ACTIVE.search(l["decoded"]))
           or l["kind"] in ("concat", "escapes") and (found or engine or "://" in l["decoded"]) for l in layers):
        found.append({"label": "Hides commands or links with encoding or obfuscation", "technique": "T1027.010",
                      "technique_name": "Obfuscated Files or Information: Command Obfuscation", "severity": "medium",
                      "evidence": ", ".join(sorted({KIND_LABELS[l["kind"]] for l in layers})), "where": None})
    office = next(((w, p, m) for w, p in pieces for m in [_OFFICE.search(p)] if m), None)
    if office and engine:
        where, piece, m = office
        found.append({"label": "An Office document started a script engine (typical malicious macro)", "technique": "T1204.002",
                      "technique_name": "User Execution: Malicious File", "severity": "high",
                      **hit(m, where, piece), "evidence": f"{m.group(0)} -> {engine.group(0)}"})
    found.sort(key=lambda b: b["severity"] != "high")
    return found


def decode(text: str) -> dict:
    """Decode everything decodable, following nested layers. Returns layers, all decoded text and behaviours."""
    text = (text or "").replace("\r\n", "\n")[:MAX_INPUT]  # same line endings as the browser's textarea, so offsets match
    layers, seen, total = [], set(), 0

    def walk(t, depth, parent):
        nonlocal total
        if depth > MAX_DEPTH:
            return
        for kind, raw, decoded, notes in _candidates(t):
            if len(layers) >= MAX_LAYERS or total >= MAX_TOTAL:
                break
            # The same address written in several ways is worth showing each time; anything else once
            key = (decoded, raw) if kind == "odd_ip" else decoded
            if key in seen:
                continue
            seen.add(key)
            total += len(decoded)
            layers.append({"kind": kind, "kind_label": KIND_LABELS[kind], "encoded": raw, "decoded": decoded,
                           "depth": depth, "notes": notes, "parent": parent})
            walk(decoded, depth + 1, len(layers) - 1)

    walk(text, 1, None)
    decoded_text = "\n".join(l["decoded"] for l in layers)
    return {"layers": layers, "decoded_text": decoded_text,
            "behaviours": _behaviours(text, layers),
            "truncated": len(layers) >= MAX_LAYERS or total >= MAX_TOTAL}
