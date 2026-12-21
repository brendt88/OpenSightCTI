"""Decoder: reveal what attackers hide by encoding it, so triage can see the real indicators.

Finds encoded content in pasted text, decodes it layer by layer (encoded content inside encoded
content is common), and flags the behaviours the decoded commands reveal, mapped to MITRE ATT&CK.

Handles:
  - PowerShell -EncodedCommand (any accepted abbreviation: -e, -ec, -enc, ...) -> Base64 of UTF-16LE text
  - [Convert]::FromBase64String('...') and long standalone Base64 strings
  - Gzip / raw Deflate payloads inside Base64 (PowerShell GzipStream / DeflateStream loaders)
  - Hex: \\x41\\x42 escapes and long plain hex runs (not hash-length ones)
  - URL encoding (%68%74%74%70)
  - String concatenation ('ht' + 'tp://' + ...) and PowerShell backtick / cmd caret escapes (i`e`x, p^o^w^e^r)

Pure text processing: nothing is executed, fetched or stored.
"""
import base64
import binascii
import gzip
import re
import urllib.parse
import zlib

MAX_INPUT = 200_000      # characters scanned
MAX_DEPTH = 6            # nested layers followed
MAX_LAYERS = 40          # decoded pieces kept per paste
MIN_ASCII_RATIO = 0.85   # decoded output must be mostly readable text to count
HASH_HEX_LENGTHS = {32, 40, 64, 128}  # MD5 / SHA1 / SHA256 / SHA512: hashes, not encoded data

_PS_FLAG = re.compile(r"(?i)(?<![\w-])[-/](e[a-z]*|ec)\s+[\"']?([A-Za-z0-9+/]{16,}={0,2})")
_FROM_B64 = re.compile(r"(?i)FromBase64String\(\s*[\"']([A-Za-z0-9+/=\s]{8,})[\"']")
_B64 = re.compile(r"(?<![A-Za-z0-9+/=_.-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=_-])")
_HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){6,}")
_HEX_RUN = re.compile(r"(?<![0-9a-fA-Fx])((?:[0-9a-fA-F]{2}){12,})(?![0-9a-fA-F])")
_URLENC_TOKEN = re.compile(r"\S*(?:%[0-9A-Fa-f]{2}\S*){3,}")
_CONCAT = re.compile(r"""(?:(['"])[^'"\n]{0,200}\1\s*\+\s*)+(['"])[^'"\n]{0,200}\2""")
_QUOTED = re.compile(r"""(['"])(.*?)\1""")
_ESCAPES = re.compile(r"(?<=[A-Za-z])[`^](?=[A-Za-z])")

KIND_LABELS = {
    "ps_enc": "PowerShell -EncodedCommand (Base64, UTF-16)",
    "from_b64": "FromBase64String() in a script",
    "base64": "Base64 string",
    "hex_escape": "Hex escapes (\\x..)",
    "hex": "Hex string",
    "urlenc": "URL encoding (%..)",
    "concat": "String concatenation ('a' + 'b')",
    "escapes": "Backtick / caret escapes",
}

# (pattern, what it means in plain words, ATT&CK technique id, technique name, severity)
BEHAVIOURS = [
    (r"\b(iex|invoke-expression)\b", "Runs code directly in memory (Invoke-Expression)",
     "T1059.001", "Command and Scripting Interpreter: PowerShell", "high"),
    (r"download(string|file|data)\b|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|net\.webclient"
     r"|bitsadmin(\.exe)?\s+/transfer|certutil(\.exe)?\s+.*-urlcache|\bcurl(\.exe)?\s+-|\bwget\s+http",
     "Downloads something from the internet", "T1105", "Ingress Tool Transfer", "high"),
    (r"(?<![\w-])-w\w*\s+(hidden|1)\b", "Hides its window from the user", "T1564.003", "Hide Artifacts: Hidden Window", "medium"),
    (r"(?<![\w-])-(ep|ex\w*)\s+(bypass|unrestricted)\b|set-executionpolicy\s+(bypass|unrestricted)",
     "Bypasses the PowerShell execution policy", "T1059.001", "Command and Scripting Interpreter: PowerShell", "medium"),
    (r"frombase64string|certutil(\.exe)?\s+.*-decode\b", "Decodes hidden data while running",
     "T1140", "Deobfuscate/Decode Files or Information", "medium"),
    (r"gzipstream|deflatestream|io\.compression", "Unpacks a compressed hidden payload",
     "T1140", "Deobfuscate/Decode Files or Information", "medium"),
    (r"reflection\.assembly\]::load|assembly\]::load\(|\[reflection\.assembly\]", "Loads a program straight into memory (no file on disk)",
     "T1620", "Reflective Code Loading", "high"),
    (r"amsiutils|amsiinitfailed|amsiscanbuffer|amsi\.dll", "Tampers with AMSI, Windows' script malware scanning",
     "T1562.001", "Impair Defenses: Disable or Modify Tools", "high"),
    (r"(set|add)-mppreference|disablerealtimemonitoring|exclusionpath", "Weakens Microsoft Defender",
     "T1562.001", "Impair Defenses: Disable or Modify Tools", "high"),
    (r"schtasks(\.exe)?\s+/create|register-scheduledtask|new-scheduledtask", "Creates a scheduled task to survive reboots",
     "T1053.005", "Scheduled Task/Job: Scheduled Task", "high"),
    (r"\\currentversion\\run(once)?\b", "Adds itself to a Run key to start automatically",
     "T1547.001", "Boot or Logon Autostart: Registry Run Keys", "high"),
    (r"\b(mshta|rundll32|regsvr32)(\.exe)?\b", "Uses a trusted Windows program to run its code",
     "T1218", "System Binary Proxy Execution", "medium"),
    (r"vssadmin(\.exe)?\s+delete\s+shadows|wmic(\.exe)?\s+shadowcopy\s+delete|wbadmin(\.exe)?\s+delete",
     "Deletes backups / shadow copies (typical right before ransomware)", "T1490", "Inhibit System Recovery", "high"),
    (r"net\.sockets\.tcpclient|system\.net\.sockets", "Opens a raw network connection (possible reverse shell)",
     "T1095", "Non-Application Layer Protocol", "high"),
    (r"mimikatz|sekurlsa|\blsass\b", "Goes after stored credentials (LSASS / Mimikatz)",
     "T1003.001", "OS Credential Dumping: LSASS Memory", "high"),
]
_OFFICE = re.compile(r"(?i)\b(winword|excel|powerpnt|outlook|onenote)\.exe\b")
_SCRIPT_ENGINE = re.compile(r"(?i)\b(powershell|pwsh|cmd|wscript|cscript|mshta)(\.exe)?\b")


def _ascii_ratio(s: str) -> float:
    if not s:
        return 0.0
    good = sum(1 for c in s if 32 <= ord(c) < 127 or c in "\r\n\t")
    return good / len(s)


def _readable(s: str) -> bool:
    return len(s.strip()) >= 4 and _ascii_ratio(s) >= MIN_ASCII_RATIO


def _bytes_to_text(b: bytes, notes: list):
    """Bytes -> readable text, unpacking gzip/deflate and handling UTF-16. None if it is not text."""
    if b[:2] == b"\x1f\x8b":
        try:
            notes.append("gzip-compressed")
            return _bytes_to_text(gzip.decompress(b), notes)
        except (OSError, EOFError, zlib.error):
            return None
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
        try:
            inner = zlib.decompress(b, wbits)
            notes.append("deflate-compressed")
            return _bytes_to_text(inner, notes)
        except zlib.error:
            continue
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
    for m in _URLENC_TOKEN.finditer(text):
        tok = m.group(0)
        dec = urllib.parse.unquote(tok)
        out += emit("urlenc", tok, dec if _readable(dec) else None, [])
    for m in _CONCAT.finditer(text):
        joined = "".join(q[1] for q in _QUOTED.findall(m.group(0)))
        if len(joined) >= 6:
            out += emit("concat", m.group(0), joined, [])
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
    if any(l["kind"] in ("ps_enc", "from_b64", "base64", "concat", "escapes") for l in layers):
        found.append({"label": "Hides its commands with encoding or obfuscation", "technique": "T1027.010",
                      "technique_name": "Obfuscated Files or Information: Command Obfuscation", "severity": "medium",
                      "evidence": ", ".join(sorted({KIND_LABELS[l["kind"]] for l in layers})), "where": None})
    office = next(((w, p, m) for w, p in pieces for m in [_OFFICE.search(p)] if m), None)
    engine = next((m for _, p in pieces for m in [_SCRIPT_ENGINE.search(p)] if m), None)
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
    layers, seen = [], set()

    def walk(t, depth, parent):
        if depth > MAX_DEPTH:
            return
        for kind, raw, decoded, notes in _candidates(t):
            if len(layers) >= MAX_LAYERS or decoded in seen:
                continue
            seen.add(decoded)
            layers.append({"kind": kind, "kind_label": KIND_LABELS[kind], "encoded": raw, "decoded": decoded,
                           "depth": depth, "notes": notes, "parent": parent})
            walk(decoded, depth + 1, len(layers) - 1)

    walk(text, 1, None)
    decoded_text = "\n".join(l["decoded"] for l in layers)
    return {"layers": layers, "decoded_text": decoded_text,
            "behaviours": _behaviours(text, layers),
            "truncated": len(layers) >= MAX_LAYERS}
