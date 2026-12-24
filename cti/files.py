"""Files and programs named in an alert, with their folder and what is worth knowing about it.

A file name cannot be looked up like an address, and it never changes the verdict: it is a place to investigate.
Marks: "bad" = a Windows program name in the wrong folder, "warn" = a folder or file type attackers like, "" = just listed.
"""
import re

MAX_FILES = 60
MAX_CHARS = 500_000
RUNNABLE = {"exe", "dll", "sys", "scr", "com", "cpl", "msi", "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "hta",
            "lnk", "jar", "py", "sh", "so", "elf", "bin", "apk", "pif", "ocx"}
MACRO = {"docm", "dotm", "xlsm", "xltm", "xlsb", "pptm"}
CARRIER = {"iso", "img", "vhd", "vhdx", "zip", "rar", "7z", "gz", "cab", "one", "html", "htm", "chm"}
PLAIN = {"doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "txt", "csv", "dat", "tmp", "log", "json", "xml", "dmp"}
_EXT = "|".join(sorted(RUNNABLE | MACRO | CARRIER | PLAIN, key=len, reverse=True))
# Without a folder only names that can hardly be anything else: node.js, notes.txt or evil.zip say too little
_BARE_EXT = "|".join(sorted((RUNNABLE - {"js", "com", "sh", "py", "so", "bin", "elf"}) | MACRO | {"iso", "vhd", "vhdx"}, key=len, reverse=True))

WIN_PATH = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z]:|%[A-Za-z]{2,30}%|\\\\[\w.$-]{1,60})\\"
                      r"(?:[^\\/:*?\"<>|\r\n]{1,100}\\){0,15}[^\\/:*?\"<>|\r\n\s,;'][^\\/:*?\"<>|\r\n,;']{0,100}?\.(?:" + _EXT + r")(?![\w-])", re.I)
UNIX_PATH = re.compile(r"(?<![\w./:-])/(?:tmp|var|dev/shm|home|etc|usr|opt|root|bin|sbin|run|srv)/(?:[\w.+-]{1,80}/){0,12}[\w.+-]{1,80}")
BARE = re.compile(r"(?<![\w\\/.:@%-])[\w-][\w.-]{0,80}?\.(?:" + _BARE_EXT + r")(?![\w-]|\.\w)", re.I)
URL = re.compile(r"\bh(?:tt|xx)ps?(?:\[?:\]?)//[^\s\"'<>]{1,2000}", re.I)
FIELD = re.compile(r"(?:\"([\w .-]{2,30})\"\s{0,3}:\s{0,3}\"|\bName=\"([\w .-]{2,30})\">)$")   # JSON, Windows event XML

SYSTEM32 = {"svchost.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "smss.exe", "wininit.exe", "spoolsv.exe",
            "taskhostw.exe", "conhost.exe", "dllhost.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe", "cmd.exe", "wscript.exe",
            "cscript.exe", "certutil.exe", "bitsadmin.exe", "schtasks.exe", "wmic.exe", "net.exe", "reg.exe", "sc.exe",
            "msiexec.exe", "vssadmin.exe", "wevtutil.exe", "powershell.exe", "userinit.exe"}
MISUSED = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
           "certutil.exe", "bitsadmin.exe", "wmic.exe", "msiexec.exe", "schtasks.exe", "psexec.exe"}
# Loaded by nearly every program: without a folder they say nothing, so they are not listed
COMMON_DLLS = {"ntdll.dll", "kernel32.dll", "kernelbase.dll", "advapi32.dll", "user32.dll", "gdi32.dll", "ws2_32.dll", "shell32.dll",
               "ole32.dll", "oleaut32.dll", "msvcrt.dll", "rpcrt4.dll", "sechost.dll", "combase.dll", "crypt32.dll", "wininet.dll",
               "winhttp.dll", "bcrypt.dll", "shlwapi.dll", "ucrtbase.dll", "version.dll", "secur32.dll"}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe"}
_SYSTEM_DIRS = re.compile(r"^(?:[a-z]:|%systemroot%|%windir%)\\(?:windows\\)?(?:system32|syswow64|sysnative|winsxs)\\", re.I)

RISKY = [   # first match wins
    (re.compile(r"\\start menu\\programs\\startup\\", re.I), "Startup folder: runs again every time the user signs in"),
    (re.compile(r"\\temp\\|^%te?mp%\\", re.I), "Temp folder: installed programs do not normally run from here"),
    (re.compile(r"\\users\\public\\|^%public%\\", re.I), "Public folder: any user can write here, so attackers like it"),
    (re.compile(r"\\\$recycle\.bin\\", re.I), "Recycle Bin: a hiding place"),
    (re.compile(r"\\perflogs\\", re.I), "PerfLogs: normally empty, sometimes used to hide files"),
    (re.compile(r"\\downloads\\", re.I), "Downloads folder: came from the internet or an email"),
    (re.compile(r"\\programdata\\[^\\]+$|^%programdata%\\[^\\]+$", re.I), "Directly in ProgramData: programs normally use their own subfolder"),
    (re.compile(r"^/(?:tmp|var/tmp|dev/shm)/", re.I), "Temporary folder anyone can write to: a usual place for dropped malware"),
]


def _judge(folder: str, name: str, from_link: bool):
    """(mark, note)"""
    low, ext = name.lower(), name.rsplit(".", 1)[-1].lower() if "." in name else ""
    path = folder + name
    active = ext in RUNNABLE or ext in MACRO or ext in CARRIER or folder.startswith("/")
    if low in SYSTEM32 and folder and not folder.startswith("/"):
        if _SYSTEM_DIRS.match(folder):
            return "", "Normal Windows program in its usual folder" + (", often misused by attackers" if low in MISUSED else "")
        return "bad", "Has the name of a Windows program but is not in its usual folder: may be malware in disguise"
    if re.search(r"\.(?:pdf|docx?|xlsx?|jpe?g|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|lnk|hta|com)$", low):
        return "warn", "Double extension: made to look like a document"
    for pattern, why in RISKY:
        if active and pattern.search(path):
            return "warn", why
    if from_link:
        return ("warn", "Downloaded from a link in the alert") if ext in RUNNABLE | MACRO | CARRIER else ("", "In a link in the alert")
    if ext in MACRO:
        return "warn", "Office file that can contain macros"
    if low in MISUSED:
        return "", "Normal Windows program, often misused by attackers. The folder is not given"
    if low in OFFICE:
        return "", "Microsoft Office program"
    if re.search(r"^[a-z]:\\program files", folder, re.I):
        return "", "Usual place for installed programs"
    if re.search(r"\\appdata\\", folder, re.I) and ext in RUNNABLE:
        return "", "In a user's own AppData folder: some normal apps live here, and so does malware"
    return "", "" if folder else "The folder is not given"


def files_in(text: str, decoded: str = "") -> list:
    """[{"name", "folder", "path", "mark", "note", "field", "hidden"}], the ones worth checking first."""
    found = {}

    def add(name, folder, field="", hidden=False, link=False):
        name = name.strip()
        key = (folder + name).lower()
        if key in found or not name.strip("."):
            return
        mark, note = _judge(folder, name, link)
        found[key] = {"name": name[:200], "folder": folder[:600], "path": (folder + name)[:800], "mark": mark, "note": note,
                      "field": re.sub(r"(?<=[a-z])(?=[A-Z])", " ", field.replace("_", " ")).strip().lower(), "hidden": hidden, "link": link}

    for source, hidden in ((text, False), (decoded, True)):
        # JSON alerts double every backslash. A leading \\\\server is left as it is
        source = re.sub(r"(?<=[\w:)%$.~-])\\\\(?=[\w$%.{(~-])", lambda m: "\\", (source or "")[:MAX_CHARS])
        if not source:
            continue
        rest = source
        for m in URL.finditer(source):
            last = re.split(r"[?#]", m.group(0))[0].rstrip("/.,;)").rsplit("/", 1)[-1]
            if m.group(0).count("/") >= 3 and re.fullmatch(r"[\w.%+-]{1,100}\.(?:" + _BARE_EXT + r"|js|sh|bin|zip|rar|7z)", last, re.I):
                add(last, "", hidden=hidden, link=True)
        rest = URL.sub(lambda m: " " * len(m.group(0)), rest)
        for pattern in (WIN_PATH, UNIX_PATH):
            for m in pattern.finditer(rest):
                path = m.group(0).rstrip(".")
                cut = max(path.rfind("\\"), path.rfind("/")) + 1
                field = FIELD.search(rest[max(0, m.start() - 45):m.start()])
                add(path[cut:], path[:cut], next(filter(None, field.groups())) if field else "", hidden)
            rest = pattern.sub(lambda m: " " * len(m.group(0)), rest)
        for m in BARE.finditer(rest):
            if m.group(0).lower() in COMMON_DLLS:
                continue
            field = FIELD.search(rest[max(0, m.start() - 45):m.start()])
            add(m.group(0), "", next(filter(None, field.groups())) if field else "", hidden)

    out = list(found.values())
    with_folder = {f["name"].lower() for f in out if f["folder"]}
    out = [f for f in out if f["folder"] or f["link"] or f["name"].lower() not in with_folder]
    out.sort(key=lambda f: {"bad": 0, "warn": 1, "": 2}[f["mark"]])
    return out[:MAX_FILES]


def to_hunt(files: list) -> list:
    """The marked ones, for the ticket and the ready-made searches. Windows' own programs would match every computer,
    so a disguised one is searched by its full path."""
    return [{"name": f["name"], "path": f["path"] if f["folder"] else "", "note": f["note"], "mark": f["mark"]} for f in files if f["mark"]][:30]
