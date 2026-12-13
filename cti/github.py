"""GitHub IOC repositories as a data source.

Vendors publish the indicators behind their blog posts in public repos (ESET, Talos, Unit 42, Sophos...).
For each watched repo that is due:
  1. One API call asks for the latest commit (optionally only under a folder). Unchanged: done.
  2. One "compare" call lists every file changed since the last processed commit, however many commits.
     (GitHub throttles the per-commit endpoint for keyless clients, so it is deliberately not used.)
  3. Changed text files are downloaded from raw.githubusercontent.com (not an API call), stored as a
     document (the latest version of each file replaces the previous one) and every indicator in them
     becomes a "report" sighting: these repos exist to publish IOCs.

Without GITHUB_TOKEN the API allows 60 calls/hour, so a run stops while a reserve is left and the remaining
repos wait for the next run. With a token the limit is 5,000/hour.
"""
import re
import time
from datetime import datetime, timedelta, timezone
from urllib.parse import quote

from . import net
from .config import GITHUB_TOKEN
from .db import connect, record_sightings
from .extract import extract_iocs
from .feeds import match_many
from .models import Sighting, REPORT
from .rss import feed_flags, normalize_tags

API = "https://api.github.com"
BACKFILL_DAYS = 30
MAX_FILES_PER_CHECK = 80
MAX_FILE_BYTES = 3_000_000
MAX_SIGHTINGS_PER_FILE = 5000
API_RESERVE = 8                 # leave this many calls for interactive use (adding a repo)
# IOC repos use all sorts of text extensions (.sha256, .md5, .adoc, .domains...), so skip known binary types
# instead of allow-listing; anything else that turns out to be binary is caught by a NUL-byte check.
BINARY_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".pdf", ".zip", ".7z", ".rar",
                     ".gz", ".tgz", ".bz2", ".xz", ".tar", ".exe", ".dll", ".bin", ".so", ".elf", ".pcap", ".pcapng",
                     ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".woff", ".woff2", ".ttf", ".mp4", ".mov",
                     ".evtx", ".dmp", ".raw", ".vmdk", ".apk", ".jar", ".class", ".pyc", ".db", ".sqlite"}
SKIP_NAMES = {"license", "license.md", "license.txt", ".gitignore", ".gitattributes", "contributing.md", "code_of_conduct.md"}

# Checked 2026-12-12: public, active in 2026, and dedicated to publishing indicators.
# (repo, label, path_filter, tags, interval_hours)
DEFAULT_REPOS = [
    ("eset/malware-ioc", "ESET malware IOCs", "", "vendor,apt,malware", 6),
    ("Cisco-Talos/IOCs", "Cisco Talos IOCs", "", "vendor,malware", 6),
    ("PaloAltoNetworks/Unit42-timely-threat-intel", "Unit 42 timely threat intel", "", "vendor,malware,phishing", 6),
    ("sophoslabs/IoCs", "Sophos X-Ops IOCs", "", "vendor,ransomware,malware", 6),
    ("avast/ioc", "Avast / Gen Digital IOCs", "", "vendor,malware,apt", 12),
    ("volexity/threat-intel", "Volexity threat intel", "", "vendor,apt", 12),
    ("huntresslabs/threat-intel", "Huntress threat intel", "", "vendor,dfir", 12),
    ("elastic/labs-releases", "Elastic Security Labs releases", "", "vendor,malware", 12),
    ("threatlabz/iocs", "Zscaler ThreatLabz IOCs", "", "vendor,malware", 12),
    ("WithSecureLabs/iocs", "WithSecure IOCs", "", "vendor,malware", 24),
    ("SEKOIA-IO/Community", "Sekoia.io community IOCs", "IOCs", "vendor,apt,cybercrime", 12),
    ("RedDrip7/APT_Digital_Weapon", "RedDrip7 APT digital weapons", "", "apt,hashes", 24),
]


class GitHubQuotaLow(RuntimeError):
    pass


# ======================= API CLIENT =======================
def _headers(etag=None):
    h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if GITHUB_TOKEN:
        h["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    if etag:
        h["If-None-Match"] = etag
    return h


def _save_rate(resp):
    rem, lim, reset = (resp.headers.get(k) for k in ("X-RateLimit-Remaining", "X-RateLimit-Limit", "X-RateLimit-Reset"))
    if rem is None:
        return
    with connect() as conn:
        conn.executemany("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)",
                         [("github_rate_remaining", rem), ("github_rate_limit", lim or ""), ("github_rate_reset", reset or "")])


def rate_status() -> dict:
    with connect() as conn:
        vals = dict(conn.execute(
            "SELECT key, value FROM meta WHERE key IN ('github_rate_remaining','github_rate_limit','github_rate_reset')"))
    reset = float(vals.get("github_rate_reset") or 0)
    if not vals or reset < time.time():  # window has rolled over: assume a fresh allowance
        limit = 5000 if GITHUB_TOKEN else 60
        return {"remaining": limit, "limit": limit, "reset": None, "token": bool(GITHUB_TOKEN)}
    return {"remaining": int(vals.get("github_rate_remaining") or 0), "limit": int(vals.get("github_rate_limit") or 60),
            "reset": reset, "token": bool(GITHUB_TOKEN)}


def api_get(path: str, params=None, etag=None, reserve: int = API_RESERVE):
    rs = rate_status()
    if rs["remaining"] <= reserve:
        when = datetime.fromtimestamp(rs["reset"], tz=timezone.utc).strftime("%H:%M UTC") if rs["reset"] else "soon"
        raise GitHubQuotaLow(f"GitHub API allowance low ({rs['remaining']}/{rs['limit']} left this hour, resets {when}); "
                             "continuing next run" + ("" if rs["token"] else ". Add GITHUB_TOKEN for 5,000/hour"))
    resp = net.get("github_api", API + path, params=params, headers=_headers(etag), timeout=20)
    _save_rate(resp)
    if resp.status_code in (403, 429) and resp.headers.get("X-RateLimit-Remaining") == "0":
        raise GitHubQuotaLow("GitHub API hourly limit reached; continuing next run")
    return resp


# ======================= REPO LIST =======================
def ensure_seeded():
    with connect() as conn:
        if conn.execute("SELECT value FROM meta WHERE key = 'github_seeded'").fetchone():
            return
        now = time.time()
        for repo, label, path, tags, hours in DEFAULT_REPOS:
            conn.execute(
                """INSERT OR IGNORE INTO github_repos (repo, label, path_filter, tags, interval_hours, is_default, added_at)
                   VALUES (?, ?, ?, ?, ?, 1, ?)""", (repo, label, path, tags, hours, now))
        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('github_seeded', '1')")


def _rows(sql, params=()):
    with connect() as conn:
        conn.row_factory = lambda cur, row: {c[0]: row[i] for i, c in enumerate(cur.description)}
        return conn.execute(sql, params).fetchall()


def list_repos():
    repos = _rows("SELECT * FROM github_repos ORDER BY enabled DESC, label COLLATE NOCASE")
    for r in repos:
        r["items_total"] = r["files_total"]
        r["flags"] = feed_flags(r)
        r["tag_list"] = [t for t in (r["tags"] or "").split(",") if t]
    return repos


def get_repo(repo_id: int):
    rows = _rows("SELECT * FROM github_repos WHERE id = ?", (repo_id,))
    return rows[0] if rows else None


def repo_labels() -> dict:
    return {f"github:{r['repo']}": r["label"] for r in _rows("SELECT repo, label FROM github_repos")}


def due_repos():
    now = time.time()
    out = []
    for r in _rows("SELECT * FROM github_repos WHERE enabled = 1 ORDER BY COALESCE(last_checked, 0)"):
        wait = min(r["interval_hours"] * 2 ** min(r["consecutive_errors"], 4), 48) * 3600
        if r["due_now"] or not r["last_checked"] or now - r["last_checked"] >= wait:
            out.append(r)
    return out


def _update(repo_id, **fields):
    with connect() as conn:
        conn.execute(f"UPDATE github_repos SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                     (*fields.values(), repo_id))


def mark_all_due():
    with connect() as conn:
        conn.execute("UPDATE github_repos SET due_now = 1 WHERE enabled = 1")


def mark_due(repo_id):
    _update(repo_id, due_now=1)


def set_enabled(repo_id, enabled: bool):
    _update(repo_id, enabled=1 if enabled else 0)


def set_tags(repo_id, tags: str):
    _update(repo_id, tags=normalize_tags(tags))


def delete_repo(repo_id):
    with connect() as conn:
        conn.execute("DELETE FROM github_repos WHERE id = ?", (repo_id,))


_REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100}?)(?:\.git)?/?(?:tree/[^/]+/(.*))?$")


def add_repo(text: str, label: str = "", path_filter: str = "", tags: str = ""):
    """Accepts owner/repo or a github.com URL (a /tree/<branch>/<folder> URL sets the folder filter).
    Uses one API call to confirm the repo exists and is public."""
    m = _REPO_RE.match((text or "").strip())
    if not m:
        raise ValueError("enter owner/repo or a https://github.com/owner/repo link")
    repo = f"{m.group(1)}/{m.group(2)}"
    path_filter = (path_filter or m.group(3) or "").strip().strip("/")
    try:
        resp = api_get(f"/repos/{repo}", reserve=0)
    except Exception as exc:
        raise ValueError(f"could not reach GitHub: {net.redact(exc)}") from None
    if resp.status_code == 404:
        raise ValueError(f"{repo} does not exist or is private")
    if resp.status_code != 200:
        raise ValueError(f"GitHub answered HTTP {resp.status_code}")
    info = resp.json()
    repo = info.get("full_name") or repo
    with connect() as conn:
        if conn.execute("SELECT 1 FROM github_repos WHERE repo = ? COLLATE NOCASE", (repo,)).fetchone():
            raise ValueError("that repository is already watched")
        label = (label or info.get("name") or repo).strip()[:80]
        conn.execute(
            """INSERT INTO github_repos (repo, label, path_filter, tags, added_at, due_now) VALUES (?, ?, ?, ?, ?, 1)""",
            (repo, label, path_filter, normalize_tags(tags), time.time()))
    note = " (archived: it will not change)" if info.get("archived") else ""
    return repo, f"Now watching {repo}{f' / {path_filter}' if path_filter else ''}{note}; first check queued."


# ======================= COLLECTION =======================
def _wanted(path: str, path_filter: str) -> bool:
    if path_filter and not (path == path_filter or path.startswith(path_filter.rstrip("/") + "/")):
        return False
    name = path.rsplit("/", 1)[-1].lower()
    ext = ("." + name.rsplit(".", 1)[-1]) if "." in name else ""
    return ext not in BINARY_EXTENSIONS and name not in SKIP_NAMES and not path.startswith(".github/")


def _latest_commit(r, extra_params=None, etag=None):
    params = {"per_page": 1}
    if r["path_filter"]:
        params["path"] = r["path_filter"]
    params.update(extra_params or {})
    resp = api_get(f"/repos/{r['repo']}/commits", params=params, etag=etag)
    if resp.status_code == 304:
        return resp, None
    if resp.status_code == 404:
        raise RuntimeError("repository not found (deleted, renamed or made private)")
    if resp.status_code == 409:   # empty repository
        return resp, None
    _raise_for(resp)
    commits = resp.json()
    return resp, (commits[0] if commits else None)


def _raise_for(resp):
    if resp.status_code == 429:
        raise GitHubQuotaLow("GitHub is throttling unauthenticated requests right now; continuing next run")
    if resp.status_code != 200:
        raise RuntimeError(f"GitHub API HTTP {resp.status_code}")


def check_repo(r: dict, ctx) -> dict:
    """Find files changed since the last processed commit and store them. API cost: 1 call when nothing
    changed, 2-3 otherwise (latest commit, then one compare or tree listing). File downloads are free."""
    stats = {"commits": 0, "files": 0, "iocs": 0, "backlog": False, "skipped_files": 0}
    resp, head = _latest_commit(r, etag=None if r["due_now"] else r["etag"])
    if head is None or head["sha"] == r["last_sha"]:
        _finish(r, stats, etag=resp.headers.get("ETag") if resp.status_code in (200, 304) else None)
        return stats
    head_sha = head["sha"]
    head_date = head["commit"]["committer"]["date"]
    message, author = head["commit"]["message"].strip().split(chr(10))[0][:200], head["commit"]["author"].get("name")

    base = r["last_sha"]
    if not base:  # first check: start from the last commit before the backfill window
        cutoff = (datetime.now(timezone.utc) - timedelta(days=BACKFILL_DAYS)).strftime("%Y-%m-%dT%H:%M:%SZ")
        _, before = _latest_commit(r, {"until": cutoff})
        if before is None and head_date < cutoff:
            base = head_sha       # nothing inside the window and no older baseline: just remember HEAD
        else:
            base = before["sha"] if before else None

    if base == head_sha:
        files = []
    elif base:
        cmp = api_get(f"/repos/{r['repo']}/compare/{base}...{head_sha}")
        if cmp.status_code == 404:  # history was rewritten: fall back to a full listing
            base = None
        else:
            _raise_for(cmp)
            data = cmp.json()
            stats["commits"] = data.get("total_commits") or len(data.get("commits") or [])
            if data.get("commits"):
                last = data["commits"][-1]["commit"]
                message = last["message"].strip().split(chr(10))[0][:200]
                author = last["author"].get("name")
            files = [f["filename"] for f in data.get("files") or [] if f.get("status") != "removed"]
    if not base:  # brand-new repo (younger than the window) or rewritten history: list everything at HEAD
        tree = api_get(f"/repos/{r['repo']}/git/trees/{head_sha}", params={"recursive": "1"})
        _raise_for(tree)
        files = [t["path"] for t in tree.json().get("tree") or [] if t.get("type") == "blob"
                 and (t.get("size") or 0) <= MAX_FILE_BYTES]
        stats["commits"] = 1
        message = message or "initial import"

    files = [f for f in files if _wanted(f, r["path_filter"])]
    if len(files) > MAX_FILES_PER_CHECK:
        stats["skipped_files"] = len(files) - MAX_FILES_PER_CHECK
        ctx.note(f"{r['repo']}: {stats['skipped_files']} changed file(s) skipped (limit {MAX_FILES_PER_CHECK} per check)")
        files = files[:MAX_FILES_PER_CHECK]
    for path in files:
        if not ctx.time_left():
            stats["backlog"] = True   # unfinished: keep the old checkpoint so the next run redoes this diff
            break
        n = _store_file(ctx, r, head_sha, path, head_date, message, author)
        if n is not None:
            stats["files"] += 1
            stats["iocs"] += n
    if not stats["backlog"]:
        _update(r["id"], last_sha=head_sha, last_commit_at=head_date)
    _finish(r, stats, etag=None)
    return stats


def _store_file(ctx, r, sha, path, commit_date, message, author):
    """Download one file version, replace the stored copy, record its indicators. Returns IOC count or None."""
    raw_url = f"https://raw.githubusercontent.com/{r['repo']}/{sha}/{quote(path)}"
    try:
        resp = net.get_public("github_raw", raw_url, max_bytes=MAX_FILE_BYTES, timeout=30)
    except Exception as exc:
        ctx.note(f"{r['repo']}/{path}: skipped ({net.redact(exc)[:80]})")
        return None
    if resp.status_code != 200 or b"\x00" in resp.content[:4096]:
        return None
    text = resp.content.decode("utf-8", errors="replace")
    source = f"github:{r['repo']}"
    result = extract_iocs(f"{path}\n{message}\n\n{text}")
    lookup = [i for i in result.kept if i.lookupable or i.type == "cve"]
    listed = match_many([(i.type, i.value) for i in lookup if i.lookupable])
    with connect() as conn:  # keep only the latest version of each file
        conn.execute("DELETE FROM documents WHERE source = ? AND external_id = ?", (source, path))
    doc_id = ctx.save_document(
        source, path, url=f"https://github.com/{r['repo']}/blob/{sha}/{quote(path)}", title=path,
        content=text[:400_000], author=author, language="en", published_at=commit_date,
        extra={"iocs": result.counts(), "ioc_total": len(lookup), "commit": sha, "message": message,
               "listed": sum(1 for v in listed.values() if any(m["verdict"] == "MALICIOUS" for m in v)),
               "full_text": True},
    )
    if doc_id is None:
        return None
    observed = (commit_date or "")[:10] or None
    record_sightings([
        Sighting(source=source, kind=REPORT, context=f"{r['label']}: {path}" + (f" ({message})" if message else ""),
                 source_ref=path, observed_at=observed, ioc_type=i.type, ioc_value=i.value)
        for i in lookup[:MAX_SIGHTINGS_PER_FILE]
    ])
    return len(lookup)


def _finish(r, stats, etag):
    now = time.time()
    with connect() as conn:
        conn.execute(
            """UPDATE github_repos SET last_checked = ?, last_success = ?, consecutive_errors = 0, last_error = NULL,
                   due_now = ?, etag = ?, files_total = files_total + ?, iocs_total = iocs_total + ?,
                   last_new_at = CASE WHEN ? > 0 THEN ? ELSE last_new_at END
               WHERE id = ?""",
            (now, now, 1 if stats["backlog"] else 0, etag, stats["files"], stats["iocs"], stats["files"], now, r["id"]))


def mark_error(r, message: str):
    _update(r["id"], last_checked=time.time(), consecutive_errors=r["consecutive_errors"] + 1,
            last_error=message[:300], due_now=0)
