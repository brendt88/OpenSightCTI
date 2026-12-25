"""Central configuration: API keys, limits, model IDs and validation regexes."""
import os
import re

from dotenv import load_dotenv

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"))

VT_API_KEY = os.environ.get("VT_API_KEY")
OTX_API_KEY = os.environ.get("OTX_API_KEY")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY")

# Step 1 connectors (all free tiers; a connector is skipped if its key is missing)
ABUSECH_AUTH_KEY = os.environ.get("ABUSECH_AUTH_KEY")      # ThreatFox + URLhaus + MalwareBazaar
GREYNOISE_API_KEY = os.environ.get("GREYNOISE_API_KEY")    # GreyNoise Community API
ABUSEIPDB_API_KEY = os.environ.get("ABUSEIPDB_API_KEY")
URLSCAN_API_KEY = os.environ.get("URLSCAN_API_KEY")

# Step 2 collectors
TELEGRAM_API_ID = os.environ.get("TELEGRAM_API_ID")
TELEGRAM_API_HASH = os.environ.get("TELEGRAM_API_HASH")
BLUESKY_HANDLE = os.environ.get("BLUESKY_HANDLE")
BLUESKY_APP_PASSWORD = os.environ.get("BLUESKY_APP_PASSWORD")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN")              # optional: raises GitHub API rate limit

# Absolute path so background collectors / CLI scripts hit the same DB as the web app
DB_PATH = os.path.join(BASE_DIR, "cti_cache.db")
CACHE_TTL_SECONDS = 86400  # 24 hours
PARTIAL_TTL_SECONDS = 300  # a lookup that VirusTotal or most other sources did not answer: worth asking again soon
DAILY_QUOTA_LIMIT = 500
VT_LIMIT = "4 per minute; 500 per day"

# --- OUTBOUND POLITENESS / RATE LIMITING (enforced in cti/net.py) ---
# Honest, generic client identity (no personal details).
USER_AGENT = "CTI-Enrichment-Workbench/1.0 (+research; low-volume)"
HTTP_TIMEOUT = 12
MAX_LIMITER_WAIT = 20          # seconds a request may queue for its slot before giving up
DEFAULT_429_COOLDOWN = 60      # seconds to back off when a 429 has no Retry-After header

# source: (minimum seconds between requests, max requests per UTC day or None)
# Deliberately below each provider's published free-tier limits.
RATE_LIMITS = {
    "virustotal":    (15.0, 480),   # free: 4/min, 500/day
    "otx":           (1.0, 2000),
    "shodan":        (1.0, 1000),   # InternetDB: keyless, fair use
    "threatfox":     (1.0, 1000),   # abuse.ch: fair use
    "urlhaus":       (1.0, 1000),
    "malwarebazaar": (1.0, 1000),
    "abuseipdb":     (1.0, 900),    # free: 1,000 checks/day
    "greynoise":     (3.0, 40),     # keyless community API has a low daily allowance
    "urlscan":       (2.0, 100),    # keyless search
    "cisa_kev":      (60.0, 10),    # one ~1 MB catalog download per day is all we need
    "epss":          (1.0, 500),    # FIRST EPSS API, batched 50 CVEs per request
    "iana":          (60.0, 10),    # TLD list, weekly
    # Bulk blocklist downloads (cti/feeds.py): a few files per day each
    "abusech_export": (10.0, 30),
    "feodo":         (60.0, 10),
    "openphish":     (60.0, 10),
    "torproject":    (60.0, 10),
    "spamhaus":      (60.0, 10),
    # Noise / context data (cti/noise.py)
    "ipranges":      (2.0, 100),    # providers' published IP range lists, once a day
    "tranco":        (5.0, 20),     # popular-domain list, weekly (~10 MB; the URL redirects once)
    "rdap":          (1.0, 500),    # domain registration dates from the registries
    "rdap_bootstrap": (5.0, 20),    # IANA's list of which registry answers for which domain ending
    # RSS/blog collection: one limiter PER HOST ("rss:blog.example.com"), shared by feed + article fetches
    "rss:*":         (3.0, 300),
    # GitHub: raw file downloads are not API calls; the REST API is 60/hour keyless (5,000 with GITHUB_TOKEN)
    "github_raw":    (1.0, 3000),
    "github_api":    (2.0, 1200),
    "exploitdb":     (60.0, 10),
    "nvd":           (6.5, 400),
    "telegram_web":  (4.0, 1500),   # t.me/s/ public previews: one page every 4 s
    "deepdarkcti":   (60.0, 10),
    "bluesky_public": (1.0, 3000),  # public AppView (account feeds, profiles): keyless
    "bluesky_auth":  (2.0, 1500),   # searches, through your own account's server
    "bluesky_login": (30.0, 20),    # sessions are reused; a fresh login is rarely needed    # NVD keyless: 5 requests per 30 s
}
DEFAULT_RATE_LIMIT = (2.0, 500)

GEMINI_TIMEOUT_MS = 30_000      # per-model request timeout
GEMINI_MAX_OUTPUT_TOKENS = 2000
GEMINI_REPORT_MAX_TOKENS = 8000   # AI Report: some models count their thinking here, which cut long reports short

# Model IDs verified against your Google AI Studio quota table
MODEL_HIGH_PRIORITY = "gemini-3.8-flash"       # 5 RPM | 20 RPD (used for threats)
MODEL_PRIMARY_LITE = "gemini-3.5-flash-lite"   # 15 RPM | 500 RPD (workhorse + fallback)
MODEL_BACKUP_LITE = "gemini-3.1-flash-lite"    # 15 RPM | 500 RPD (secondary fallback)

DOMAIN_REGEX = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z]{2,63}$"
)
HASH_REGEX = re.compile(r"^(?:[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$")
