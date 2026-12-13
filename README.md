# OpenSightCTI

**A self-hosted threat intelligence workbench built entirely on free sources.**
Enrich an indicator across 10+ intelligence services, see *why* it scored the way it did, and search your own
continuously-collected archive of vendor research, IOC repositories, Telegram channels and Bluesky posts:
all from one local web app, with no paid subscriptions.

> Built as a portfolio project to show how an analyst's daily CTI workflow (triage, pivot, prioritise, report)
> can be covered with free data, careful engineering and transparent scoring.

---

## Highlights

| | |
|---|---|
| 🔎 **Quick Lookup** | IP, domain, URL, hash or CVE → enriched in parallel across VirusTotal, AlienVault OTX, Shodan InternetDB, abuse.ch (ThreatFox / URLhaus / MalwareBazaar), AbuseIPDB, GreyNoise, urlscan.io and local blocklists |
| 🧮 **Explainable risk score** | 0-100 score where every point is itemised by source and reason, with confidence and "context only" (0-point) factors kept separate from evidence of maliciousness |
| 🧠 **Platform memory** | Every source that has ever reported an indicator is recorded as a *sighting*: reports, mentions, verdicts and **claimed targets** (victims named by hacktivist channels, deliberately scored 0) |
| 🛡️ **CVE intelligence** | CVSS (NVD), CISA KEV incl. ransomware use, FIRST EPSS, exploit maturity from Metasploit / Exploit-DB / PoC-in-GitHub / Nuclei, plus every collected article that mentions the CVE |
| 📚 **Library** | Full-text search (SQLite FTS5) over everything collected, including searching *by indicator*, which also finds defanged forms like `1.2.3[.]4` |
| 📡 **Managed collection** | RSS vendor research, GitHub IOC repositories, public Telegram channels and Bluesky accounts/searches, all managed in the UI with tags, health flags and suggestions |
| 📋 **Bulk Extract** | Paste a report → every IOC extracted (defang-aware), checked against local blocklists, false positives filtered **with the reason shown** |
| ✍️ **AI report drafts** | Gemini drafts SOC-triage / CTI templates from the collected telemetry, with rules against fabricating actors or techniques |

---

## What it looks like in practice

**An alert fires on an IP.** Quick Lookup shows *Risk 85 · High*: "+40 ThreatFox: listed as a Lumma C2", "+15 OTX: 7 pulses".
The Sightings tab shows a Unit 42 article and two researcher posts from last week. One click opens the article
in the Library with all of the campaign's other IOCs already extracted and checked → export as CSV → hunt in the SIEM.

**A critical CVE hits the news.** The CVE page shows it's in CISA KEV with *known ransomware use*, EPSS 99.99th
percentile, 194 public PoC repos and a Nuclei template, and a dated list of 36 collected articles that tell the story
from patch to mass exploitation to ransomware in four days.

---

## Data sources

All free. Keys are optional; anything without a key is skipped and the rest keeps working.

### On-demand enrichment (Quick Lookup)
| Source | Key | Used for |
|---|---|---|
| VirusTotal v3 | free key | engine detections, WHOIS, relationships (4/min, 500/day, enforced) |
| AlienVault OTX | free key | pulses, adversaries, malware families |
| Shodan InternetDB | none | open ports, CPEs, CVEs for IPs |
| abuse.ch ThreatFox / URLhaus / MalwareBazaar | free key | C2, malware URL and sample intelligence |
| AbuseIPDB | free key | abuse reports and confidence |
| GreyNoise Community | free key | internet scanner vs targeted activity |
| urlscan.io | free key | existing scans of URLs/domains |
| NVD · CISA KEV · FIRST EPSS | none | CVE severity, exploitation, likelihood |

### Background collection (runs while the app is open)
| Collector | Default content | Schedule |
|---|---|---|
| **Blocklists** | Feodo Tracker, OpenPhish, Tor exits, Spamhaus DROP, ThreatFox / URLhaus / MalwareBazaar exports | daily |
| **Exploit datasets** | Metasploit modules, Exploit-DB, PoC-in-GitHub, Nuclei templates (tens of thousands of CVEs) | daily |
| **RSS** | 25 feeds: Talos, Unit 42, Microsoft TI, Securelist, ESET, SentinelLabs, Check Point, Elastic, Volexity, Huntress, The DFIR Report, SANS ISC, CISA and more | 30 min (per-feed intervals) |
| **GitHub** | 12 vendor IOC repositories (Talos, Unit 42, Sophos, Huntress, ESET…) read via commit diffs | hourly |
| **Telegram** | public hacktivist/threat channels via the keyless `t.me/s/` web preview; channel health synced daily with the deepdarkCTI directory | 30 min |
| **Bluesky** | researcher and vendor accounts (keyless) plus saved searches (`hxxps`, `#phishing`, `IOCs`…); search hits are kept **only** when they contain a real indicator | 30 min |

Every source has per-host rate limits, daily caps that survive restarts, 429 back-off and exponential retry. Failing
sources are flagged in the UI and never removed automatically.

---

## Architecture

```
                ┌──────────────────────── Flask UI (Jinja) ─────────────────────────┐
                │ Quick Lookup · CVE · Library · Bulk Extract · AI Report · Sources │
                └──────────────┬──────────────────────────────────┬─────────────────┘
                               │ on demand                        │ reads
                 ┌─────────────▼─────────────┐       ┌────────────▼─────────────┐
                 │ Connectors (plug-ins)     │       │ SQLite (WAL) + FTS5      │
                 │ VT · OTX · Shodan · abuse │──────▶│ observables · sightings  │
                 │ AbuseIPDB · GreyNoise ... │       │ documents · KEV · EPSS   │
                 └───────────────────────────┘       │ exploits · source lists  │
                 ┌───────────────────────────┐       └────────────▲─────────────┘
                 │ Scheduler (catch-up)      │                    │ writes
                 │ Collectors (plug-ins)     │────────────────────┘
                 │ RSS · GitHub · Telegram · │
                 │ Bluesky · feeds · exploits│
                 └───────────────────────────┘
```

- **Plug-in registries:** connectors and collectors register themselves; adding a source is one file.
- **Catch-up scheduler:** collectors run one at a time with saved checkpoints, so time the PC was off is caught up on the next start.
- **One data model:** every source writes *observables* and *sightings*, so Quick Lookup, the Library, Bulk Extract and CVE pages all share the same memory.
- **IOC extraction engine:** refangs `hxxp`/`[.]`, claims overlapping spans, validates against the IANA TLD list, and suppresses common false positives (version numbers, AV detection names, COM ProgIDs, CSS selectors, reference domains) with a stated reason.
- **Offline language detection** (script ranges + stopwords) for multilingual Telegram/Bluesky content.

---

## Security by design

- **Secrets stay in `.env`.** Every error message passes through a redaction filter, so keys never reach logs or the UI. The Bluesky session token lives in memory only.
- **SSRF-safe fetching.** User-supplied feed URLs are fetched with every redirect hop re-checked to resolve only to public addresses, plus size caps and timeouts.
- **Safe XML parsing** (no entity resolution, no network access).
- **Quota protection.** VirusTotal and Gemini are only called on an explicit click; cached results (24 h) and `GET` links never spend quota.
- **Local by default.** The server binds to `127.0.0.1`.
- **Read-only collection.** Public sources only: no accounts on Telegram, no leaked-data downloads.

---

## Getting started

**Requirements:** Python 3.11+ (developed on 3.14), Windows/macOS/Linux.

```bash
git clone https://github.com/<your-username>/<repo-name>.git
cd <repo-name>
python -m venv .venv
# Windows:  .venv\Scripts\activate      macOS/Linux:  source .venv/bin/activate
pip install -r requirements.txt

cp .env.example .env        # Windows: copy .env.example .env
# edit .env and add whichever free keys you have (all optional)

python app.py
```

Open **http://127.0.0.1:5000**. On first start the database is created and seeded with the default sources; the first
full collection takes roughly 20-30 minutes (GitHub fills in over a few hourly runs, faster with `GITHUB_TOKEN`).
Watch progress on the **Collection** page.

### Free keys worth getting
VirusTotal, AlienVault OTX, abuse.ch (one key for ThreatFox/URLhaus/MalwareBazaar), AbuseIPDB, GreyNoise Community,
urlscan.io, Google AI Studio (Gemini), a GitHub fine-grained token (public repos, read-only), and a Bluesky app password.

---

## Using it

| Page | Use it to |
|---|---|
| **Quick Lookup** | Triage one indicator. Read the risk breakdown, then the Sightings tab. Press `/` anywhere to search. |
| **AI Report** | Turn a looked-up indicator into a SOC-triage or CTI draft. Always review before sending. |
| **Bulk Extract** | Paste a report or alert; export the clean IOC list (Copy / CSV). Pasted text is not stored. |
| **Library** | Search collected intel: words, `"exact phrase"`, `OR` / `NOT`, or paste an indicator. Click a title to preview. |
| **Sources** | Add feeds (a homepage is enough), GitHub repos, Telegram channels, Bluesky accounts/searches. Tag per case; pause when done. |
| **Collection** | See collector health, run jobs now, set retention. |

---

## Project structure

```
app.py                  Flask routes and page assembly
cti/
  config.py             settings, rate limits (keys come from .env)
  net.py                rate-limited HTTP, SSRF-safe fetching, secret redaction
  db.py                 SQLite schema, observables & sightings
  extract.py            IOC extraction + false-positive filtering
  scoring.py            explainable risk score
  correlation.py        cross-source agreement
  enrichment.py         parallel connector fan-out
  connectors/           VirusTotal, OTX, Shodan, abuse.ch, AbuseIPDB, GreyNoise, urlscan, local feeds
  collectors/           RSS, GitHub, Telegram, Bluesky, blocklists, exploit datasets, system jobs
  rss.py github.py telegram.py bluesky.py    source managers
  feeds.py exploits.py vulns.py cve_intel.py  blocklists, exploit data, KEV/EPSS, CVE pages
  library.py            full-text + indicator search
  lang.py               offline language detection
  ai_report.py          Gemini report templates and guardrails
templates/  static/     UI (dark slate design system, left rail, omni-search, inspector drawer)
```

---

## Roadmap

- [x] Multi-source enrichment with explainable scoring
- [x] Collection framework: blocklists, exploit datasets, RSS, GitHub, Telegram, Bluesky
- [x] Library, CVE intelligence, Bulk Extract, AI drafts
- [ ] **Product exposure check:** vendor + product + version → affecting CVEs ranked by KEV / exploit / EPSS
- [ ] **MITRE ATT&CK tagging** of collected reports
- [ ] **Pivot graph, watchlists, case workspace**
- [ ] **Ransomware victim tracking** by sector and country
- [ ] **Exports:** STIX 2.1, MISP, Sigma

---

## Disclaimer

For defensive research and education. Indicators shown come from third-party sources and may be wrong or outdated:
verify before blocking. Never visit indicator URLs or run public proof-of-concept code outside an isolated lab.
Respect each source's terms of use.
