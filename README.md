# OpenSightCTI

**A self-hosted threat intelligence and SOC triage workbench built entirely on free sources.**

Paste an alert or a suspicious email and get a verdict for every indicator, the attacker behaviour decoded
and mapped to MITRE ATT&CK, a ready-to-paste ticket, hunting queries for Defender / Sentinel / Splunk / Sigma
and a response playbook. Or switch to Threat Intel mode to enrich indicators across 10+ services and search your own
continuously collected archive of vendor research, IOC repositories, Telegram channels and Bluesky posts.
All of it runs in one local web app, with no paid subscriptions.

> Built as a portfolio project to show how a SOC analyst's and a CTI analyst's daily work (triage, decode, pivot,
> hunt, respond, report) can be covered with free data, careful engineering and transparent, explainable logic.

---

## Two modes, one shared memory

| | **SOC mode**: "is this alert real, and what do I do?" | **Threat Intel mode**: "what do we know about this?" |
|---|---|---|
| Input | an alert, a log excerpt, an encoded command, a suspicious email | an indicator, a CVE, a topic |
| Output | verdicts, decoded behaviour, ticket, hunting queries, playbook | risk score, sightings, CVE intelligence, collected reports |
| Pages | Alert Triage · Incident View · Email Analyser · Decoder | Dashboard · Quick Lookup · CVE · Library · Bulk Extract · AI Report |

Both modes read the same database, so an IP seen in a Telegram post last week or a ThreatFox export this morning is
already known when it turns up in an alert.

---

### Online or offline, your choice

One switch in the header decides whether the app may use the internet. **Offline**, it sends nothing: no lookups, DNS
queries, downloads or AI calls.

| Works offline | Uses saved data offline | Needs the internet |
|---|---|---|
| Decoder, Bulk Extract, ticket and query exports, playbooks | Alert Triage, Incident View, Email Analyser, Quick Lookup, CVE pages, Library | Live enrichment, domain age checks, collection, Gemini |

Buttons that need the internet, or a key you have not added, are greyed out and say why. The header shows how old the
saved data is, and an old "clean" result is never presented as a current one in triage.

---

## SOC mode

| | |
|---|---|
| **Alert Triage** | Paste any alert (EDR JSON, firewall log, ticket text): every indicator is extracted and given a verdict instantly from local intelligence, worst first, with the reason in plain words. Text that is not an alert gets no playbook. **Enrich** sends only the unknowns to live sources, one click at a time, within the VirusTotal quota. What the alert itself reports counts too: a DCSync or ransomware alert stays serious even when no address in it is known-bad, also when it gives only the Windows event number and details. Links behind Google, Facebook or Outlook Safe Links are unpacked, and an unknown link takes the verdict of its server |
| **Incident View** | Load up to 2,000 alerts (JSON or CSV export, or pasted) and see which belong together. Alerts are joined by rules, not AI: a shared computer, account, internal address, or suspicious address or file, close enough in time. Every join shows its reason and can be switched off. Each incident gets a timeline, one playbook, and one ticket with searches for all its computers and accounts |
| **Decoder** | Unpacks PowerShell `-EncodedCommand`, Base64, gzip/deflate, UTF-16, hex, URL encoding, string concatenation and escape tricks, up to 6 layers deep. Hidden URLs are triaged too, and 22 attacker behaviours are mapped to ATT&CK, each with a click-to-jump link to the evidence |
| **Email Analyser** | Paste headers or upload a `.eml`: SPF / DKIM / DMARC / compauth with alignment, delivery path and originating IP, look-alike and brand-impersonation checks, Reply-To mismatches, link-text vs real destination, risky attachments (hashed, never opened), domain age via RDAP |
| **"Is this noise?" checks** | Cloud, CDN, VPN and hosting ranges (AWS, Google, Microsoft 365, Cloudflare, Fastly, Oracle, GitHub, DigitalOcean, X4BNet), Tranco top-site ranking, free-hosting platforms and domain age turn "unknown" into "known infrastructure" or "registered 3 days ago". Addresses shared by many websites are never put in a "block" step, and old reports are shown but stop counting (IP addresses after 6 months, links after 1 year, domains after 2 years, file hashes never) |
| **Ticket & exports** | One click builds a ticket (verdicts, behaviour, affected asset, recommended actions, your notes) plus **KQL** (Defender XDR / Sentinel), **SPL** (Splunk CIM), **Sigma**, CSV and a defanged list. Includes "what did this host / user do around the alert" queries, filled in from the alert |
| **Export any result** | Every results page (both modes) has an **Export** button: a clean PDF or a Markdown file, with links and addresses defanged and an option to leave out internal details. Made on your computer, nothing is stored |
| **Response playbooks** | The best-fitting checklist (malware / C2, phishing, malicious script, account compromise, stolen credentials, ransomware, data theft, vulnerability, false positive, or general steps when nothing fits) is chosen from the evidence and filled with the case's host, user and indicators, with decision points and links straight to the matching hunt query. Ticked steps go into the ticket. Playbooks are plain JSON files: add one without touching code |
| **Optional AI assist** | "Draft with Gemini" writes the ticket narrative; "Suggest extra steps" adds case-specific playbook steps, each quoting the evidence it is based on. Both preview exactly what would be sent, mask personal and organisation data first, and flag anything the model says that is not in the evidence |

## Threat Intel mode

| | |
|---|---|
| **Dashboard** | What is new in the sources you follow: latest items, CVEs being discussed, indicators reported by several sources, your own topics. You choose the panels and sources, and drag or resize the panels |
| **Quick Lookup** | IP, domain, URL, hash or CVE → enriched in parallel across VirusTotal, AlienVault OTX, Shodan InternetDB, abuse.ch (ThreatFox / URLhaus / MalwareBazaar), AbuseIPDB, GreyNoise, urlscan.io and local blocklists |
| **Explainable risk score** | 0-100 score where every point is itemised by source and reason, with confidence and "context only" (0-point) factors kept separate from evidence of maliciousness |
| **Platform memory** | Every source that has ever reported an indicator is recorded as a *sighting*: reports, mentions, verdicts and **claimed targets** (victims named by hacktivist channels, deliberately scored 0) |
| **CVE intelligence** | CVSS (NVD), CISA KEV incl. ransomware use, FIRST EPSS, exploit maturity from Metasploit / Exploit-DB / PoC-in-GitHub / Nuclei, plus every collected article that mentions the CVE |
| **Library** | Full-text search (SQLite FTS5) over everything collected, including searching *by indicator*, which also finds defanged forms like `1.2.3[.]4` |
| **Managed collection** | RSS vendor research, GitHub IOC repositories, public Telegram channels and Bluesky accounts/searches, all managed in the UI with tags, health flags and suggestions |
| **Bulk Extract** | Paste a report → every IOC extracted (defang-aware), checked against local blocklists, false positives filtered **with the reason shown** |
| **AI report drafts** | Gemini drafts SOC-triage / CTI templates from the collected telemetry, with rules against fabricating actors or techniques |

---

## What it looks like in practice

**An EDR alert: Word started PowerShell with an encoded command.** Alert Triage decodes two nested layers (an encoded
command, then a compressed Base64 payload inside it) and finds a hidden download URL the alert never showed. It lists 9 ATT&CK behaviours: in-memory
execution, a scheduled task for persistence, a hidden window, and more. The **Malicious script or macro** playbook is
suggested, with "Isolate WKS-HR-011" already filled in. One click gives a ticket plus KQL for "everything this host did
an hour either side of the alert".

**A user reports a "mailbox full" email.** The Email Analyser shows compauth=fail, a display name pretending to be
Microsoft, replies going to a ProtonMail address, and a link whose text says `login.microsoftonline.com` but which
goes to a look-alike domain that doesn't exist in the registry. The Phishing playbook and a KQL query that finds every
other recipient of the campaign are one click away. Free-mail senders are hunted by exact address, not by
"all of protonmail.com".

**A firewall log full of IPs.** Google, Microsoft 365 and Cloudflare addresses are labelled *known infrastructure*
instead of "unknown", a Tor exit node is flagged, and only the one genuinely unknown host is left to enrich.

**A critical CVE hits the news.** The CVE page shows it's in CISA KEV with *known ransomware use*, EPSS in the 99.99th
percentile, 194 public PoC repos and a Nuclei template. It also lists 36 dated, collected articles that tell the story
from patch to mass exploitation to ransomware in four days.

---

## Data sources

All free. Keys are optional; anything without a key is skipped and the rest keeps working.

### On-demand enrichment (Quick Lookup, Enrich in triage)
| Source | Key | Used for |
|---|---|---|
| VirusTotal v3 | free key | engine detections, WHOIS, relationships (4/min, 500/day, enforced) |
| AlienVault OTX | free key | pulses, adversaries, malware families |
| Shodan InternetDB | none | open ports, CPEs, CVEs for IPs |
| abuse.ch ThreatFox / URLhaus / MalwareBazaar | free key | C2, malware URL and sample intelligence |
| AbuseIPDB | free key | abuse reports and confidence |
| GreyNoise Community | free key | internet scanner vs targeted activity |
| urlscan.io | free key | existing scans of URLs/domains |
| RDAP (the registries) | none | domain registration date (look-alike and "brand-new domain" checks), and the owner of an address when WHOIS has no answer |
| NVD · CISA KEV · FIRST EPSS | none | CVE severity, exploitation, likelihood |

### Background collection (runs while the app is open)
| Collector | Default content | Schedule |
|---|---|---|
| **Blocklists** | Feodo Tracker, OpenPhish, Tor exits, Spamhaus DROP, ThreatFox / URLhaus / MalwareBazaar exports | daily |
| **Known-infrastructure ranges** | AWS, Google / Google Cloud, Microsoft 365, Cloudflare, Fastly, Oracle, GitHub, DigitalOcean, X4BNet VPN & datacenter lists (~87k ranges) | daily |
| **Popular sites** | Tranco top-site list (top 100k kept) | weekly |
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
        ┌──────────────────────────────── Flask UI (Jinja) ────────────────────────────────┐
        │ SOC:  Alert Triage · Incident View · Email Analyser · Decoder · Tickets          │
        │ CTI:  Quick Lookup · CVE · Library · Bulk Extract · AI Report · Sources          │
        └──────────────┬───────────────────────────────────────────────┬───────────────────┘
                       │ on demand                                     │ reads
         ┌─────────────▼─────────────┐   ┌──────────────────┐   ┌──────▼──────────────────┐
         │ Connectors (plug-ins)     │   │ SOC engines      │   │ SQLite (WAL) + FTS5     │
         │ VT · OTX · Shodan · abuse │   │ extract · decode │   │ observables · sightings │
         │ AbuseIPDB · GreyNoise ... │──▶│ email · noise    │◀──│ documents · KEV · EPSS  │
         └───────────────────────────┘   │ export · playbook│   │ ranges · popular sites  │
         ┌───────────────────────────┐   └──────────────────┘   └──────▲──────────────────┘
         │ Scheduler (catch-up)      │                                 │ writes
         │ Collectors (plug-ins)     │─────────────────────────────────┘
         │ RSS · GitHub · Telegram · │
         │ Bluesky · feeds · ranges  │
         └───────────────────────────┘
```

- **Plug-in registries:** connectors and collectors register themselves; adding a source is one file. Playbooks are JSON files.
- **Catch-up scheduler:** collectors run one at a time with saved checkpoints, so time the PC was off is caught up on the next start.
- **One data model:** every source writes *observables* and *sightings*, so SOC triage, Quick Lookup, the Library, Bulk Extract and CVE pages all share the same memory.
- **IOC extraction engine:** refangs `hxxp`/`[.]`, claims overlapping spans, validates against the IANA TLD list, and suppresses common false positives (version numbers, AV detection names, COM ProgIDs, CSS selectors, reference domains, empty-file hashes, documentation IPs) with a stated reason.
- **Silence is not "clean":** an indicator only counts as clean when a source vouches for it. If nobody has heard of it, the result is "No detections"; if VirusTotal or most sources did not answer, it is "Incomplete" and can be retried after five minutes.
- **Deterministic first, AI second:** verdicts, decoding, exports and playbooks are rule-based and repeatable. AI is optional, explicit, and checked against the evidence.
- **Offline language detection** (script ranges + stopwords) for multilingual Telegram/Bluesky content.

---

## Security and privacy by design

- **Secrets stay in `.env`.** Every error message passes through a redaction filter, so keys never reach logs or the UI. The Bluesky session token lives in memory only.
- **Pasted alerts and emails are never stored.** Uploaded `.eml` attachments are hashed in memory and never opened or saved.
- **Links are cleaned before a lookup.** E-mail addresses, user names, login tokens and long numbers in a link are left out before it is sent to any source or saved, and the page says so. The full link is only used after you confirm it.
- **Offline mode is enforced, not cosmetic.** The block sits in the network layer that every request passes through, so nothing can leave even if a button were missed. It survives restarts.
- **AI is opt-in and previewed.** Gemini is only called on an explicit click, after a preview of exactly what will be sent, which you can edit. Before sending, the affected host, user, internal IPs and host names, your organisation's domains and e-mail addresses, profile paths, `DOMAIN\user` accounts, link parameters, passwords, keys, phone numbers, names of people and your notes are masked or withheld (strict mode, on by default, also hides file names, ID numbers and other host names). Masking follows fixed rules and can miss something, so read the preview. Anything you edit is masked again on send.
- **AI output is checked.** The app writes the verdict on top of every draft itself, and a sentence such as "benign, close the ticket" gets a warning when it goes against that verdict. Alert text that tries to give the AI orders is pointed out. Every indicator, CVE and ATT&CK ID in a draft is compared with the evidence, and anything new is flagged. Suggested playbook steps must quote the evidence they rely on, and a step that would block something the tool did not flag (such as the user's own sign-in IP) gets a warning.
- **SSRF-safe fetching.** User-supplied feed URLs are fetched with every redirect hop re-checked to resolve only to public addresses, and the address that is really connected to is checked again before anything is sent (against DNS rebinding), plus size caps and timeouts.
- **Suspects are not contacted.** A lookup does not ask the DNS server of a suspect domain, whose owner could see the question. The server address comes from VirusTotal.
- **Safe XML parsing** (no entity resolution, no network access).
- **Quota protection.** VirusTotal and Gemini are only called on an explicit click; cached results (24 h) and `GET` links never spend quota.
- **Local by default.** The server binds to `127.0.0.1` and only answers to `localhost` / `127.0.0.1`.
- **Other websites cannot drive it.** Requests that change something are refused unless they come from the app's own pages, and a content security policy stops pages loading from, or sending to, other sites.
- **Hostile input is expected.** Pastes, uploads and decoded layers have size limits (including against "zip bombs"), malformed input gets a message instead of a crash, and CSV exports cannot run as spreadsheet formulas. Only `.eml` files can be uploaded.
- **Broken downloads do not weaken detection.** A blocklist that suddenly loses over 90% of its entries is rejected and the previous copy stays.
- **Strangers cannot poison a verdict.** A post by a Bluesky account you do not follow only counts as a mention. A publisher with several channels (blog, GitHub, Bluesky) counts as one source.
- **Read-only collection.** Public sources only: no accounts on Telegram, no leaked-data downloads.

> **Note on the free Gemini tier:** Google may use data sent with free API keys to improve its products. Use sample
> data, or a paid key, for real cases. Every rule-based feature works without any AI.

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

**New here?** The first time you open the app it offers a guided tour, and each page explains itself the first time you
visit it. Press **?** at the top of any page to see its tour again.
To follow something new, open **Collection** and pick a blog, GitHub repository, Telegram channel or Bluesky account:
**Show me how** walks you through the form.

### Try SOC mode with the samples
Switch to **SOC** at the top of the left rail, then paste or upload:

| Sample | Shows |
|---|---|
| `samples/triage/1_edr_alert.txt` | known-bad C2 and payload, host/user hunts, Malware / C2 playbook |
| `samples/triage/6_encoded_powershell.txt` | nested decoding, hidden URL, 9 ATT&CK behaviours |
| `samples/triage/7_risky_signin.txt` | impossible travel, MFA fatigue, Tor exit, account-compromise playbook |
| `samples/triage/3_firewall_log.txt` | noise reduction: cloud / CDN ranges vs the one real unknown |
| `samples/triage/5_benign.txt` | a harmless update: nothing bad is found, and no alarm is raised |
| `samples/incident/1_siem_export.json` (or `.csv`) | Incident View: 14 alerts become 2 incidents and 3 single alerts, with the ransomware playbook |
| `samples/email/1_microsoft_phish.eml` | Email Analyser: 7 high-severity red flags |
| `samples/email/3_legit_newsletter.eml` | a legitimate email that passes |

### Free keys worth getting
VirusTotal, AlienVault OTX, abuse.ch (one key for ThreatFox/URLhaus/MalwareBazaar), AbuseIPDB, GreyNoise Community,
urlscan.io, Google AI Studio (Gemini), a GitHub fine-grained token (public repos, read-only), and a Bluesky app password.

---

## Using it

| Page | Use it to |
|---|---|
| **Alert Triage** *(SOC)* | Paste an alert. Read the headline, enrich the unknowns, follow the playbook, then **Build ticket & exports**. |
| **Incident View** *(SOC)* | Upload a SIEM export. Open the top incident, read the timeline and why the alerts were joined, then follow its playbook. |
| **Email Analyser** *(SOC)* | Paste full headers or upload a `.eml`. Read the red flags, check who clicked with the generated query. |
| **Decoder** *(SOC)* | Paste an obfuscated command to see every layer and what it does; send the result to triage. |
| **Dashboard** | Start here in Threat Intel. Drag a panel by its title to move it, or by its bottom-right corner to resize it. Press **Customise** to pick the panels, the sources to follow, topics and period. Uses saved data only, so it works offline. |
| **Quick Lookup** | Triage one indicator. Read *Why this score*, then the Sightings tab. The start screen lists your last 24 hours of lookups. Press `/` to jump to the search box. |
| **AI Report** | Turn a looked-up indicator into a SOC-triage or CTI draft. Always review before sending. |
| **Bulk Extract** | Paste a report or alert; export the clean IOC list (Copy / CSV). Pasted text is not stored. |
| **Library** | Search collected intel: words, `"exact phrase"`, `OR` / `NOT`, or paste an indicator. Click a title to preview. |
| **Sources** | Add feeds (a homepage is enough), GitHub repos, Telegram channels, Bluesky accounts/searches. Tag per case; pause when done. |
| **Collection** | See collector health, run jobs now, set retention. |

Long result pages have a sticky **Jump to** bar, and every section can be collapsed.

---

## Project structure

```
app.py                  Flask routes and page assembly
cti/
  config.py             settings, rate limits (keys come from .env)
  net.py                rate-limited HTTP, SSRF-safe fetching, secret redaction
  linkprivacy.py        leaves personal parts out of links before a lookup
  webguard.py           cross-site, host-name and size checks for every page; cleans posted JSON
  connectivity.py       online / offline switch, connection-trouble check, missing-key hints
  db.py                 SQLite schema, observables & sightings
  extract.py            IOC extraction + false-positive filtering
  scoring.py            explainable risk score
  ages.py               how long a report counts
  redirects.py          the address behind google.com/url, Safe Links, URL Defense
  blocking.py           which addresses can be blocked without cutting off normal websites
  publishers.py         who is behind a source, so that one publisher counts once
  correlation.py        cross-source agreement
  enrichment.py         parallel connector fan-out
  connectors/           VirusTotal, OTX, Shodan, abuse.ch, AbuseIPDB, GreyNoise, urlscan, local feeds
  collectors/           RSS, GitHub, Telegram, Bluesky, blocklists, exploit datasets, IP ranges, Tranco, system jobs
  rss.py github.py telegram.py bluesky.py    source managers
  feeds.py exploits.py vulns.py cve_intel.py  blocklists, exploit data, KEV/EPSS, CVE pages
  library.py            full-text + indicator search
  lang.py               offline language detection
  ai_report.py          Gemini report templates and guardrails
  triage.py             SOC alert triage: verdicts, reasons, noise handling
  alertread.py          what an alert reports: its severity and the attack it describes
  alertfile.py          reads many alerts from JSON, CSV or pasted text
  incident.py           joins alerts into incidents, with the reason for each join
  decoder.py            layered de-obfuscation + ATT&CK behaviour mapping
  emailcheck.py         email header / authentication / link / attachment analysis
  noise.py lookalike.py known-infrastructure ranges, popular sites, domain age, look-alike detection
  export.py             ticket, KQL / SPL / Sigma / CSV, affected host & user hunts
  pagereport.py         the Export button: cleans a result page and writes the Markdown / PDF content
  playbooks.py          playbook selection and filling
  soc_draft.py          optional Gemini draft / suggestions: preview, grounding checks
  masking.py            finds passwords, keys, names and computer names before a text goes to Gemini
  draftcheck.py         warns when a draft contradicts the verdict
playbooks/              response playbooks as JSON (one file per incident type)
samples/                safe sample alerts and emails to try SOC mode
tests/                  automatic checks: python -m unittest (no internet, no keys, own empty database)
templates/  static/     UI (charcoal design system, left rail, omni-search, inspector drawer)
```

---

## Roadmap

- [x] Multi-source enrichment with explainable scoring
- [x] Collection framework: blocklists, exploit datasets, RSS, GitHub, Telegram, Bluesky
- [x] Library, CVE intelligence, Bulk Extract, AI drafts
- [x] **SOC mode:** alert triage, decoder, email analyser, noise checks
- [x] **Incident View:** many alerts at once, joined by explainable rules
- [x] **Exports:** ticket, KQL, SPL, Sigma, CSV, defanged lists, and any result page as PDF or Markdown
- [x] **Response playbooks** with optional, evidence-checked AI suggestions
- [x] **Online / offline switch** with data-age and missing-key hints
- [x] **Guided tours** for first-time users, on every main page
- [x] **Automatic tests** for verdicts, privacy, alert reading and incident grouping
- [ ] **Product exposure check:** vendor + product + version → affecting CVEs ranked by KEV / exploit / EPSS
- [ ] **MITRE ATT&CK tagging** of collected reports
- [ ] **Pivot graph, watchlists, case workspace**
- [ ] **Ransomware victim tracking** by sector and country
- [ ] **Exports:** STIX 2.1, MISP

---

## Disclaimer

For defensive research and education. Indicators shown come from third-party sources and may be wrong or outdated:
verify before blocking. Never visit indicator URLs or run public proof-of-concept code outside an isolated lab.
Respect each source's terms of use. The sample alerts and emails are fictional and safe to open.
