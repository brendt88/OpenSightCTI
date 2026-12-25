"""Explainable multi-source risk scoring.

Every point added or removed is recorded as a factor with its source and reason, so an analyst
can see exactly why an indicator scored what it did (and disagree with it).

Design notes:
  - The score measures evidence of MALICIOUSNESS, not exposure. A host with KEV CVEs is
    vulnerable, not necessarily hostile, so exposure is listed as 0-point context.
  - Benign-infrastructure signals (OTX whitelist, GreyNoise RIOT, AbuseIPDB whitelist)
    subtract points, so popular infrastructure isn't condemned by collateral reports.
  - Curated datasets (abuse.ch) weigh more than raw AV engine counts, which are noisy
    at low numbers.
  - CLEAN needs a source that vouches for the indicator. "Nobody has heard of it" is what brand-new attacker
    infrastructure looks like, so that is UNKNOWN / "No detections", and a lookup that VirusTotal or most
    other sources did not answer is UNKNOWN / "Incomplete".
  - Score is computed at render time from the stored report, so tuning weights
    applies retroactively to cached lookups.
"""
from datetime import datetime, timezone

from . import ages
from .publishers import publisher

HIGH_THRESHOLD = 60
MEDIUM_THRESHOLD = 25
STRONG_BENIGN = -20          # a factor this negative counts as real benign evidence
LEVEL_LABELS = {"MALICIOUS": "HIGH RISK", "SUSPICIOUS": "MEDIUM RISK", "CLEAN": "LOW RISK", "UNKNOWN": "UNKNOWN"}


def _days_since(date_str):
    try:
        d = datetime.strptime(str(date_str)[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - d).days
    except (ValueError, TypeError):
        return None


def coverage(report: dict) -> dict:
    """How many live sources answered ("no record" is an answer; no key, not applicable and offline do not count)."""
    live = [s for s in report.get("source_status") or [] if s.get("name") != "blocklists"]
    answered = [s for s in live if s.get("state") in ("ok", "no_data") or "not found in" in (s.get("detail") or "")]
    failed = [s for s in live if s.get("state") in ("limited", "error") and s not in answered
              and not (s.get("detail") or "").startswith(("Could not resolve", "VirusTotal knows no server"))]   # no address to look up: nothing failed
    asked = len(answered) + len(failed)
    partial = any(s.get("name") == "virustotal" for s in failed) or (asked > 0 and len(failed) * 2 > asked)
    return {"answered": len(answered), "asked": asked, "failed": [s.get("label") or s.get("name") for s in failed],
            "partial": bool(failed) and partial}


def compute_risk_score(report: dict) -> dict:
    vt = report.get("vt") or {}
    otx = report.get("otx") or {}
    shodan = report.get("shodan") or {}
    feeds = report.get("sources") or {}
    factors, considered = [], []

    def add(points, source, reason, old=False):
        factors.append({"points": points, "source": source, "reason": reason, "old": old})

    kind = str(report.get("ioc_type", "")).split(" ")[0].lower()

    def aged(dates):
        """The year of the newest date, when even that one is too long ago to count. "" when recent or not dated."""
        dates = [str(d) for d in dates if d]
        return max(dates)[:4] if dates and ages.too_old(kind, max(dates)) else ""

    # --- VirusTotal ---
    if vt and vt.get("available", True):
        considered.append("VirusTotal")
        m, s, n = vt.get("malicious", 0), vt.get("suspicious", 0), vt.get("total_engines", 0)
        if m >= 30:     # dozens of engines do not all make the same mistake
            add(60, "VirusTotal", f"{m}/{n} AV engines detect it as malicious")
        elif m >= 20:
            add(45, "VirusTotal", f"{m}/{n} AV engines detect it as malicious")
        elif m >= 10:
            add(35, "VirusTotal", f"{m}/{n} AV engines detect it as malicious")
        elif m >= 3:
            add(25, "VirusTotal", f"{m}/{n} AV engines detect it as malicious")
        elif m >= 1:
            add(10, "VirusTotal", f"{m}/{n} AV engine(s) flag it (low counts are often false positives)")
        elif s:
            add(5, "VirusTotal", f"{s} AV engine(s) mark it suspicious")
        elif n:
            add(-5, "VirusTotal", f"0/{n} AV engines detect it")

    # --- AlienVault OTX ---
    if otx.get("available"):
        considered.append("AlienVault OTX")
        if otx.get("whitelisted") and str(report.get("ioc_type", "")).upper() == "URL":
            # The website is trusted, not this page: short links and file shares live on trusted sites
            add(-10, "AlienVault OTX", "The website is on a list of known sites, which says little about this exact link")
        elif otx.get("whitelisted"):
            add(-40, "AlienVault OTX", "Whitelisted as known benign infrastructure (collateral pulses ignored)")
        else:
            pulses = otx.get("pulse_count", 0)
            year = aged(p.get("created") for p in otx.get("pulses") or [])
            if pulses and year:
                add(3, "AlienVault OTX", f"Referenced in {pulses} community threat pulse(s), but the newest is from {year}: {ages.WHY[kind]}", old=True)
            elif pulses >= 3:
                add(15, "AlienVault OTX", f"Referenced in {pulses} community threat pulses")
            elif pulses:
                add(8, "AlienVault OTX", f"Referenced in {pulses} community threat pulse(s)")
            fs = otx.get("file_score")
            if fs is not None and fs >= 7:
                add(20, "AlienVault OTX", f"Sandbox file score {fs}/10")
            elif fs is not None and fs >= 4:
                add(10, "AlienVault OTX", f"Sandbox file score {fs}/10")
            if otx.get("adversaries"):
                add(5, "AlienVault OTX", "Pulses attribute it to " + ", ".join(otx["adversaries"][:3]))

    # --- ThreatFox ---
    tf = feeds.get("threatfox") or {}
    if tf.get("available"):
        considered.append("ThreatFox")
        if tf.get("found"):
            family = ", ".join(tf.get("malware", [])[:3]) or "unattributed malware"
            is_c2 = any("command" in (t or "").lower() or "c&c" in (t or "").lower() for t in tf.get("threat_types", []))
            year = aged(d for i in tf.get("iocs") or [] for d in (i.get("last_seen") or i.get("first_seen"),))
            if year:
                add(10, "ThreatFox", f"Was listed as a malware indicator ({family}), last seen in {year}: {ages.WHY[kind]}", old=True)
            elif is_c2:
                add(40, "ThreatFox", f"Listed as a command-and-control server ({family})")
            else:
                add(35, "ThreatFox", f"Listed as a malware indicator ({family})")

    # --- URLhaus ---
    uh = feeds.get("urlhaus") or {}
    if uh.get("available"):
        considered.append("URLhaus")
        if uh.get("found"):
            mode = uh.get("mode")
            if mode == "url":
                if uh.get("url_status") == "online":
                    add(30, "URLhaus", "Active malware distribution URL (online)")
                else:
                    add(20, "URLhaus", "Known malware distribution URL (currently offline)")
            elif mode == "host":
                if uh.get("online_count"):
                    add(30, "URLhaus", f"Hosts {uh['online_count']} live malware URL(s)")
                else:
                    add(15, "URLhaus", f"Hosted {uh.get('url_count', 0)} malware URL(s) historically (now offline)")
            elif mode == "payload":
                add(30, "URLhaus", f"Payload distributed via {uh.get('url_count', 0)} malware URL(s)")

    # --- MalwareBazaar ---
    mb = feeds.get("malwarebazaar") or {}
    if mb.get("available"):
        considered.append("MalwareBazaar")
        if mb.get("found"):
            add(45, "MalwareBazaar", f"Known malware sample ({mb.get('signature') or 'unclassified'})")

    # --- Local blocklist feeds (bulk downloads) ---
    lf = feeds.get("blocklists") or {}
    if lf.get("available") and lf.get("found"):
        considered.append("Blocklists (local)")
        scored_feeds = set()
        for m in lf.get("matches", []):
            if not m.get("is_evidence"):
                add(0, m["label"], f"{m['detail']}: hosting a listed URL is context, not proof the host is malicious")
                continue
            live = m.get("live_connector")
            if live and (feeds.get(live) or {}).get("available"):
                continue  # the live API connector already scored this same evidence
            if m["feed"] in scored_feeds:
                continue
            scored_feeds.add(m["feed"])
            reason = m["what"] + (f" ({m['malware']})" if m.get("malware") else "") + (f", {m['detail']}" if m.get("detail") else "")
            add(m["points"], m["label"], reason[0].upper() + reason[1:])

    # --- AbuseIPDB ---
    ab = feeds.get("abuseipdb") or {}
    if ab.get("available"):
        considered.append("AbuseIPDB")
        score = ab.get("score") or 0
        if ab.get("whitelisted"):
            add(-25, "AbuseIPDB", "Whitelisted as known benign")
        elif score >= 75:
            add(25, "AbuseIPDB", f"Abuse confidence {score}% ({ab.get('total_reports', 0)} reports)")
        elif score >= 25:
            add(12, "AbuseIPDB", f"Abuse confidence {score}% ({ab.get('total_reports', 0)} reports)")
        elif ab.get("total_reports"):
            add(3, "AbuseIPDB", f"{ab['total_reports']} abuse report(s), low confidence ({score}%)")
        if ab.get("is_tor"):
            add(0, "AbuseIPDB", "Tor exit node: traffic may come from many anonymous users, not one actor")

    # --- GreyNoise ---
    gn = feeds.get("greynoise") or {}
    if gn.get("available"):
        considered.append("GreyNoise")
        if gn.get("riot"):
            add(-35, "GreyNoise", f"Known benign business service ({gn.get('name') or 'unnamed'})")
        elif gn.get("classification") == "benign":
            add(-20, "GreyNoise", f"Benign scanner ({gn.get('name') or 'unnamed'})")
        elif gn.get("classification") == "malicious":
            add(8, "GreyNoise", "Opportunistic mass scanner classified malicious (untargeted activity)")
        elif gn.get("noise"):
            add(3, "GreyNoise", "Observed mass-scanning the internet")

    # --- urlscan (context only) ---
    us = feeds.get("urlscan") or {}
    if us.get("available"):
        considered.append("urlscan.io")

    # --- Domain age (newly registered domains are a classic phishing/malware signal) ---
    if str(report.get("ioc_type", "")).upper() == "DOMAIN":
        age = _days_since(vt.get("creation_date"))
        if age is not None and 0 <= age <= 7:
            add(15, "WHOIS", f"Domain registered {age} day(s) ago")
        elif age is not None and age <= 30:
            add(10, "WHOIS", f"Domain registered {age} days ago")

    # --- Exposure (context, deliberately not scored) ---
    if shodan.get("available"):
        considered.append("Shodan InternetDB")
        vi = shodan.get("vuln_intel") or {}
        if vi.get("kev_count"):
            note = f"Host exposes {vi['kev_count']} CVE(s) in CISA KEV"
            if vi.get("ransomware_count"):
                note += f" ({vi['ransomware_count']} used by ransomware)"
            add(0, "Shodan + CISA KEV", note + ". This is exposure, not evidence of maliciousness, and is inferred from service banners")
        if vi.get("weaponized_count"):
            add(0, "Exploit intelligence", f"{vi['weaponized_count']} exposed CVE(s) have a Metasploit module, so exploitation "
                "needs no skill. Exposure context only, not evidence that this host is malicious")

    # --- Corroboration bonus ---
    # Counted by who is behind a source: ThreatFox and URLhaus are both abuse.ch, so they are one voice. The registration
    # date is a fact, not somebody's judgement. And when the only VirusTotal engines that flag it are sources that are
    # counted already (URLhaus, OpenPhish...), VirusTotal just repeats them.
    positive = {publisher(f["source"]) for f in factors if f["points"] > 0 and f["source"] != "WHOIS" and not f["old"]}
    engines = {publisher(v.get("engine") or "") for v in vt.get("flagging_vendors") or []}
    if engines and engines <= positive - {"virustotal"}:
        positive.discard("virustotal")
    benign = {publisher(f["source"]) for f in factors if f["points"] <= STRONG_BENIGN}
    if len(positive) >= 3:
        add(10, "Correlation", f"{len(positive)} independent sources agree")

    raw = sum(f["points"] for f in factors)
    score = max(0, min(100, raw))

    cover = coverage(report)
    label = None
    if not considered:
        level = "UNKNOWN"
    elif score >= HIGH_THRESHOLD:
        level = "MALICIOUS"
    elif score >= MEDIUM_THRESHOLD:
        level = "SUSPICIOUS"
    elif benign and not report.get("offline"):
        level = "CLEAN"
    else:
        level = "UNKNOWN"
        if not report.get("offline"):
            label = "INCOMPLETE" if cover["partial"] else "WEAK EVIDENCE" if positive else "NO DETECTIONS"
    if level == "UNKNOWN" and not considered and cover["partial"]:
        label = "INCOMPLETE"

    note = None
    if positive and benign:
        confidence, note = "Low", "conflicting evidence: some sources flag it, others vouch for it"
    elif level == "MALICIOUS":
        confidence = "High" if len(positive) >= 3 else \
            ("Moderate" if len(positive) >= 2 or (vt.get("malicious") or 0) >= 30 else "Low")
    elif level == "SUSPICIOUS":
        confidence = "Moderate" if len(positive) >= 2 else "Low"
    elif level == "CLEAN":
        confidence = "High" if len(benign) >= 2 else ("Moderate" if len(considered) >= 4 else "Low")
    elif label == "INCOMPLETE":
        confidence, note = "Low", f"only {cover['answered']} of {cover['asked']} sources answered, so look it up again later"
    elif label == "WEAK EVIDENCE":
        confidence, note = "Low", "a few weak signs, not enough to call it suspicious"
    elif label == "NO DETECTIONS":
        confidence, note = "Low", "no source reports anything bad, and none vouches for it. New attacker addresses look like this too"
    else:
        confidence, note = "Low", "no sources returned data"

    factors.sort(key=lambda f: (f["points"] == 0, -abs(f["points"])))
    return {
        "score": score,
        "raw": raw,
        "level": level,
        "label": label or LEVEL_LABELS[level],
        "coverage": cover,
        "confidence": confidence,
        "confidence_note": note,
        "factors": factors,
        "sources_considered": considered,
        "thresholds": {"high": HIGH_THRESHOLD, "medium": MEDIUM_THRESHOLD},
    }
