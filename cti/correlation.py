"""Cross-source verdict correlation (VirusTotal x OTX x Shodan)."""
import re


def correlate_intelligence(vt: dict, otx: dict, shodan: dict) -> dict:
    if not vt.get("available", True):  # pre-refactor cached reports lack the flag and always had VT
        otx_ok = otx.get("available")
        otx_flagged = otx_ok and otx.get("verdict") in ("MALICIOUS", "SUSPICIOUS")
        if otx_ok:
            detail = f"AlienVault OTX verdict: {otx.get('verdict')} ({otx.get('pulse_count', 0)} pulse(s))."
        else:
            detail = "AlienVault OTX is also unavailable."
        return {
            "status": "PARTIAL (VT UNAVAILABLE)",
            "badge_class": "SUSPICIOUS" if otx_flagged else "UNKNOWN",
            "summary": f"VirusTotal unavailable ({vt.get('error')}). {detail} Check the Threat Feeds tab for corroboration.",
            "shared_tags": [],
            "geo_match": None,
        }

    if not otx.get("available"):
        return {
            "status": "SINGLE SOURCE",
            "badge_class": "SUSPICIOUS",
            "summary": f"AlienVault OTX unavailable ({otx.get('error')}). Showing VirusTotal data only.",
            "shared_tags": [],
            "geo_match": None,
        }

    vt_flagged = vt["verdict"] in ("MALICIOUS", "SUSPICIOUS")
    otx_flagged = otx["verdict"] in ("MALICIOUS", "SUSPICIOUS")

    if vt_flagged and otx_flagged:
        status = "HIGH CONSENSUS (THREAT)"
        badge_class = "MALICIOUS"
        summary = (
            f"Both platforms corroborate malicious activity: VirusTotal flagged {vt['malicious']}/{vt['total_engines']} "
            f"engines and AlienVault OTX links this indicator to {otx['pulse_count']} threat pulse(s)."
        )
    elif not vt_flagged and not otx_flagged:
        status = "CONSENSUS CLEAN"
        badge_class = "CLEAN"
        if otx.get("whitelisted") and otx["pulse_count"] > 0:
            summary = (
                f"Both platforms assess this indicator as benign. VirusTotal reports 0 detections, and "
                f"AlienVault OTX flags it as whitelisted infrastructure (suppressing {otx['pulse_count']} collateral pulses)."
            )
        else:
            summary = "Both VirusTotal (0 detections) and AlienVault OTX (0 pulses) report no known malicious activity."
    elif vt_flagged and not otx_flagged:
        status = "DIVERGENT (VT ONLY)"
        badge_class = "SUSPICIOUS"
        summary = (
            f"VirusTotal flagged {vt['malicious']} engine(s), but AlienVault OTX has 0 active threat signals. "
            "Likely newly detected malware or isolated telemetry not yet published to OTX."
        )
    else:
        status = "DIVERGENT (OTX PULSES ONLY)"
        badge_class = "SUSPICIOUS"
        summary = (
            f"VirusTotal shows 0 AV detections, but AlienVault OTX references this indicator in "
            f"{otx['pulse_count']} threat pulse(s). Common for staging/C2 infrastructure not yet hosting binaries."
        )

    if shodan.get("available"):
        ports = shodan.get("ports", [])
        vulns = shodan.get("vulns", [])
        if vulns:
            summary += f" Shodan InternetDB also detects {len(ports)} open port(s) and {len(vulns)} known CVE(s) on {shodan['target_ip']}."
        elif ports:
            summary += f" Shodan InternetDB confirms {len(ports)} open port(s) exposed on {shodan['target_ip']}."

    vt_tokens = set(vt.get("tags", []))
    for v in vt.get("flagging_vendors", []):
        if v.get("result"):
            vt_tokens.update(re.findall(r"[a-z0-9_-]{3,}", v["result"].lower()))

    otx_tokens = set(otx.get("tags", [])) | {m.lower() for m in otx.get("malware_families", [])}
    for sig in otx.get("av_detections", []) + otx.get("yara_detections", []):
        otx_tokens.update(re.findall(r"[a-z0-9_-]{3,}", sig.lower()))

    shared_tags = sorted(vt_tokens.intersection(otx_tokens))[:8]

    vt_cc = str(vt.get("country", "N/A")).upper()
    otx_cc = str(otx.get("country", "N/A")).upper()
    geo_match = (vt_cc == otx_cc) if (len(vt_cc) == 2 and len(otx_cc) == 2) else None

    return {
        "status": status,
        "badge_class": badge_class,
        "summary": summary,
        "shared_tags": shared_tags,
        "geo_match": geo_match,
    }
