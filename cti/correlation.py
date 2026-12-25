"""Cross-source verdict correlation (VirusTotal x OTX x Shodan)."""
import re


def correlate_intelligence(vt: dict, otx: dict, shodan: dict) -> dict:
    if not vt.get("available", True):  # pre-refactor cached reports lack the flag and always had VT
        otx_ok = otx.get("available")
        otx_flagged = otx_ok and otx.get("verdict") in ("MALICIOUS", "SUSPICIOUS")
        if otx_ok:
            n = otx.get("pulse_count", 0)
            detail = "AlienVault OTX lists it as known benign." if otx.get("whitelisted") else \
                f"AlienVault OTX has {n} threat pulse(s) that mention it." if n else "AlienVault OTX has nothing on it either."
        else:
            detail = "AlienVault OTX is also unavailable."
        if vt.get("not_found") or "not found in" in str(vt.get("error")):
            return {
                "status": "VirusTotal has never seen it", "badge_class": "SUSPICIOUS" if otx_flagged else "UNKNOWN",
                "summary": f"{detail} New addresses and files look like this, harmless or not.",
                "shared_tags": [], "geo_match": None,
            }
        return {
            "status": "No answer from VirusTotal",
            "badge_class": "SUSPICIOUS" if otx_flagged else "UNKNOWN",
            "summary": f"VirusTotal unavailable ({vt.get('error')}). {detail} See the Feeds tab for what other sources said.",
            "shared_tags": [],
            "geo_match": None,
        }

    if not otx.get("available"):
        return {
            "status": "Only VirusTotal answered",
            "badge_class": vt.get("verdict", "UNKNOWN"),
            "summary": f"AlienVault OTX unavailable ({otx.get('error')}). Showing VirusTotal data only.",
            "shared_tags": [],
            "geo_match": None,
        }

    vt_flagged = vt["verdict"] in ("MALICIOUS", "SUSPICIOUS")
    otx_flagged = otx["verdict"] in ("MALICIOUS", "SUSPICIOUS")

    if vt_flagged and otx_flagged:
        status = "Both flag it"
        badge_class = "MALICIOUS"
        summary = (
            f"{vt['malicious']} of {vt['total_engines']} VirusTotal engines call it malicious, and "
            f"AlienVault OTX has {otx['pulse_count']} threat pulse(s) that mention it."
        )
    elif not vt_flagged and not otx_flagged:
        status = "Neither flags it"
        badge_class = "CLEAN" if otx.get("whitelisted") else "UNKNOWN"
        if otx.get("whitelisted") and otx["pulse_count"] > 0:
            summary = (
                f"No VirusTotal engine flags it, and AlienVault OTX lists it as known benign "
                f"(so its {otx['pulse_count']} pulses are not counted)."
            )
        else:
            summary = "VirusTotal has 0 detections and AlienVault OTX has 0 pulses. That is not proof it is safe."
    elif vt_flagged and not otx_flagged:
        status = "Only VirusTotal flags it"
        badge_class = "SUSPICIOUS"
        summary = (
            f"{vt['malicious'] or vt.get('suspicious', 0)} VirusTotal engine(s) flag it, but AlienVault OTX "
            + ("lists it as known benign." if otx.get("whitelisted") else "has no threat reports about it.")
            + (" So few engines are often a false alarm." if vt["malicious"] < 3 else " It may be too new for OTX.")
        )
    else:
        status = "Only OTX flags it"
        badge_class = "SUSPICIOUS"
        summary = (
            f"No VirusTotal engine flags it, but AlienVault OTX has {otx['pulse_count']} threat pulse(s) that mention it. "
            "Anyone can publish a pulse, and some list harmless shared addresses, so read them first."
        )

    if shodan.get("available"):
        ports = shodan.get("ports", [])
        vulns = shodan.get("vulns", [])
        if vulns:
            summary += f" Shodan sees {len(ports)} open port(s) and {len(vulns)} possible CVE(s) on {shodan['target_ip']}."
        elif ports:
            summary += f" Shodan sees {len(ports)} open port(s) on {shodan['target_ip']}."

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
