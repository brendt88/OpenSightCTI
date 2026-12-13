"""Normalized intelligence records that every connector/collector emits.

Whatever the source (VirusTotal, a Telegram post, an RSS article), it is reduced to:
  - Sighting:     "source X said something about observable Y (at time T)"
  - Relationship: "observable A <rel_type> observable B, according to source X"
These are stored in the observables / sightings / relationships tables (see cti/db.py).
"""
from dataclasses import dataclass
from typing import Optional

# Sighting.kind values
ASSESSMENT = "assessment"  # a source's verdict/snapshot (VT detections, OTX verdict, Shodan exposure)
REPORT = "report"          # observable appears in a published report (OTX pulse, vendor blog)
MENTION = "mention"        # observable mentioned in a social/chat post (Telegram, Bluesky...)
CLAIMED_TARGET = "claimed_target"  # named as a VICTIM by a hacktivist/extortion channel: says nothing bad about it


@dataclass
class Sighting:
    source: str
    kind: str
    verdict: Optional[str] = None        # MALICIOUS / SUSPICIOUS / CLEAN / None (not a verdict)
    context: str = ""                    # short human-readable summary
    source_ref: str = ""                 # unique ref within the source (pulse id, message URL...); "" = one rolling row
    observed_at: Optional[str] = None    # ISO date the *source* saw it, if known
    # Which observable this sighting is about. None -> the indicator being looked up.
    ioc_type: Optional[str] = None
    ioc_value: Optional[str] = None


@dataclass
class Relationship:
    src_type: str
    src_value: str
    rel_type: str          # resolves_to, served_from, hosted_on, has_hostname, ...
    dst_type: str
    dst_value: str
    source: str
