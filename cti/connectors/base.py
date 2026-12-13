"""Connector plug-in interface + registry.

To add a new enrichment source, create a module in cti/connectors/, subclass Connector,
decorate it with @register, and import it in cti/connectors/__init__.py.
"""
from typing import Dict, List, Optional

from ..models import Sighting, Relationship

REGISTRY: Dict[str, "Connector"] = {}


class Connector:
    name = "base"                 # stable id, used as the `source` in sightings
    label = "Base"                # display name
    supported_types = frozenset()  # subset of {"ip", "domain", "url", "hash"}

    def is_configured(self) -> bool:
        """False if a required API key is missing (connector is then skipped)."""
        return True

    def supports(self, ioc_type: str) -> bool:
        return ioc_type in self.supported_types

    def lookup(self, ioc_type: str, value: str) -> dict:
        """Query the source. Must return a dict containing "available": bool."""
        raise NotImplementedError

    def verdict(self, result: dict) -> Optional[str]:
        """MALICIOUS / SUSPICIOUS / CLEAN, or None if this source doesn't give verdicts."""
        return None

    def summarize(self, result: dict) -> List[dict]:
        """Display rows for the Threat Feeds tab: {"label", "value", "level"?, "href"?}.
        level: danger | warn | ok | info | muted. href: only links to the provider's own site."""
        return []

    def sightings(self, ioc_type: str, value: str, result: dict) -> List[Sighting]:
        return []

    def relationships(self, ioc_type: str, value: str, result: dict) -> List[Relationship]:
        return []


def register(cls):
    REGISTRY[cls.name] = cls()
    return cls


def get_connector(name: str) -> Optional[Connector]:
    return REGISTRY.get(name)
