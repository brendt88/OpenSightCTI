from .base import Connector, REGISTRY, register, get_connector
from . import virustotal, otx, shodan  # noqa: F401  (importing registers the connectors)
from . import abusech, abuseipdb, greynoise, urlscan, localfeeds  # noqa: F401

# Connectors with bespoke orchestration in cti/enrichment.py; everything else runs generically.
CORE_CONNECTORS = ("virustotal", "otx", "shodan")


def extra_connectors(ioc_type: str):
    """Registered, configured, non-core connectors that support this indicator type."""
    return [
        c for name, c in REGISTRY.items()
        if name not in CORE_CONNECTORS and c.is_configured() and c.supports(ioc_type)
    ]
