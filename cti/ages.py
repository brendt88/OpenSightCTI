"""How long a report about an indicator counts.

An IP address changes hands within months, so a report from 2019 says little about who uses it today. A link or a domain
keeps its owner longer, and the hash of a file never changes its meaning. Old reports are still shown, with their year,
but they do not make an indicator suspicious by themselves.
"""
from datetime import date

LIMIT_DAYS = {"ip": 180, "url": 365, "domain": 730}
WHY = {"ip": "IP addresses change owners", "url": "pages are taken down or cleaned", "domain": "domains expire and change owners"}


def days(when) -> int | None:
    """How many days ago "2019-05-01" was. None when it is no date."""
    try:
        return (date.today() - date.fromisoformat(str(when)[:10])).days
    except ValueError:
        return None


def too_old(ioc_type: str, when) -> bool:
    limit, n = LIMIT_DAYS.get(ioc_type), days(when)
    return bool(limit and n is not None and n > limit)
