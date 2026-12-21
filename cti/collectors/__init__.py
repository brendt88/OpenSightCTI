from .base import Collector, CollectorContext, REGISTRY, register  # noqa: F401
from . import builtin, feeds, noise, rss, exploits, github, telegram, bluesky  # noqa: F401  (importing registers the collectors)
