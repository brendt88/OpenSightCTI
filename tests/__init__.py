"""python -m unittest

Runs without internet, without API keys and with an empty throw-away database: your own data and quota are never touched.
"""
import atexit
import os
import shutil
import socket
import sys
import tempfile
import warnings

# Set before the app is imported: values that exist already are not replaced by the ones in .env
for name in ("VT_API_KEY", "OTX_API_KEY", "GEMINI_API_KEY", "ABUSECH_AUTH_KEY", "GREYNOISE_API_KEY", "ABUSEIPDB_API_KEY", "URLSCAN_API_KEY",
             "TELEGRAM_API_ID", "TELEGRAM_API_HASH", "BLUESKY_HANDLE", "BLUESKY_APP_PASSWORD", "GITHUB_TOKEN"):
    os.environ[name] = "test-only"
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Python would print a line for every database connection that it closes by itself
_show = warnings.showwarning
warnings.showwarning = lambda message, category, *rest, **kw: None if issubclass(category, ResourceWarning) else _show(message, category, *rest, **kw)

# "python -m unittest" looks into every folder first, so parts of the app are loaded by now, with the real database and
# keys. Forget them: everything below is loaded again with the settings of the tests.
for name in [n for n in sys.modules if n == "app" or n.split(".")[0] == "cti"]:
    del sys.modules[name]

FOLDER = tempfile.mkdtemp(prefix="opensight-test-")
atexit.register(shutil.rmtree, FOLDER, ignore_errors=True)

import requests  # noqa: E402
from cti import config  # noqa: E402

config.DB_PATH = os.path.join(FOLDER, "test.db")
config.RATE_LIMITS = {name: (0, None) for name in config.RATE_LIMITS}

SENT = []           # every request the app tried to make


def no_internet(*args, **kwargs):
    SENT.append(repr((args[1:] if args and not isinstance(args[0], str) else args, {k: v for k, v in kwargs.items() if k != "headers"})))
    raise requests.ConnectionError("no internet in the tests")


def no_dns(*args, **kwargs):
    raise socket.gaierror("no internet in the tests")


requests.request = requests.sessions.Session.request = no_internet
socket.getaddrinfo = socket.gethostbyname = no_dns

from cti import scheduler  # noqa: E402

scheduler.trigger = lambda name=None: None
scheduler.wake = lambda: None

import app as _app  # noqa: E402
from cti import db as _db  # noqa: E402
from cti.collectors import store as _store  # noqa: E402

if any(not m.DB_PATH.startswith(FOLDER) for m in (config, _db, _store)) or config.VT_API_KEY != "test-only":
    raise SystemExit("Stopped: the tests would have used your real database or keys.")

_app.limiter.enabled = False
client = _app.app.test_client()


def post(url, **data):
    return client.post(url, data=data, headers={"Origin": "http://localhost"}).get_data(as_text=True)
