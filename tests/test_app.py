"""Rules that were easy to break while building the app."""
import csv
import io
import json
import unittest
from pathlib import Path

from tests import client, post
from cti import alertfile, incident, scoring
from cti.linkprivacy import clean
from cti.publishers import publisher

SAMPLES = Path(__file__).parent.parent / "samples" / "incident"


def groups(alerts):
    return [g["count"] for g in incident.group(incident.prepare(alertfile.read(json.dumps(alerts))["alerts"]))["all"]]


class Links(unittest.TestCase):
    def test_personal_parts_are_left_out(self):
        for link, safe in {
            "https://x.top/a?id=5&email=j%40acme.com&f=x.exe": "https://x.top/a?id=5&f=x.exe",
            "https://x.top/#jane@acme.com": "https://x.top/",
            "https://x.top/v/amFuZUBhY21lLmNvbQ==": "https://x.top/v/",             # the address as Base64
            "https://bob:pw@x.top/a": "https://x.top/a",
            "https://x.top/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0": "https://x.top/reset/",
            "https://g.com/url?q=https%3A%2F%2Fevil.top%2Fa%3Femail%3Dj%40a.com": "https://g.com/url?q=https%3A%2F%2Fevil.top%2Fa",
        }.items():
            self.assertEqual(clean(link)[0], safe)
            self.assertTrue(clean(link)[1])

    def test_ordinary_links_do_not_change(self):
        for link in ("https://x.top/a?id=5", "http://1.2.3.4/bins/arm7?v=2", "https://unpkg.com/pkg@1.2.3/x.js", "https://medium.com/@user/post",
                     "https://x.top/files/9f8e7d6c5b4a39281706f5e4d3c2b1a0.exe", "https://g.com/url?q=https://evil.top/a"):
            self.assertEqual(clean(link), (link, []))


class Sources(unittest.TestCase):
    def test_one_publisher_is_one_source(self):
        for a, b in (("github:Cisco-Talos/IOCs", "bluesky:talosintelligence.com"), ("threatfox", "feed:threatfox_export"), ("URLhaus (local copy)", "MalwareBazaar")):
            self.assertEqual(publisher(a), publisher(b))
        for a, b in (("bluesky:a.bsky.social", "bluesky:b.bsky.social"), ("virustotal", "otx"), ("telegram:a", "telegram:b")):
            self.assertNotEqual(publisher(a), publisher(b))

    def test_agreement_needs_different_publishers(self):
        feeds = {"threatfox": {"available": True, "found": True, "malware": ["X"], "threat_types": []},
                 "urlhaus": {"available": True, "found": True, "mode": "host", "online_count": 1}}
        r = {"ioc_type": "DOMAIN", "sources": feeds, "source_status": [], "otx": {"available": False},
             "vt": {"available": True, "malicious": 12, "suspicious": 0, "total_engines": 90}}
        agree = lambda: [f for f in scoring.compute_risk_score(r)["factors"] if f["source"] == "Correlation"]
        self.assertFalse(agree())
        r["otx"] = {"available": True, "pulse_count": 4}
        self.assertTrue(agree())


class Alerts(unittest.TestCase):
    T = "2026-12-20T08:00:14Z"

    def test_samples(self):
        for name in ("1_siem_export.json", "2_siem_export.csv"):
            got = alertfile.read((SAMPLES / name).read_text(encoding="utf-8"))
            self.assertGreater(len(got["alerts"]), 3)
            self.assertEqual(got["bad"], 0)

    def test_csv_that_excel_put_in_one_column(self):
        text = (SAMPLES / "2_siem_export.csv").read_text(encoding="utf-8")
        out = io.StringIO()
        csv.writer(out).writerows([[line] for line in text.strip().splitlines()])
        names = lambda t: [(a["title"], a["hosts"], a["users"]) for a in alertfile.read(t)["alerts"]]
        self.assertEqual(names(out.getvalue()), names(text))

    def test_csv_without_names_is_explained(self):
        rows = "\n".join(f"2026-12-2{n}T10:00:00Z,a{n},Port scan,low,WKS-{n}" for n in range(5))
        self.assertIn("CSV without its first line", post("/soc/incident", text=rows))

    def test_next_number_stuck_to_the_line(self):
        text = "1. Alert\nhost: A-1\nseverity: high\n2. Ticket\nhost: B-2\nNote: something bad.3. Message\n[2026-12-24 16:40 UTC] host: C-3"
        self.assertEqual([a["hosts"] for a in alertfile.read(text)["alerts"]], [["A-1"], ["B-2"], ["C-3"]])

    def test_ticket_with_steps_is_one_alert(self):
        self.assertEqual(len(alertfile.read("rule: X\nhost: A-1\n1. Isolated it. 2. Reset it. 3. Told the user\nseverity: high")["alerts"]), 1)

    def test_what_belongs_together(self):
        T = self.T
        self.assertEqual(groups([dict(rule="A", host="W-1", user="x.tan", time=T), dict(rule="B", host="W-2", user="CORP\\x.tan", time=T)]), [2])
        self.assertEqual(groups([dict(rule="A", host="W-1", user="SYSTEM", time=T), dict(rule="B", host="W-2", user="SYSTEM", time=T)]), [1, 1])
        self.assertEqual(groups([dict(rule="Login", host="VPN-GW-01", user="x.tan", time=T, dst_ip="10.1.1.1"),
                                 dict(rule="Login", host="VPN-GW-01", user="b.yeo", time=T, dst_ip="10.1.1.1")]), [1, 1])
        scan = dict(rule="Port scan", host="SCAN-01", user="svc_nessus", time=T, dst_ip="10.1.1.1", severity="Medium")
        shell = dict(rule="Shell", host="WEB-1", time=T, dst_ip="10.1.1.1")
        self.assertEqual(groups([scan, shell]), [1, 1])
        self.assertEqual(groups([{**scan, "severity": "High"}, shell]), [2])


class Pages(unittest.TestCase):
    def test_every_page_opens(self):
        for url in ("/", "/dashboard", "/dashboard/shared", "/dashboard/cves", "/report", "/extract", "/library", "/sources", "/collectors",
                    "/soc/triage", "/soc/incident", "/soc/email", "/soc/decode"):
            self.assertEqual(client.get(url).status_code, 200, url)

    def test_another_website_cannot_send_forms(self):
        self.assertEqual(client.post("/", data={"ioc_input": "8.8.8.8"}, headers={"Origin": "https://evil.example"}).status_code, 403)


if __name__ == "__main__":
    unittest.main()
