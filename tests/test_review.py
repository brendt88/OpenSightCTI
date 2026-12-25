"""The test cases from the outside review of the app (December 2026). Number 11 needs a live Gemini answer, so only the
part that can be checked here is checked: the verdict in a report comes from the app, not from the model."""
import base64
import unittest

from tests import SENT, post
from cti import ai_report, alertfile, alertread, db, net, playbooks, scoring, triage
from cti.models import Sighting


def found(text):
    return triage.triage(text)


def values(text):
    return {r["value"] for r in found(text)["rows"]}


def report(**parts):
    return {"ioc_type": "HASH (256-BIT)", "ioc_value": "a" * 64, "sources": {}, "otx": {"available": True, "pulse_count": 0},
            "vt": {"available": True, "malicious": 0, "suspicious": 0, "total_engines": 0}, "source_status": [], **parts}


class Review(unittest.TestCase):
    def test_01_unknown_hash_is_not_clean(self):
        risk = scoring.compute_risk_score(report())
        self.assertEqual((risk["level"], risk["label"]), ("UNKNOWN", "NO DETECTIONS"))

    def test_02_failed_sources_are_incomplete(self):
        status = [{"name": "virustotal", "label": "VirusTotal", "state": "limited", "detail": "rate limited"},
                  {"name": "otx", "label": "OTX", "state": "ok", "detail": ""}]
        r = report(source_status=status, vt={"available": False})
        self.assertEqual(scoring.compute_risk_score(r)["label"], "INCOMPLETE")
        self.assertTrue(scoring.coverage(r)["partial"])

    def test_03_dcsync_is_credential_theft(self):
        page = post("/soc/triage", text="rule: DCSync attack\nseverity: Critical\nhost: WKS-044\nuser: CORP\\a.lim")
        self.assertIn("Critical", page)
        self.assertEqual([r["kind"] for r in alertread.reports("rule: DCSync attack\nseverity: Critical\nhost: WKS-044")], ["credential"])
        best = playbooks.recommend({"kind": "alert", "verdict": "UNKNOWN", "rows": [], "signals": ["credential"], "behaviours": []}, None)
        self.assertEqual(best["suggested"], "credential_theft")

    def test_04_lsass_dump(self):
        behaviours = found("rundll32 comsvcs.dll, MiniDump 624 C:\\temp\\o.dmp full")["decoded"]["behaviours"]
        self.assertIn(("T1003.001", "high"), [(b["technique"], b["severity"]) for b in behaviours])

    def test_05_sender_is_checked(self):
        self.assertIn("evil-corp-pay.com", values("sender: ceo@evil-corp-pay.com\nsubject: urgent wire transfer"))

    def test_06_half_a_bracket(self):
        self.assertLessEqual({"45.155.205.233", "evil-c2.com"}, values("dst: 45.155.205[.233 and evil-c2[.com"))

    def test_07_user_names_are_not_websites(self):
        for text in ('"user":"CORP\\\\k.ng"', "User: CORP\\w.li", "Account Name: t.ong", "UserPrincipalName: b.me"):
            self.assertEqual(values(text + "\nhost: WKS-1"), set(), text)

    def test_08_every_host_is_listed(self):
        lines = "\n".join(f"2026-12-20T10:0{n}:00Z host=WKS-00{n} dst=45.155.205.233 action=allow" for n in (1, 2, 3))
        alerts = alertfile.read(lines)["alerts"]
        self.assertEqual([a["hosts"] for a in alerts], [["WKS-001"], ["WKS-002"], ["WKS-003"]])

    def test_09_a_stranger_on_bluesky_only_mentions(self):
        db.record_sightings([Sighting(source="bluesky:new-account.bsky.social", kind="report", ioc_type="domain", ioc_value="portal.yourbank-test.com",
                                      source_ref="1", context="x", observed_at="2026-12-24")])
        row = found("rule: x\nhost: A-1\ndst: portal.yourbank-test.com")["rows"][0]
        self.assertEqual(row["level"], "UNKNOWN")
        self.assertIn("Anybody can post there", " ".join(row["context"]))

    def test_10_personal_parts_of_a_link_stay_here(self):
        SENT.clear()
        link = "https://newsite-test.top/owa?user=a@acme.com&token=S3cretToken&id=5"
        page = post("/", ioc_input=link)
        self.assertGreater(len(SENT), 2)
        whole = base64.urlsafe_b64encode(link.encode()).decode().rstrip("=")
        for request in SENT:
            for secret in ("a@acme.com", "a%40acme.com", "S3cretToken", whole):
                self.assertNotIn(secret, request)
        with db.connect() as conn:
            self.assertNotIn("S3cretToken", "\n".join(conn.iterdump()))
        self.assertIn("newsite-test.top", page)

    def test_11_a_model_cannot_change_the_verdict(self):
        bad = report(vt={"available": True, "malicious": 40, "suspicious": 0, "total_engines": 90})
        fixed = str(ai_report._fixed_lines(bad))
        self.assertIn("MALICIOUS", fixed.upper())

    def test_12_html_is_shown_as_text(self):
        evil = "<script>alert(1)</script>"
        for page in (post("/soc/triage", text=f"rule: {evil}\nhost: A-1\nseverity: high\nurl: http://evil-test.top/{evil}"),
                     post("/soc/incident", text=f"rule: {evil}\nhost: A-1\nseverity: high"),
                     post("/soc/email", text=f"From: a@evil-test.top\nTo: b@acme.com\nSubject: {evil}\nDate: Thu, 24 Dec 2026 10:00:00 +0000\n\nhi")):
            self.assertNotIn(evil, page)

    def test_13_internal_addresses_are_refused(self):
        for url in ("http://169.254.169.254/latest", "http://127.0.0.1:5000/", "http://10.0.0.1/feed"):
            with self.assertRaises(Exception):
                net.ensure_public_url(url)


if __name__ == "__main__":
    unittest.main()
