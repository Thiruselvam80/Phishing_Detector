import base64
import io
import json
import os
import re
import tempfile
import threading
import time
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.parse import parse_qs, urlparse

from app import create_app
from detector.analyze import LIMIT, scan_email, scan_url
from detector.gmail import sync_gmail
from detector.model import Models, features, normalize, starter
from detector.watch import sync_imap
from train import deduplicate, url_rows

SAFE = b"From: Office <info@example.com>\r\nSubject: Meeting\r\n\r\nThe meeting is at noon tomorrow."
RISKY = b"From: Support <admin@example.com>\nSubject: Account locked\n\nUrgent! Enter your password immediately."


class AppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with tempfile.TemporaryDirectory() as root:
            cls.models = Models(Path(root))

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        self.app = create_app(self.home, start=False, models=self.models)
        self.app.testing = True
        self.monitor = self.app.extensions["monitor"]
        self.addCleanup(self.monitor.close)
        self.store = self.app.extensions["store"]
        self.client = self.app.test_client()
        self.index = self.client.get("/")
        self.key = {"X-Mailwatch": re.search(r'name="mailwatch" content="([^"]+)"', self.index.text)[1]}

    def test_dashboard(self):
        self.assertIn("Inbox monitor", self.index.text)
        self.assertIn("frame-ancestors 'none'", self.index.headers["Content-Security-Policy"])
        ids = re.findall(r' id="([^"]+)"', self.index.text)
        self.assertEqual(len(set(ids)), len(ids))
        data = self.client.get("/api/overview", headers=self.key).json
        self.assertEqual(data["stats"]["total"], 0)
        self.assertIn("Folder", data["monitor"]["sources"])

    def test_local_protection(self):
        self.assertEqual(self.client.get("/", headers={"Host": "outside.example"}).status_code, 400)
        self.assertEqual(self.client.post("/scan", json={"type": "email", "value": "abc"}).status_code, 403)
        self.assertEqual(self.client.get("/history").status_code, 403)
        self.assertEqual(self.client.post("/api/monitor/pause",
            headers={**self.key, "Sec-Fetch-Site": "cross-site"}).status_code, 403)

    def test_scan_and_review(self):
        res = self.client.post("/scan", headers=self.key, data={"file": (io.BytesIO(RISKY), "mail.eml")})
        self.assertEqual(res.status_code, 200)
        self.assertGreaterEqual(res.json["score"], 60)
        ident = res.json["id"]
        self.assertEqual(len(self.client.get("/history?view=alerts", headers=self.key).json), 1)
        url = f"/api/report/{ident}"
        out = self.client.get(url+"?download=1", headers=self.key)
        self.assertIn("attachment", out.headers["Content-Disposition"])
        self.assertNotIn("Enter your password immediately", out.text)
        self.assertEqual(out.json["source"], "Upload")
        self.client.post(url+"/review", headers=self.key, json={"status": "False positive"})
        self.assertEqual(self.store.stats()["alerts"], 0)
        self.assertEqual(len(self.store.recent(view="false")), 1)

    def test_invalid_inputs(self):
        for val in ("file:///tmp", "ftp://private.test", "not an url", "https://", "http://a.test:99999"):
            self.assertEqual(self.client.post("/scan", json=dict(type="url", value=val), headers=self.key).status_code, 400)
        for name, payload in (("test.exe", RISKY), ("empty.eml", b"")):
            self.assertEqual(self.client.post("/scan", data={"file": (io.BytesIO(payload), name)}, headers=self.key).status_code, 400)

    def test_manual_url_and_email(self):
        res = self.client.post("/scan", json={"type":"url", "value":"https://example.com"}, headers=self.key)
        self.assertLess(res.json["score"], 30)
        self.assertIsInstance(res.json["links"][0]["ml"], int)
        res = self.client.post("/scan", json={"type":"email", "value":"Warning: send me your password immediately"}, headers=self.key)
        self.assertGreaterEqual(res.json["score"], 60)
        self.assertEqual(self.store.stats()["email"], 1)
        self.assertEqual(self.store.stats()["url"], 1)

    def test_sender_authentication(self):
        msg = b"Reply-To: team@another.test\nAuthentication-Results: mx.google.com; spf=fail; dkim=pass; dmarc=fail\n" + SAFE
        result = scan_email(msg, self.models)
        self.assertEqual(result["auth"], {"SPF":"fail", "DKIM":"pass", "DMARC":"fail"})
        self.assertEqual(result["auth_source"], "Unverified header")
        self.assertGreaterEqual(result["score"], 60)
        self.assertTrue(any("Reply-To" in d for d in result["details"]))
        self.assertEqual(scan_email(SAFE, self.models)["auth"]["SPF"], "unknown")

    def test_html_attachment_and_links(self):
        m = EmailMessage()
        m.set_content("Meeting today.")
        m.add_alternative('<a href="https://other.test/path">https://example.org</a>', subtype="html")
        m.add_attachment(b"MZsimulation", maintype="application", subtype="octet-stream", filename="invoice.pdf")
        r = scan_email(m.as_bytes(), self.models)
        self.assertTrue(any("Displayed link" in s for s in r["details"]))
        self.assertEqual(r["attachments"][0]["flag"], "Active content")
        self.assertEqual(r["risk"], "Critical")
        self.assertIn("other.test", [s["host"] for s in r["links"]])

    def test_email_classifier(self):
        low, high = (scan_email(raw, self.models) for raw in (SAFE, RISKY))
        self.assertGreater(high["ml"], low["ml"])
        self.assertLess(low["score"], 30)
        self.assertGreaterEqual(high["score"], 60)

    def test_url_classifier(self):
        u = scan_url("http://secure-account-verify-login.example.test/update", self.models)
        self.assertGreaterEqual(u["score"], 60)
        self.assertTrue(u["links"][0]["explanation"])
        self.assertEqual(normalize("example.com")[1], "example.com")
        self.assertEqual(features("https://192.0.2.4")[6], 1)

    @patch("detector.intel.requests.get")
    @patch("detector.intel.requests.post")
    @patch.dict(os.environ, VIRUSTOTAL_API_KEY="test", PHISHTANK_API_KEY="test")
    def test_reputation(self, post, get):
        get.return_value.status_code = 404
        post.return_value.status_code = 200
        post.return_value.json.return_value = {"results":{"in_database":True, "verified":True, "valid":True}}
        r = scan_url("https://example.org", self.models, True)
        self.assertEqual(r["score"], 100)
        self.assertEqual(r["links"][0]["reputation"]["VirusTotal"], "Unlisted")
        get.return_value.status_code = 429
        post.return_value.status_code = 500
        r = scan_url("https://example.org", self.models, True)
        self.assertEqual(set(r["links"][0]["reputation"].values()), {"Unavailable"})
        get.reset_mock()
        post.reset_mock()
        scan_url("https://example.org/?q=private", self.models, True)
        scan_url("https://example.org/", self.models)
        get.assert_not_called()
        post.assert_not_called()

    def test_gmail_grant(self):
        bad = self.client.get("/oauth/callback?state=wrong&code=test")
        self.assertTrue(bad.location.endswith("gmail=failed"))
        config = {"installed":{"client_id":"test.apps.googleusercontent.com","client_secret":"fixture",
                               "auth_uri":"https://untrusted.test"}}
        result = self.client.post("/api/gmail/connect", headers=self.key,
                                  data={"client":(io.BytesIO(json.dumps(config).encode()), "client.json")})
        self.assertEqual(result.status_code, 200)
        url = urlparse(result.json["url"])
        query = parse_qs(url.query)
        self.assertEqual(url.hostname, "accounts.google.com")
        self.assertEqual(query["scope"], ["https://www.googleapis.com/auth/gmail.readonly"])
        self.assertIn("code_challenge", query)
        self.assertEqual(query["access_type"], ["offline"])

    def test_folder_pause_resume_dedup_and_restart(self):
        path = self.monitor.folder / "test.eml"
        path.write_bytes(RISKY)
        os.utime(path, (1,1))
        self.client.post("/api/monitor/pause", headers=self.key)
        self.monitor.poll()
        self.assertEqual(self.store.stats()["automatic"], 0)
        self.client.post("/api/monitor/resume", headers=self.key)
        self.monitor.poll()
        self.monitor.poll()
        self.assertEqual(self.store.stats()["automatic"], 1)
        new = create_app(self.home, start=False, models=self.models)
        new.extensions["monitor"].poll()
        self.assertEqual(self.store.stats()["alerts"], 1)

    def test_actual_thread_ingestion(self):
        self.monitor.start()
        p = self.monitor.folder / "late.eml"
        p.write_bytes(SAFE)
        os.utime(p, (1,1))
        self.monitor.wake.set()
        deadline = time.monotonic()+4
        while not self.store.stats()["automatic"] and time.monotonic()<deadline:
            time.sleep(.05)
        self.assertEqual(self.store.stats()["automatic"], 1)

    def test_imap_readonly_and_resume(self):
        mock = MagicMock()
        mock.select.return_value = ("OK", [b"1"])
        mock.response.side_effect = [("UIDVALIDITY", [b"8"]), ("UIDNEXT", [b"4"]),
                                     ("UIDVALIDITY", [b"8"]), ("UIDNEXT", [b"5"])]
        mock.uid.side_effect = [("OK", [b"4"]), ("OK", [(b"meta", RISKY)])]
        sync_imap(mock, "key", self.store, self.monitor.ingest)
        mock.uid.assert_not_called()
        sync_imap(mock, "key", self.store, self.monitor.ingest)
        mock.select.assert_called_with("INBOX", readonly=True)
        self.assertIn("BODY.PEEK", mock.uid.call_args.args[2])
        self.assertEqual(self.store.read("key"), [8,5])
        self.assertEqual(self.store.stats()["automatic"], 1)

    def test_gmail_pages_retry_dedupe_and_recovery(self):
        self.monitor.account.path.touch()
        state = {"cursor":"8", "offline":True}
        calls = []
        def get(path, **kw):
            calls.append(path)
            if path=="profile":
                return {"emailAddress":"me@example.org","historyId":state["cursor"]}
            if path=="history":
                if state["cursor"]=="20":
                    return None
                self.assertEqual(kw["startHistoryId"], "8")
                ids = ["a","sent"] if "pageToken" not in kw else ["a","b"]
                return {"historyId":"10","history":[{"messagesAdded":[{"message":{"id":i}} for i in ids]}],
                        "nextPageToken":"p" if "pageToken" not in kw else None}
            if path=="messages":
                self.assertIn("after:", kw["q"])
                return {"messages":[{"id":"b"},{"id":"c"},{"id":"tooBig"}]}
            if path=="messages/b" and state["offline"]:
                raise ConnectionError
            if kw["format"]=="metadata":
                return {"labelIds":["SENT" if path.endswith("sent") else "INBOX"],
                        "sizeEstimate":LIMIT+1 if path.endswith("tooBig") else 32}
            return {"raw":base64.urlsafe_b64encode(RISKY).decode()}
        def run():
            sync_gmail(get, self.store, self.monitor.ingest)
        run()
        self.assertEqual(calls,["profile"])
        state["cursor"]="10"
        with self.assertRaises(ConnectionError):
            run()
        self.assertEqual(self.store.stats()["total"], 1)
        state["offline"]=False
        run()
        run()
        self.assertEqual(self.store.stats()["total"], 2)
        state["cursor"]="20"
        run()
        self.assertEqual(self.store.stats()["total"], 4)
        self.assertTrue(self.store.recent()[0]["incomplete"])

    def test_data_preparation(self):
        rows = [{"URL":"example.com","label":"1"},{"URL":"other.test","label":"0"}]
        self.assertEqual([y for _,y in url_rows(rows, True)], [0,1])
        self.assertEqual(deduplicate([("text",0),("text",1),("two",1),("two",1)]), [("two",1)])

    @patch("train.public_data")
    def test_live_model_update(self, public_data):
        gate = threading.Event()
        public_data.side_effect = lambda: (gate.wait(5), starter())[1]
        self.assertEqual(self.client.post("/api/ml/train", headers=self.key).status_code, 202)
        self.assertEqual(self.client.post("/api/ml/train", headers=self.key).status_code, 409)
        self.assertIs(self.monitor.models, self.models)
        gate.set()
        deadline = time.monotonic()+12
        while self.client.get("/api/overview", headers=self.key).json["training"]["busy"] and time.monotonic()<deadline:
            time.sleep(.05)
        self.assertIsNot(self.monitor.models, self.models)
        self.assertEqual(self.monitor.models.info["source"], "PhiUSIIL + CEAS 2008")
        self.assertEqual(self.monitor.models.info, Models(self.home).info)
        result = self.client.post("/scan", headers=self.key, json={"type":"email","value":"Hello"})
        self.assertEqual(result.json["model_source"], self.monitor.models.info["source"])

    def test_retry_without_exposing_exception_details(self):
        with patch.object(self.monitor, "files", side_effect=OSError("sensitive data")), patch("builtins.print") as output:
            self.monitor.poll()
        self.assertNotIn("sensitive data", str(output.call_args))
        source = self.monitor.status()["sources"]["Folder"]
        self.assertEqual(source["state"], "Retrying")
        self.assertNotIn("sensitive data", str(source))
        self.monitor.poll()
        self.assertEqual(self.monitor.status()["sources"]["Folder"]["state"], "Monitoring")


if __name__ == "__main__":
    unittest.main()
