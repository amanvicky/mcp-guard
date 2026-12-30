import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

class Playground(unittest.TestCase):
    def test_default_attack_blocks(self):
        r = g.playground_call()
        self.assertEqual(r["verdict"], "block"); self.assertIn("plain", r)
    def test_small_user_call_not_blocked(self):
        r = g.playground_call(amount=3, source="user", scope="write:draft")
        self.assertNotEqual(r["verdict"], "block")
    def test_bad_amount(self):
        with self.assertRaises(ValueError): g.playground_call(amount="lots")

class LibrarySearch(unittest.TestCase):
    def test_search_finance(self):
        hits = g.search_policy_library("finance")
        self.assertEqual([h["id"] for h in hits], ["finance"])
    def test_search_multiword_and_tier(self):
        self.assertTrue(g.search_policy_library("read only"))
        self.assertTrue(all(h["tier"] == "free" for h in g.search_policy_library("", tier="free")))
    def test_no_match(self):
        self.assertEqual(g.search_policy_library("zzzz"), [])

class HistoryAndCompare(unittest.TestCase):
    def test_history_entry(self):
        out = g.evaluate(g.SAMPLES["injection-refund"], premium=True)
        e = g.audit_history_entry(out, "before", when="2026-12-30T00:00:00Z")
        self.assertEqual(e["label"], "before"); self.assertEqual(e["stats"]["block"], 1)
        self.assertIsNotNone(e["risk"])
    def test_compare_policies(self):
        calls = g.SAMPLES["benign-support"]
        strict = dict(g.DEFAULT_POLICY); strict["tools"] = {**g.DEFAULT_POLICY["tools"], "search": "block"}
        res = g.compare_policies(calls, None, strict, "now", "strict")
        self.assertEqual(len(res["rows"]), len(calls))
        self.assertTrue(res["changed"]); self.assertEqual(res["stats"]["strict"]["block"], 1)

class AlertsCronFeedback(unittest.TestCase):
    def test_alert_payloads(self):
        out = g.evaluate(g.SAMPLES["injection-refund"], premium=True)
        self.assertIn("BLOCK", g.alert_payload(out, "slack")["text"])
        self.assertIn("content", g.alert_payload(out, "discord"))
        self.assertEqual(g.alert_payload(out, "generic")["blocked"], 1)
        with self.assertRaises(ValueError): g.alert_payload(out, "pager")
    def test_webhook_test_fake_opener(self):
        class Resp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False
        seen = {}
        def opener(req, timeout=5):
            seen["body"] = json.loads(req.data.decode()); return Resp()
        res = g.webhook_test("https://hooks.example.com/x", "slack", opener=opener)
        self.assertTrue(res["ok"]); self.assertIn("test message", seen["body"]["text"])
        with self.assertRaises(ValueError): g.webhook_test("ftp://nope")
    def test_cron(self):
        self.assertTrue(g.cron_schedule("1d")["cron"].startswith("0 9 * * * "))
        self.assertTrue(g.cron_schedule("15m")["expression"].startswith("*/15"))
        with self.assertRaises(ValueError): g.cron_schedule("1y")
        with self.assertRaises(ValueError): g.cron_schedule("1h", minute=99)
    def test_feedback_and_api(self):
        link = g.feedback_mailto("hi there", "a b")
        self.assertTrue(link.startswith("mailto:")); self.assertIn("hi%20there", link)
        self.assertEqual(g.api_docs()["version"], g.__version__)
        self.assertTrue(any(e["path"] == "/check" for e in g.api_docs()["http"]))

class PagesExist(unittest.TestCase):
    def test_static_pages(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("api.html", "changelog.html", "docs/v1.4.md", "RELEASE-v1.4.0.md"):
            self.assertTrue(os.path.exists(os.path.join(root, name)), name)
        idx = open(os.path.join(root, "index.html")).read()
        for marker in ("playground", "libSearch", "histSave", "cmpRun",
                       "webhookTestBtn", "cronBtn", "fbSend", "api.html", "changelog.html"):
            self.assertIn(marker, idx)
        css = open(os.path.join(root, "style.css")).read()
        self.assertIn("@media print", css)

if __name__ == "__main__":
    unittest.main()
