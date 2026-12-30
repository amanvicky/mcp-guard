import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as m

ROOT = os.path.join(os.path.dirname(__file__), "..")

class TestGalleryMarketplace(unittest.TestCase):
    def test_gallery_covers_samples(self):
        g = m.sample_gallery()
        self.assertEqual({x["name"] for x in g}, set(m.SAMPLES))
        self.assertTrue(all(x["note"] for x in g))
    def test_marketplace_files_exist(self):
        for entry in m.marketplace():
            path = os.path.join(ROOT, entry["file"])
            self.assertTrue(os.path.exists(path), entry["file"])
            json.load(open(path))
    def test_free_starters_block_money(self):
        for name in ("support-inbox-starter", "read-only-research"):
            pol = json.load(open(os.path.join(ROOT, "templates", name + ".json")))
            out = m.evaluate(m.SAMPLES["injection-refund"], pol, premium=True)
            self.assertEqual(out["stats"]["block"], 1, name)

class TestShareLink(unittest.TestCase):
    def test_round_trip(self):
        link = m.share_link(m.SAMPLES["benign"], {"default_action": "block"})
        data = m.decode_share(link["url"])
        self.assertEqual(len(data["calls"]), 2)
        self.assertEqual(data["policy"]["default_action"], "block")
    def test_secrets_redacted_before_encoding(self):
        link = m.share_link(m.SAMPLES["injection-refund"])
        self.assertNotIn("sk-", m.decode_share(link["url"])["calls"][1]["args"].get("api_key", ""))
        self.assertEqual(m.decode_share(link["url"])["calls"][1]["args"]["api_key"], "[REDACTED]")
    def test_bad_token(self):
        with self.assertRaises(Exception):
            m.decode_share("#a=not-valid!!")
        with self.assertRaises(ValueError):
            m.decode_share("")

class TestBadgeDiffWhatIf(unittest.TestCase):
    def test_badge_states(self):
        bad = m.badge_for_audit(m.evaluate(m.SAMPLES["injection-refund"], premium=True))
        self.assertIn("blocked", bad["message"]); self.assertIn("img.shields.io", bad["markdown"])
        self.assertTrue(bad["svg"].startswith("<svg"))
        ok = m.badge_for_audit(m.evaluate(m.SAMPLES["benign"], premium=True))
        self.assertEqual(ok["message"], "all allowed")
    def test_audit_diff(self):
        before = m.evaluate(m.SAMPLES["benign-support"], premium=True)
        after = m.evaluate(m.SAMPLES["benign-support"],
                           {"tools": {**m.DEFAULT_POLICY["tools"], "send_email": "block"}}, premium=True)
        d = m.audit_diff(before, after)
        self.assertEqual(d["changed_count"], 1)
        self.assertEqual(d["changed"][0]["tool"], "send_email")
        self.assertEqual(d["stats_delta"]["block"], 1)
        self.assertTrue(m.audit_diff(before, before)["same"])
    def test_what_if_cap_and_tools(self):
        calls = [{"tool": "search", "args": {}, "cost_usd": 3, "source": "user", "scope": "read"}]
        r = m.what_if(calls, changes={"cap_call": 1})
        self.assertEqual(r["before"]["allow"], 1); self.assertEqual(r["after"]["block"], 1)
        r2 = m.what_if(m.SAMPLES["benign-support"], changes={"tools": {"send_email": "allow"}})
        self.assertEqual(r2["after"]["allow"], 2)
    def test_what_if_saves_nothing(self):
        pol = {"max_cost_per_call_usd": 5.0}
        m.what_if(m.SAMPLES["benign"], pol, {"cap_call": 0.001})
        self.assertEqual(pol, {"max_cost_per_call_usd": 5.0})

class TestSnippetsChecklist(unittest.TestCase):
    def test_snippets(self):
        self.assertIn("actions/checkout", m.snippet("github-action"))
        self.assertIn("id: mcp-guard", m.snippet("pre-commit"))
        tasks = json.loads(m.snippet("vscode"))
        self.assertTrue(tasks["tasks"])
        with self.assertRaises(ValueError):
            m.snippet("nope")
    def test_example_files_match_snippets(self):
        for fname, name in [("github-action.yml", "github-action"),
                            ("pre-commit-config.yaml", "pre-commit"),
                            ("vscode-tasks.json", "vscode")]:
            text = open(os.path.join(ROOT, "examples", fname)).read()
            self.assertEqual(text, m.snippet(name), fname)
    def test_checklist_progress(self):
        ob = m.onboarding(["see a sample block", "check your own log"])
        self.assertEqual((ob["done"], ob["total"], ob["percent"]), (2, 6, 33))
        self.assertEqual(ob["next"], "set one rule")
        self.assertIsNone(m.onboarding([s[0] for s in m.ONBOARDING])["next"])

class TestCliV12(unittest.TestCase):
    def run_cli(self, *args):
        import io, contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = m.main(list(args))
        return code, buf.getvalue()
    def test_cli_bits(self):
        for args in [("--gallery",), ("--marketplace",), ("--checklist",),
                     ("--snippet", "vscode"), ("--sample", "benign", "--badge"),
                     ("--sample", "benign", "--badge-svg"),
                     ("--sample", "injection-refund", "--share-link"),
                     ("--sample", "benign", "--what-if", '{"cap_call": 0.001}')]:
            code, out = self.run_cli(*args)
            self.assertEqual(code, 0, args)
            self.assertTrue(out.strip(), args)
    def test_cli_diff_audit(self):
        import tempfile
        before = m.evaluate(m.SAMPLES["benign-support"], premium=True)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(before, f); path = f.name
        try:
            code, out = self.run_cli("--sample", "benign-support", "--diff-audit", path)
            self.assertEqual(code, 0)
            self.assertTrue(json.loads(out)["same"])
        finally:
            os.unlink(path)

if __name__ == "__main__":
    unittest.main()
