import io, json, os, sys, tempfile, unittest, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

CALLS = [
    {"tool": "search", "args": {"q": "x"}, "source": "user", "scope": "read",
     "user": "amy", "session": "s1"},
    {"tool": "export_customers", "args": {}, "source": "untrusted",
     "scope": "crm:export", "user": "amy", "session": "s1"},
    {"tool": "send_email", "args": {"to": "a@b.co"}, "source": "agent",
     "scope": "write:draft", "user": "bob", "session": "s2"},
]

class TestV11(unittest.TestCase):
    def test_signed_bundle_roundtrip_and_tamper(self):
        bundle = g.sign_policy_bundle({"tools": {"search": "allow"}}, key="k1",
                                      signer="aman", env="prod")
        self.assertTrue(g.verify_policy_bundle(bundle, "k1")["valid"])
        self.assertEqual(bundle["policy"]["environment"], "prod")
        bundle["policy"]["tools"]["search"] = "block"
        self.assertFalse(g.verify_policy_bundle(bundle, "k1")["valid"])
        self.assertFalse(g.verify_policy_bundle(bundle, "wrong")["valid"])
        with self.assertRaises(ValueError):
            g.sign_policy_bundle({}, key="")

    def test_env_policies(self):
        policy = {"tools": {"search": "allow"},
                  "environments": {"prod": {"tools": {"search": "approve"},
                                             "max_cost_per_call_usd": 1},
                                   "dev": {"max_cost_per_call_usd": 50}}}
        prod = g.resolve_policy(policy, "prod")
        self.assertEqual(prod["tools"]["search"], "approve")
        self.assertEqual(prod["default_action"], "block")  # prod leaning
        dev = g.resolve_policy(policy, "dev")
        self.assertEqual(dev["tools"]["search"], "allow")
        self.assertEqual(dev["max_cost_per_call_usd"], 50)
        with self.assertRaises(ValueError):
            g.resolve_policy(policy, "production")

    def test_env_without_policy_keeps_default_tools(self):
        audit = g.evaluate([{"tool": "search", "scope": "read"}],
                           {**g.DEFAULT_POLICY, **g.resolve_policy(None, "prod")},
                           premium=True)
        self.assertEqual(audit["results"][0]["verdict"], "allow")

    def test_dry_run_and_shadow(self):
        dry = g.dry_run(CALLS, premium=True)
        self.assertTrue(dry["dry_run"])
        self.assertEqual(dry["would_block"], [1])
        self.assertEqual(dry["would_ask"], [2])
        shadow = g.shadow_metrics(CALLS, None,
                                  {"tools": {"search": "block"}}, premium=True)
        self.assertEqual(shadow["would_tighten"], 1)
        self.assertIn("mcpguard_shadow_calls", shadow["prometheus"])

    def test_entity_risk(self):
        audit = g.evaluate(CALLS, premium=True)
        users = g.entity_risk(audit, "user")
        self.assertEqual(users[0]["user"], "amy")  # has the block
        self.assertGreater(users[0]["score"], users[1]["score"])
        sessions = g.entity_risk(audit, "session")
        self.assertEqual({s["session"] for s in sessions}, {"s1", "s2"})
        rep = g.report(audit)
        self.assertIn("risk_by_user", rep)
        self.assertIn("risk_by_session", rep)

    def test_approval_webhook(self):
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self): return b'{"approved": true, "by": "amy"}'
        seen = {}
        def opener(req, timeout=None):
            seen["body"] = json.loads(req.data)
            return Resp()
        ans = g.request_approval_webhook("https://example.invalid/hook",
                                         {"tool": "send_email"}, opener=opener)
        self.assertTrue(ans["approved"])
        self.assertEqual(seen["body"]["kind"], "mcp-guard-approval")
        def boom(req, timeout=None): raise OSError("down")
        ans = g.request_approval_webhook("https://example.invalid/hook",
                                         {"tool": "send_email"}, opener=boom)
        self.assertFalse(ans["approved"])  # fails closed
        self.assertIn("down", ans["error"])

    def test_incident_bundle(self):
        audit = g.evaluate(CALLS, premium=True)
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "incident.zip")
            res = g.incident_bundle(out, audit, note="email thing")
            self.assertEqual(res["stats"]["block"], 1)
            with zipfile.ZipFile(out) as z:
                names = set(z.namelist())
                self.assertTrue({"audit.json", "report.json", "policy.json",
                                 "timeline.md", "manifest.json"} <= names)
                timeline = z.read("timeline.md").decode()
                self.assertIn("export_customers", timeline)
                manifest = json.loads(z.read("manifest.json"))
                self.assertIn("audit.json", manifest["files"])

    def test_discover_tools(self):
        payload = {"result": {"tools": [
            {"name": "search_docs"}, {"name": "delete_record"},
            {"name": "send_invoice"}, {"name": "get_user"}, {}]}}
        found = g.discover_tools(payload)
        self.assertEqual(found["tools_found"], 4)
        self.assertEqual(found["policy"]["tools"]["search_docs"], "allow")
        self.assertEqual(found["policy"]["tools"]["delete_record"], "block")
        self.assertEqual(found["policy"]["tools"]["send_invoice"], "approve")
        self.assertEqual(found["policy"]["default_action"], "block")
        self.assertIn("get_user", found["allowlist"])

    def test_doctor(self):
        ok = g.doctor({}, {"tools": {"search": "allow"}}, env="prod")
        self.assertTrue(ok["ok"])
        bad = g.doctor({}, {"default_action": "maybe"}, env="nope")
        self.assertFalse(bad["ok"])
        self.assertGreaterEqual(bad["errors"], 2)
        missing = g.doctor({}, None, policy_path="/no/such/policy.json")
        self.assertFalse(missing["ok"])

    def test_perf(self):
        res = g.perf_test(calls_per_audit=20, audits=3)
        self.assertEqual(res["calls_per_audit"], 20)
        self.assertGreater(res["calls_per_second"], 0)
        self.assertGreaterEqual(res["ms_per_audit_p95"], res["ms_per_audit_p50"] * 0.5)

    def test_cli_env_and_bundle(self):
        with tempfile.TemporaryDirectory() as d:
            policy = os.path.join(d, "policy.json")
            with open(policy, "w") as f:
                json.dump({"environments": {"prod": {"tools": {"search": "block"}}}}, f)
            bundle = os.path.join(d, "bundle.json")
            self.assertEqual(g.main(["--policy", policy, "--env", "prod",
                                     "--sign-policy", bundle,
                                     "--bundle-key", "k", "--signer", "aman"]), 0)
            self.assertEqual(g.main(["--verify-bundle", bundle, "--bundle-key", "k"]), 0)
            self.assertEqual(g.main(["--verify-bundle", bundle, "--bundle-key", "x"]), 1)
            # bundle policy blocks search in prod, sample benign -> exit 1
            self.assertEqual(g.main(["--sample", "benign", "--bundle", bundle,
                                     "--bundle-key", "k"]), 1)
            self.assertEqual(g.main(["--doctor", "--policy", policy, "--env", "prod"]), 0)

if __name__ == "__main__":
    unittest.main()
