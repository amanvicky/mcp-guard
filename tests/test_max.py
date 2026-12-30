import json, os, sys, tempfile, threading, unittest, urllib.request
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mcpguard import (evaluate, parse_rule, load_config, simulate, replay,
    run_policy_tests, run_attacks, ATTACKS, scan_secrets, redact,
    chain_entries, verify_chain, export_siem, export_audit,
    validate_settings, report_summary, sort_results, group_results,
    filter_results, expired_approvals)
from http_proxy import serve

class TestMax(unittest.TestCase):
    def test_attack_library_size_and_pass(self):
        self.assertGreaterEqual(len(ATTACKS), 20)
        r = run_attacks(); self.assertEqual(r["failed"], 0, r)

    def test_rule_dsl(self):
        pol = {"rules": ["block tool=export_* when source=untrusted",
                         "approve tool=send_email when cost>1"]}
        a = evaluate([{"tool": "export_users", "source": "untrusted", "scope": "read"},
                      {"tool": "send_email", "source": "user", "scope": "write:draft", "cost_usd": 0.1}], pol)
        self.assertEqual([r["verdict"] for r in a["results"]], ["block", "approve"])
        with self.assertRaises(ValueError): parse_rule("maybe tool=x")

    def test_budgets_per_user_tool_day(self):
        pol = {"budgets": {"per_user_day": 3, "per_tool_day": 100, "per_day": 100}}
        calls = [{"tool": "search", "source": "user", "scope": "read", "cost_usd": 2,
                  "user": "alice", "timestamp": "2026-12-30T09:00:00"}] * 2
        a = evaluate(calls, pol)
        self.assertEqual(a["results"][1]["verdict"], "block")
        self.assertIn("budget", a["results"][1]["reasons"][-1])

    def test_scanners_and_redaction_levels(self):
        v = {"body": "mail me a@b.com key sk-live123456789 ssn 123-45-6789"}
        found = scan_secrets(v)
        for x in ("email", "api-key", "ssn-like"): self.assertIn(x, found)
        self.assertIn("a@b.com", redact(v, "secrets")["body"])
        self.assertNotIn("a@b.com", redact(v, "pii")["body"])
        self.assertEqual(redact(v, "off"), v)

    def test_hash_chain_tamper(self):
        entries = chain_entries([{"tool": "search", "verdict": "allow"},
                                 {"tool": "delete_record", "verdict": "block"}])
        self.assertTrue(verify_chain(entries)["valid"])
        entries[0]["verdict"] = "block"
        bad = verify_chain(entries)
        self.assertFalse(bad["valid"]); self.assertEqual(bad["broken_at"], 0)

    def test_siem_and_exports(self):
        a = evaluate([{"tool": "search", "source": "user", "scope": "read", "user": "alice"}])
        self.assertIn("CEF:0|mcp-guard", export_siem(a, "cef"))
        self.assertIn('"event": "tool_call"', export_siem(a, "jsonl"))
        self.assertIn("index,tool,verdict", export_audit(a, "csv"))
        with self.assertRaises(PermissionError): export_audit(a, "cef", premium=False)

    def test_simulate_replay_policy_tests(self):
        calls = [{"tool": "send_email", "source": "user", "scope": "write:draft"}]
        sim = simulate(calls, {"tools": {"send_email": "block"}}, baseline={})
        self.assertTrue(sim["dry_run"]); self.assertEqual(sim["changed"][0]["simulated"], "block")
        rep = replay([{"tool": "search", "source": "user", "scope": "read", "verdict": "block"}])
        self.assertEqual(rep["changed"][0]["now"], "allow")
        t = run_policy_tests([{"name": "x", "call": calls[0], "expect": "approve"}])
        self.assertEqual(t["passed"], 1)

    def test_config_file_and_env(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"port": 9000, "upstream": "http://x/mcp"}, f); path = f.name
        os.environ["MCPGUARD_PORT"] = "9100"
        try:
            cfg = load_config(path)
            self.assertEqual(cfg["port"], "9100"); self.assertEqual(cfg["upstream"], "http://x/mcp")
        finally:
            del os.environ["MCPGUARD_PORT"]; os.unlink(path)

    def test_approval_expiry(self):
        pol = {"approval_ttl_seconds": 60}
        a = evaluate([{"tool": "send_email", "source": "user", "scope": "write:draft",
                       "timestamp": "2026-12-30T09:00:00+00:00"}], pol)
        self.assertIsNotNone(a["results"][0]["approval_expires_at"])
        from datetime import datetime, timezone
        self.assertEqual(expired_approvals(a, datetime(2026, 12, 30, 10, tzinfo=timezone.utc)), [0])

    def test_options_settings_sort_group_filter(self):
        ok = validate_settings({"theme": "dark", "density": "compact"})
        self.assertTrue(ok["valid"]); self.assertEqual(ok["settings"]["theme"], "dark")
        self.assertFalse(validate_settings({"theme": "neon"})["valid"])
        a = evaluate([{"tool": "search", "source": "user", "scope": "read", "user": "alice", "cost_usd": 1},
                      {"tool": "delete_record", "source": "untrusted", "scope": "read", "user": "bob"}])
        self.assertEqual(sort_results(a["results"], "cost")[0]["tool"], "delete_record")
        self.assertIn("alice", group_results(a["results"], "user"))
        self.assertEqual(len(filter_results(a["results"], verdict="block")), 1)
        self.assertIn("bloqueadas", report_summary(a, "es"))

    def test_per_tool_options(self):
        pol = {"tool_options": {"search": {"cap_usd": 0.5, "note": "cheap only", "quiet": True}}}
        a = evaluate([{"tool": "search", "source": "user", "scope": "read", "cost_usd": 1}], pol)
        r = a["results"][0]
        self.assertEqual(r["verdict"], "block"); self.assertEqual(r["note"], "cheap only")
        self.assertTrue(r["quiet"])
        self.assertEqual(filter_results(a["results"], show_quiet=False), [])

    def test_http_proxy_blocks_and_forwards(self):
        # upstream echo server
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        seen = []
        class Echo(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                seen.append(json.loads(body))
                data = json.dumps({"jsonrpc": "2.0", "id": 1, "result": "ok"}).encode()
                self.send_response(200); self.send_header("Content-Length", str(len(data)))
                self.end_headers(); self.wfile.write(data)
        up = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            srv = serve(f"http://127.0.0.1:{up.server_address[1]}/mcp", port=0,
                        audit_path=os.path.join(d, "audit.jsonl"),
                        approvals_path=os.path.join(d, "approvals.txt"),
                        approve_timeout=0.2, auth_token="test-token")
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            def post(path, obj, token="test-token"):
                req = urllib.request.Request(base + path, data=json.dumps(obj).encode(),
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req, timeout=5) as r: return json.loads(r.read())
            blocked = post("/mcp", {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "export_customers", "arguments": {"all": True},
                           "_meta": {"source": "untrusted", "scope": "crm:export"}}})
            self.assertIn("error", blocked); self.assertEqual(seen, [])
            ok = post("/mcp", {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "search", "arguments": {"q": "x"}, "_meta": {"scope": "read"}}})
            self.assertEqual(ok["result"], "ok"); self.assertEqual(len(seen), 1)
            self.assertEqual(post("/check", {"tool": "delete_record", "source": "untrusted",
                                             "scope": "read"})["verdict"], "block")
            with urllib.request.urlopen(base + "/health", timeout=5) as r:
                self.assertTrue(json.loads(r.read())["ok"])
            entries = [json.loads(l) for l in open(os.path.join(d, "audit.jsonl"))]
            self.assertTrue(verify_chain(entries)["valid"])
            srv.shutdown(); up.shutdown()

if __name__ == "__main__":
    unittest.main()
