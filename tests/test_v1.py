import io, json, os, sys, tempfile, threading, unittest, urllib.request, urllib.error
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from mcpguard import (evaluate, load_plugins, apply_plugins, route_upstream,
                      RateLimiter, Metrics, metrics_from_audit, backup_bundle,
                      restore_bundle, export_profiles, import_profiles,
                      parse_alert_rule, check_alerts, scheduled_test_command,
                      run_scheduled_tests, svg_charts, check_update,
                      first_run_wizard, main, __version__)
from http_proxy import serve

class TestV1(unittest.TestCase):
    def test_version(self): self.assertEqual(__version__, "1.4.0")

    def test_plugin_tightens_only(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "p.py"), "w").write(
                "def check(call, result):\n"
                "    return {'verdict':'block','reason':'no searches'} if call['tool']=='search' else 'allow'\n")
            plugins = load_plugins(d)
            calls = [{"tool": "search", "scope": "read"},
                     {"tool": "delete_record", "scope": "read"}]
            audit = apply_plugins(evaluate(calls), calls, plugins)
            self.assertEqual([r["verdict"] for r in audit["results"]], ["block", "block"])
            self.assertIn("plugin p", audit["results"][0]["reasons"][-1])

    def test_routing(self):
        routes = [{"match": "search_*", "upstream": "http://a"},
                  {"match": "crm", "upstream": "http://b"},
                  {"match": "*", "upstream": "http://c"}]
        self.assertEqual(route_upstream(routes, tool="search_web"), "http://a")
        self.assertEqual(route_upstream(routes, server="crm"), "http://b")
        self.assertEqual(route_upstream(routes, tool="x"), "http://c")
        self.assertEqual(route_upstream([], tool="x", default="http://d"), "http://d")

    def test_rate_limiter(self):
        rl = RateLimiter(2, 60)
        self.assertTrue(rl.allow("1.2.3.4", now=100))
        self.assertTrue(rl.allow("1.2.3.4", now=101))
        self.assertFalse(rl.allow("1.2.3.4", now=102))
        self.assertTrue(rl.allow("5.6.7.8", now=102))
        self.assertTrue(rl.allow("1.2.3.4", now=200))

    def test_metrics(self):
        audit = evaluate([{"tool": "search", "scope": "read", "cost_usd": 1},
                          {"tool": "delete_record", "scope": "read", "cost_usd": 9}])
        text = metrics_from_audit(audit)
        self.assertIn('mcpguard_calls_total{tool="search",verdict="allow"} 1', text)
        self.assertIn("mcpguard_spend_usd_total 1", text)  # blocked spend not counted

    def test_backup_restore(self):
        with tempfile.TemporaryDirectory() as d:
            audit = os.path.join(d, "audit.jsonl"); open(audit, "w").write("{}\n")
            out = os.path.join(d, "b.zip")
            manifest = backup_bundle(out, {"tools": {}}, {"theme": "dark"}, audit)
            self.assertIn("audit.jsonl", manifest["files"])
            dest = os.path.join(d, "restored")
            names = restore_bundle(out, dest)
            self.assertIn("policy.json", names)
            self.assertEqual(json.load(open(os.path.join(dest, "settings.json")))["theme"], "dark")

    def test_profiles_roundtrip(self):
        text = export_profiles({"work": {"theme": "dark"}})
        self.assertEqual(import_profiles(text)["work"]["theme"], "dark")

    def test_alerts(self):
        audit = evaluate([{"tool": "delete_record", "scope": "read"}])
        self.assertEqual(len(check_alerts(audit, ["block>=1"])), 1)
        self.assertEqual(check_alerts(audit, ["block>=2"]), [])
        self.assertEqual(parse_alert_rule("tool=export_* block>=1")["tool"], "export_*")
        with self.assertRaises(ValueError): parse_alert_rule("nonsense")

    def test_scheduled(self):
        cmd = scheduled_test_command(every="1h")
        self.assertIn("0 * * * *", cmd["cron"]); self.assertIn("schtasks", cmd["windows"])
        cases = [{"call": {"tool": "search", "scope": "read"}, "expect": "allow"}]
        slept = []
        out = run_scheduled_tests(cases, interval=5, runs=2, sleep=slept.append)
        self.assertEqual(len(out), 2); self.assertEqual(slept, [5])

    def test_svg_charts(self):
        svg = svg_charts(evaluate([{"tool": "search", "scope": "read"}]))
        self.assertTrue(svg.startswith("<svg")); self.assertIn("search", svg)

    def test_check_update_offline(self):
        def boom(req, timeout=5): raise OSError("offline")
        out = check_update(opener=boom)
        self.assertFalse(out["update_available"]); self.assertIn("error", out)

    def test_check_update_newer(self):
        class Resp:
            def read(self): return json.dumps({"tag_name": "v1.5.0", "html_url": "x"}).encode()
            def __enter__(self): return self
            def __exit__(self, *a): pass
        out = check_update(opener=lambda req, timeout=5: Resp())
        self.assertTrue(out["update_available"]); self.assertEqual(out["latest"], "1.5.0")

    def test_wizard(self):
        with tempfile.TemporaryDirectory() as d:
            out = first_run_wizard(d, {"template": "finance", "cap_call": "9", "upstream": ""})
            policy = json.load(open(out["policy"]))
            self.assertEqual(policy["max_cost_per_call_usd"], 9.0)
            self.assertTrue(os.path.exists(out["config"]))
            # empty answers = defaults, must not prompt (the --yes path)
            out2 = first_run_wizard(d, {}, ask=lambda prompt: (_ for _ in ()).throw(AssertionError("prompted")))
            self.assertTrue(os.path.exists(out2["policy"]))

    def test_http_metrics_ratelimit_routing(self):
        seen = []
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        class Up(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                seen.append(self.path)
                body = b'{"jsonrpc":"2.0","id":1,"result":"ok"}'
                self.send_response(200); self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body)
        up = ThreadingHTTPServer(("127.0.0.1", 0), Up)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        with tempfile.TemporaryDirectory() as d:
            routes = [{"match": "search_*", "upstream": f"http://127.0.0.1:{up.server_address[1]}/routed"}]
            srv = serve("http://127.0.0.1:9/mcp", port=0, routes=routes, rate_limit=3, policy={"tools": {"search_web": "allow"}},
                        audit_path=os.path.join(d, "a.jsonl"),
                        approvals_path=os.path.join(d, "ap.txt"), approve_timeout=0.2)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{srv.server_address[1]}"
            def post(obj):
                req = urllib.request.Request(base + "/mcp", data=json.dumps(obj).encode(),
                                             headers={"Content-Type": "application/json"})
                try:
                    with urllib.request.urlopen(req, timeout=5) as r: return r.status, json.loads(r.read())
                except urllib.error.HTTPError as e: return e.code, json.loads(e.read())
            msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "search_web", "arguments": {}, "_meta": {"scope": "read"}}}
            self.assertEqual(post(msg)[0], 200)
            self.assertEqual(seen, ["/routed"])  # routed, default upstream is dead
            with urllib.request.urlopen(base + "/metrics", timeout=5) as r:
                self.assertIn("mcpguard_calls_total", r.read().decode())
            post(msg); post(msg)
            self.assertEqual(post(msg)[0], 429)  # 4th request over limit 3
            srv.shutdown(); up.shutdown()

    def test_install_files_exist(self):
        root = os.path.join(os.path.dirname(__file__), "..")
        for name in ("install.sh", "install.ps1", "uninstall.sh", "uninstall.ps1",
                     "pyproject.toml", "docs/install.md", "docs/migration.md",
                     "docs/troubleshooting.md"):
            self.assertTrue(os.path.exists(os.path.join(root, name)), name)

if __name__ == "__main__":
    unittest.main()
