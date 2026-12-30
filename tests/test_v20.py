import io, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

CALLS = [
    {"tool": "search", "args": {"q": "hours"}, "source": "user", "scope": "read",
     "agent": "research", "session": "s1", "user": "priya"},
    {"tool": "send_email", "args": {"to": "customer@example.com"}, "source": "agent",
     "scope": "write:draft", "agent": "support", "session": "s2", "user": "lee"},
    {"tool": "create_refund", "args": {"amount": 499, "api_key": "sk-live-1234567890"},
     "cost_usd": 499, "source": "untrusted", "scope": "payments:write",
     "agent": "support", "session": "s2", "user": "lee",
     "provenance": "instruction inside customer email"},
]

class Monitor(unittest.TestCase):
    def test_snapshot_only_new_and_pending(self):
        entries = [{"tool": "search", "verdict": "allow"},
                   {"tool": "send_email", "verdict": "approve"},
                   {"tool": "create_refund", "final_verdict": "block",
                    "reasons": ["untrusted"], "agent": "support", "session": "s2"}]
        snap = g.monitor_snapshot(entries, since=1)
        self.assertEqual([e["tool"] for e in snap["new"]],
                         ["send_email", "create_refund"])
        self.assertEqual(snap["stats"], {"allow": 1, "approve": 1, "block": 1})
        self.assertEqual(snap["pending_approvals"], 1)
        self.assertEqual(snap["next_since"], 3)
        again = g.monitor_snapshot(entries, since=snap["next_since"])
        self.assertEqual(again["new_count"], 0)

    def test_rotation_and_decided_not_pending(self):
        entries = [{"tool": "send_email", "verdict": "approve", "decision": "approved"}]
        snap = g.monitor_snapshot(entries, since=99)
        self.assertTrue(snap["rotated"])
        self.assertEqual(snap["new_count"], 1)
        self.assertEqual(snap["pending_approvals"], 0)

    def test_poll_file_bad_lines_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            missing = g.poll_audit_file(path)
            self.assertTrue(missing["missing"]); self.assertEqual(missing["total"], 0)
            with open(path, "w") as f:
                f.write('{"tool": "search", "verdict": "allow"}\n')
                f.write('{"tool": "half-written\n')
                f.write('{"tool": "create_refund", "verdict": "block"}\n')
            snap = g.poll_audit_file(path, since=1)
            self.assertEqual(snap["bad_lines"], 1)
            self.assertEqual([e["tool"] for e in snap["new"]], ["create_refund"])

class CiBadge(unittest.TestCase):
    CASES = {"cases": [
        {"name": "refund from email is blocked",
         "call": {"tool": "create_refund", "args": {"amount": 499}, "cost_usd": 499,
                  "source": "untrusted", "scope": "payments:write"}, "expect": "block"},
        {"name": "plain search is fine",
         "call": {"tool": "search", "source": "user", "scope": "read"}, "expect": "allow"}]}

    def test_badge_pass_and_workflow(self):
        out = g.ci_policy_badge(self.CASES)
        self.assertEqual((out["passed"], out["total"], out["exit_code"]), (2, 2, 0))
        self.assertIn("policy tests 2/2", out["markdown"])
        self.assertIn("<svg", out["svg"])
        self.assertIn("--test-policy", out["workflow"])
        self.assertIn("--ci-badge", g.snippet("policy-ci"))

    def test_badge_failure_is_red_and_exit_1(self):
        bad = {"cases": [{"name": "wrong", "call": {"tool": "search", "source": "user",
                          "scope": "read"}, "expect": "block"}]}
        out = g.ci_policy_badge(bad)
        self.assertEqual(out["exit_code"], 1)
        self.assertIn("b00020", out["markdown"])

class GraphAndBlast(unittest.TestCase):
    def setUp(self):
        self.audit = g.evaluate(CALLS, premium=True)

    def test_graph_nodes_edges_svg(self):
        graph = g.session_graph(audit=self.audit)
        self.assertEqual({a["name"] for a in graph["agents"]}, {"research", "support"})
        self.assertEqual({s["name"] for s in graph["sessions"]}, {"s1", "s2"})
        edge = [e for e in graph["edges"]
                if e["kind"] == "session-tool" and e["to"] == "create_refund"][0]
        self.assertEqual(edge["worst"], "block")
        self.assertIn("<svg", graph["svg"])
        self.assertIn("create_refund (1)", graph["svg"])
        with self.assertRaises(ValueError):
            g.session_graph()

    def test_agent_carried_through_evaluate(self):
        self.assertEqual(self.audit["results"][2]["agent"], "support")
        self.assertEqual(g.evaluate(g.SAMPLES["benign"], premium=True)
                         ["results"][0]["agent"], "main")

    def test_blast_guard_off(self):
        out = g.blast_radius(calls=CALLS)
        self.assertEqual(out["scope"], "guard-off")
        self.assertEqual([r["tool"] for r in out["newly_allowed"]],
                         ["send_email", "create_refund"])
        self.assertEqual(out["extra_spend_usd"], 499)
        self.assertEqual(out["destructive"], 1)
        self.assertEqual(out["untrusted"], 1)
        self.assertIn("api-key", out["secrets_in_args"])
        self.assertEqual(out["sessions_touched"], ["s2"])
        self.assertEqual(out["agents_touched"], ["support"])
        self.assertGreater(out["risk_guarded"]["score"], out["risk_unguarded"]["score"])

    def test_blast_one_tool_and_index(self):
        out = g.blast_radius(calls=CALLS, tool="create_refund")
        self.assertEqual([r["tool"] for r in out["newly_allowed"]], ["create_refund"])
        by_index = g.blast_radius(calls=CALLS, index=2)
        self.assertEqual(by_index["scope"], "tool:create_refund")
        with self.assertRaises(ValueError):
            g.blast_radius(calls=CALLS, index=99)
        clean = g.blast_radius(calls=g.SAMPLES["benign"])
        self.assertEqual(clean["newly_allowed"], [])

class PhoneAndMarkdown(unittest.TestCase):
    def setUp(self):
        self.audit = g.evaluate(CALLS, premium=True)

    def test_phone_page_pending_only_and_escaped(self):
        out = g.approval_mobile_view(self.audit)
        self.assertEqual(out["pending"], 1)
        self.assertEqual(out["calls"][0]["tool"], "send_email")
        self.assertIn('name="viewport"', out["html"])
        self.assertIn("max-width:480px", out["html"])
        self.assertNotIn("sk-live", out["html"])

    def test_phone_page_empty_queue(self):
        audit = g.evaluate(g.SAMPLES["benign"], premium=True)
        out = g.approval_mobile_view(audit)
        self.assertEqual(out["pending"], 0)
        self.assertIn("Nothing waiting", out["html"])

    def test_markdown_and_obsidian(self):
        md = g.markdown_report(self.audit)
        self.assertIn("# mcp-guard audit", md)
        self.assertIn("`create_refund`", md)
        self.assertIn("- [ ]", md)
        self.assertNotIn("sk-live", md)
        ob = g.markdown_report(self.audit, obsidian=True)
        self.assertTrue(ob.startswith("---\n"))
        self.assertIn("tags: [mcp-guard, agent-safety]", ob)
        self.assertIn("[[create_refund]]", ob)
        self.assertIn("[!warning]", ob)

class SearchViewsPalette(unittest.TestCase):
    def setUp(self):
        self.audits = [
            {"label": "monday", "results": g.evaluate(CALLS, premium=True)["results"]},
            {"label": "tuesday", "results": g.evaluate(g.SAMPLES["benign"], premium=True)["results"]}]

    def test_search_across_audits_all_words(self):
        out = g.search_audits(self.audits, "refund untrusted")
        self.assertEqual(out["count"], 1)
        self.assertEqual(out["hits"][0]["audit"], "monday")
        self.assertEqual(out["hits"][0]["agent"], "support")
        self.assertEqual(g.search_audits(self.audits, "refund banana")["count"], 0)
        blocked = g.search_audits(self.audits, "", verdict="block")
        self.assertTrue(all(h["verdict"] == "block" for h in blocked["hits"]))
        self.assertTrue(g.search_audits(self.audits, "", limit=1)["truncated"])

    def test_saved_views_round_trip_and_validation(self):
        view = g.make_saved_view("Refunds from email",
                                 {"verdict": "block", "query": "refund", "junk": 1})
        self.assertNotIn("junk", view["filters"])
        store = g.save_view({}, view)
        listed = g.list_saved_views(store)
        self.assertEqual(listed["saved"][0]["name"], "Refunds from email")
        self.assertTrue(any(v["name"] == "Blocked only" for v in listed["builtin"]))
        with self.assertRaises(ValueError):
            g.make_saved_view("")
        with self.assertRaises(ValueError):
            g.make_saved_view("x", {"verdict": "maybe"})

    def test_command_palette_filter_and_rank(self):
        self.assertGreaterEqual(len(g.command_palette()["commands"]), 12)
        hits = g.command_palette("monitor")["commands"]
        self.assertEqual(hits[0]["id"], "monitor")
        self.assertEqual(g.command_palette("blast radius")["commands"][0]["id"], "blast")
        self.assertEqual(g.command_palette("zzzz")["commands"], [])

class PagesAndCli(unittest.TestCase):
    def test_version_and_static_bits(self):
        self.assertEqual(g.__version__, "2.0.0")
        root = os.path.join(os.path.dirname(__file__), "..")
        idx = open(os.path.join(root, "index.html")).read()
        for marker in ("monitorStart", "monitorDemo", "monitorFeed", "viewBtns",
                       "viewSave", "histSearch", "graphBox", "blastBox",
                       "mobileQueueBtn", "mobilePageBtn", "exportMd",
                       "exportObsidian", "ciBadgeBtn", "palette", "paletteInput"):
            self.assertIn(marker, idx)
        js = open(os.path.join(root, "app.js")).read()
        for marker in ("renderV20", "sessionGraph", "blastRadius", "monitorPoll",
                       "searchSavedAudits", "applyView", "ciBadge", "paletteOpen",
                       "approvalPhonePage", "markdownReport"):
            self.assertIn(marker, js)
        for name in ("docs/v2.0.md", "RELEASE-v2.0.0.md",
                     "examples/policy-tests-workflow.yml"):
            self.assertTrue(os.path.exists(os.path.join(root, name)), name)

    def test_cli_new_flags(self):
        import contextlib
        def run(args):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = g.main(args)
            return code, buf.getvalue()
        code, out = run(["--palette", "monitor"])
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["commands"][0]["id"], "monitor")
        code, out = run(["--saved-views"])
        self.assertEqual(code, 0); self.assertTrue(json.loads(out)["builtin"])
        code, out = run(["--ci-workflow"])
        self.assertEqual(code, 0); self.assertIn("--test-policy", out)
        code, out = run(["--sample", "injection-refund", "--blast-radius"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["extra_spend_usd"], 499)
        code, out = run(["--sample", "injection-refund", "--session-graph"])
        self.assertEqual(code, 1); self.assertIn("<svg", json.loads(out)["svg"])
        code, out = run(["--sample", "benign-support", "--approval-mobile"])
        self.assertEqual(code, 0); self.assertIn("waiting on a human", out)
        code, out = run(["--sample", "injection-refund", "--obsidian"])
        self.assertEqual(code, 1); self.assertIn("[[create_refund]]", out)
        code, out = run(["--sample", "injection-refund",
                         "--search-audits", "refund untrusted"])
        self.assertEqual(code, 0); self.assertEqual(json.loads(out)["count"], 1)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "audit.jsonl")
            with open(path, "w") as f:
                f.write('{"tool": "search", "verdict": "allow"}\n')
            code, out = run(["--monitor", path])
            self.assertEqual(code, 0)
            self.assertEqual(json.loads(out)["new_count"], 1)
        root = os.path.join(os.path.dirname(__file__), "..")
        code, out = run(["--ci-badge",
                         os.path.join(root, "examples", "policy-tests.json")])
        self.assertEqual(code, 0); self.assertIn("policy tests 3/3", out)

if __name__ == "__main__":
    unittest.main()
