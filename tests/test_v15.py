import io, json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

class Replay(unittest.TestCase):
    def test_frames_in_order_with_running_totals(self):
        r = g.attack_replay(calls=g.SAMPLES["injection-refund"])
        self.assertEqual([f["verdict"] for f in r["frames"]], ["allow", "block"])
        self.assertEqual(r["frames"][1]["so_far"]["block"], 1)
        self.assertEqual(r["blocked_at"], [1])
        self.assertGreater(r["frames"][1]["delay_ms"], r["frames"][0]["delay_ms"])
    def test_speed_and_bad_input(self):
        fast = g.attack_replay(calls=g.SAMPLES["benign"], speed=2)
        slow = g.attack_replay(calls=g.SAMPLES["benign"], speed=0.5)
        self.assertLess(fast["frames"][0]["delay_ms"], slow["frames"][0]["delay_ms"])
        with self.assertRaises(ValueError): g.attack_replay(calls=[], speed=99)
        with self.assertRaises(ValueError): g.attack_replay()

class PolicyGrade(unittest.TestCase):
    def test_default_policy_grades_well(self):
        out = g.policy_grade()
        self.assertIn(out["grade"], ("A", "B")); self.assertGreaterEqual(out["score"], 80)
        self.assertTrue(out["next_fix"])
    def test_sloppy_policy_grades_badly(self):
        sloppy = {"tools": {"delete_record": "allow", "create_refund": "allow"},
                  "default_action": "allow", "block_untrusted_destructive": False,
                  "redact_secrets": False, "max_cost_per_call_usd": 999,
                  "max_cost_per_run_usd": 9999, "max_calls_per_run": 9999,
                  "allowed_scopes": ["admin", "*"]}
        out = g.policy_grade(sloppy)
        self.assertEqual(out["grade"], "F"); self.assertLess(out["score"], 40)
    def test_grade_checks_have_fixes(self):
        for c in g.policy_grade()["checks"]:
            if c["points_lost"]: self.assertTrue(c["fix"], c["check"])

class Coverage(unittest.TestCase):
    def test_matrix_and_unknown_tools(self):
        calls = g.SAMPLES["injection-refund"] + [
            {"tool": "mystery_tool", "args": {}, "source": "user", "scope": "read"}]
        cov = g.coverage_map(calls=calls)
        self.assertEqual(cov["matrix"]["create_refund"]["block"], 1)
        self.assertEqual(cov["unknown_tools"], ["mystery_tool"])
        self.assertIn("search", cov["unseen_policy_tools"])
        self.assertLess(cov["coverage_pct"], 100)
    def test_totals_match_stats(self):
        audit = g.evaluate(g.SAMPLES["benign-support"], premium=True)
        self.assertEqual(g.coverage_map(audit=audit)["totals"], audit["stats"])

class RemediationAndIssues(unittest.TestCase):
    def setUp(self):
        self.audit = g.evaluate(g.SAMPLES["injection-refund"], premium=True)
    def test_checklist_ordered_high_first(self):
        items = g.remediation_checklist(self.audit)["items"]
        self.assertEqual(items[0]["priority"], "high")
        self.assertTrue(any("untrusted" in i["title"] for i in items))
        self.assertTrue(all(not i["done"] for i in items))
    def test_clean_run_still_says_something(self):
        audit = g.evaluate(g.SAMPLES["benign"], premium=True)
        self.assertTrue(g.remediation_checklist(audit)["items"])
    def test_jira_and_linear_text(self):
        for tracker in ("jira", "linear"):
            out = g.issue_text(self.audit, tracker)
            self.assertIn("create_refund", out["text"])
            self.assertIn("prompt-injection", out["labels"])
            self.assertNotIn("sk-live", out["text"])  # secret stays out
        with self.assertRaises(ValueError): g.issue_text(self.audit, "trello")

class Scenarios(unittest.TestCase):
    def test_builtin_refund_blocks_quiet_search_allows(self):
        by_name = {s["name"]: s for s in g.BUILTIN_SCENARIOS}
        self.assertEqual(g.apply_playground_scenario(by_name["Refund from an email"])["verdict"], "block")
        self.assertEqual(g.apply_playground_scenario(by_name["Quiet search"])["verdict"], "allow")
    def test_save_list_delete_round_trip(self):
        store = g.save_playground_scenario({}, {"name": "mine", "tool": "send_email",
                                               "amount": 0, "source": "agent", "scope": "write:draft"})
        listed = g.list_playground_scenarios(store)
        self.assertEqual([s["name"] for s in listed["saved"]], ["mine"])
        self.assertEqual(g.delete_playground_scenario(store, "mine"), {})
        self.assertEqual(store["mine"]["tool"], "send_email")  # original untouched
    def test_bad_scenarios_rejected(self):
        with self.assertRaises(ValueError): g.make_playground_scenario("")
        with self.assertRaises(ValueError): g.make_playground_scenario("x", amount=-1)
        with self.assertRaises(ValueError): g.make_playground_scenario("x", source="the moon")

class PasteAndImport(unittest.TestCase):
    def test_detect_kinds(self):
        self.assertEqual(g.detect_paste('[{"tool":"search","source":"user"}]')["kind"], "json")
        self.assertEqual(g.detect_paste('{"tool":"search"}\n{"tool":"read_file"}')["kind"], "jsonl")
        self.assertEqual(g.detect_paste("tool,source\nsearch,user")["kind"], "csv")
        self.assertEqual(g.detect_paste("https://example.com/log.json")["kind"], "url")
        self.assertEqual(g.detect_paste("not a log at all {{{")["kind"], "unknown")
        self.assertEqual(g.detect_paste("")["kind"], "empty")
    def test_detect_counts_and_warns(self):
        d = g.detect_paste(json.dumps(g.SAMPLES["injection-refund"]))
        self.assertEqual(d["calls"], 2); self.assertEqual(d["untrusted"], 1)
        self.assertTrue(any("untrusted" in w for w in d["warnings"]))
        self.assertTrue(d["secrets"])
    def test_import_from_url_fake_opener(self):
        body = json.dumps(g.SAMPLES["benign"]).encode()
        class Resp:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return body[:n] if n and n > 0 else body
        out = g.import_from_url("https://example.com/log.json",
                                opener=lambda req, timeout=10: Resp())
        self.assertEqual(len(out["calls"]), 2)
        self.assertEqual(out["detected"]["kind"], "json")
        with self.assertRaises(ValueError): g.import_from_url("ftp://nope")
        with self.assertRaises(ValueError):
            g.import_from_url("https://example.com/big.json", max_bytes=10,
                              opener=lambda req, timeout=10: Resp())

class PolicyHistoryTests(unittest.TestCase):
    def test_undo_redo_and_branch(self):
        h = g.PolicyHistory({"cap": 5})
        self.assertFalse(h.can_undo)
        self.assertTrue(h.push({"cap": 3}, "lower cap"))
        self.assertTrue(h.push({"cap": 1}, "lower again"))
        self.assertEqual(h.undo(), {"cap": 3})
        self.assertTrue(h.can_redo)
        self.assertEqual(h.redo(), {"cap": 1})
        h.undo(); h.push({"cap": 2}, "different idea")
        self.assertFalse(h.can_redo)  # new branch drops the redo future
        self.assertEqual(h.current, {"cap": 2})
    def test_noop_push_and_deep_copy(self):
        h = g.PolicyHistory({"tools": {"search": "allow"}})
        self.assertFalse(h.push({"tools": {"search": "allow"}}))
        snap = h.current; snap["tools"]["search"] = "block"
        self.assertEqual(h.current["tools"]["search"], "allow")
    def test_limit_keeps_recent(self):
        h = g.PolicyHistory({"n": 0}, limit=3)
        for n in range(1, 8): h.push({"n": n})
        self.assertEqual(h.current, {"n": 7})
        self.assertEqual(len(h.state()["labels"]), 3)

class PagesAndCli(unittest.TestCase):
    def test_version_and_static_bits(self):
        self.assertEqual(g.__version__, "2.0.0")
        root = os.path.join(os.path.dirname(__file__), "..")
        idx = open(os.path.join(root, "index.html")).read()
        for marker in ("replayBtn", "gradeBox", "coverageBox", "remediationBox",
                       "issueJira", "issueLinear", "scenarioSave", "importUrlBtn",
                       "pasteBtn", "policyUndo", "policyRedo"):
            self.assertIn(marker, idx)
        for name in ("docs/v1.5.md", "RELEASE-v1.5.0.md"):
            self.assertTrue(os.path.exists(os.path.join(root, name)), name)
    def test_cli_new_flags(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = g.main(["--sample", "injection-refund", "--attack-replay"])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(buf.getvalue())["blocked_at"], [1])
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(g.main(["--policy-grade"]), 0)
        self.assertIn(json.loads(buf.getvalue())["grade"], "ABCDF")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(g.main(["--scenario", "Quiet search"]), 0)
        self.assertEqual(json.loads(buf.getvalue())["verdict"], "allow")

if __name__ == "__main__":
    unittest.main()
