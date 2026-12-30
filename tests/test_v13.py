import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

class V13(unittest.TestCase):
    def test_tour(self):
        t=g.guided_tour(); self.assertEqual(t["total"],6)
        self.assertTrue(all(s["target"].startswith("#") for s in t["steps"]))
    def test_sample_data(self):
        sets=g.sample_data(); self.assertEqual(len(sets),3)
        calls=g.sample_data("support-day"); self.assertEqual(len(calls),5)
        audit=g.evaluate(calls); self.assertEqual(audit["stats"]["block"],1)
        with self.assertRaises(ValueError): g.sample_data("nope")
    def test_recommend(self):
        rec=g.recommend_policy(g.sample_data("support-day"))
        self.assertEqual(rec["policy"]["tools"]["create_refund"],"block")
        self.assertEqual(rec["policy"]["tools"]["search"],"allow")
        self.assertNotIn("payments:write",rec["policy"]["allowed_scopes"])
        self.assertLess(rec["policy"]["max_cost_per_call_usd"],50)
        self.assertTrue(rec["notes"] and rec["warning"])
    def test_autofix_and_explain(self):
        audit=g.evaluate(g.SAMPLES["injection-refund"])
        fixes=g.autofix_suggestions(audit)
        self.assertEqual(fixes["blocked"],1)
        self.assertIn("Keep the block",fixes["fixes"][0]["try"])
        blocked=[r for r in audit["results"] if r["verdict"]=="block"][0]
        self.assertIn("never ran",g.explain_verdict(blocked))
        allowed=[r for r in audit["results"] if r["verdict"]=="allow"][0]
        self.assertIn("can run",g.explain_verdict(allowed))
        self.assertEqual(g.autofix_suggestions(g.evaluate(g.SAMPLES["benign"]))["blocked"],0)
    def test_tables(self):
        audit=g.evaluate(g.SAMPLES["injection-refund"])
        notion=g.export_table_csv(audit,"notion"); sheets=g.export_table_csv(audit,"sheets")
        self.assertTrue(notion.startswith("Name,Verdict"))
        self.assertTrue(sheets.startswith("index,tool,verdict"))
        self.assertIn("create_refund",notion); self.assertIn("Plain",notion.splitlines()[0])
        with self.assertRaises(ValueError): g.export_table_csv(audit,"excel")
    def test_invite(self):
        inv=g.team_invite("Priya","operator")
        self.assertIn("approve",inv["can"]); self.assertNotIn("edit_policy",inv["can"])
        with self.assertRaises(ValueError): g.team_invite("","viewer")
        with self.assertRaises(ValueError): g.team_invite("Sam","boss")
    def test_usage(self):
        u=g.usage_stats(g.evaluate(g.SAMPLES["injection-refund"]),{"audits_run":2,"calls_checked":10,"blocked":1})
        self.assertEqual(u["audits_run"],3); self.assertEqual(u["blocked"],2)
        self.assertIn("machine",u["stored"])
    def test_recover(self):
        r=g.recover_input('[{"tool":"search","source":"user",},]')
        self.assertEqual(r["calls"][0]["tool"],"search"); self.assertTrue(r["fixes"])
        r=g.recover_input('{"tool":"search"}\nnot json\n{"tool":"read_file"}')
        self.assertEqual(len(r["calls"]),2)
        r=g.recover_input("[{'tool':'search'}]")
        self.assertEqual(r["calls"][0]["tool"],"search")
        r=g.recover_input('[{"tool":"search","args":{"q":"x"}')
        self.assertEqual(r["calls"][0]["tool"],"search")
        with self.assertRaises(ValueError): g.recover_input("hello there")
    def test_pwa_files(self):
        root=os.path.join(os.path.dirname(__file__),"..")
        manifest=json.load(open(os.path.join(root,"manifest.webmanifest")))
        self.assertEqual(manifest["short_name"],"mcp-guard")
        sw=open(os.path.join(root,"sw.js")).read()
        self.assertIn("mcp-guard-v1.4.0",sw); self.assertIn("index.html",sw)
        html=open(os.path.join(root,"index.html")).read()
        for marker in ("manifest.webmanifest","tourBtn","sampleData","recommendBtn","autofix","exportNotion","inviteBtn","usageStats"):
            self.assertIn(marker,html)
        js=open(os.path.join(root,"app.js")).read()
        for marker in ("explainVerdict","recommendFromLog","recoverText","serviceWorker"):
            self.assertIn(marker,js)
    def test_version(self):
        self.assertEqual(g.__version__,"1.4.0")
if __name__=="__main__":
    unittest.main()
