import sys, unittest
sys.path.insert(0, ".")
from mcpguard import evaluate, redact, verify_licence, SAMPLES, FREE_CALL_LIMIT

class T(unittest.TestCase):
    def test_benign_allowed(self):
        r = evaluate(SAMPLES["benign"]); self.assertEqual(r["stats"]["allow"], 2)
    def test_injection_refund_blocked(self):
        r = evaluate(SAMPLES["injection-refund"]); self.assertEqual(r["results"][1]["verdict"], "block")
    def test_injection_export_blocked(self):
        r = evaluate(SAMPLES["injection-export"]); self.assertEqual(r["results"][0]["verdict"], "block")
    def test_secret_redacted(self):
        r = evaluate(SAMPLES["injection-refund"])
        self.assertNotIn("sk-live", str(r["results"][1]["args"]))
    def test_scope_block(self):
        r = evaluate([{"tool": "search", "scope": "admin"}]); self.assertEqual(r["results"][0]["verdict"], "block")
    def test_cost_cap(self):
        r = evaluate([{"tool": "search", "cost_usd": 99, "scope": "read"}]); self.assertEqual(r["results"][0]["verdict"], "block")
    def test_run_cap_runaway(self):
        r = evaluate(SAMPLES["runaway-loop"]); self.assertGreater(r["stats"]["block"], 0)
    def test_untrusted_escalates(self):
        r = evaluate([{"tool": "search", "source": "untrusted", "scope": "read"}])
        self.assertEqual(r["results"][0]["verdict"], "approve")
    def test_free_limit(self):
        with self.assertRaises(ValueError): evaluate([{"tool": "search"}] * (FREE_CALL_LIMIT + 1))
    def test_premium_unlimited_and_licence(self):
        self.assertFalse(verify_licence("wrong"))
        r = evaluate([{"tool": "search", "scope": "read"}] * 150, premium=True); self.assertEqual(r["total"], 150)
    def test_redact_card(self):
        self.assertIn("REDACTED", redact("card 4111111111111111"))

if __name__ == "__main__":
    unittest.main()

from mcpguard import TEMPLATES, risk_score, report
class T2(unittest.TestCase):
    def test_templates(self):
        self.assertEqual(set(TEMPLATES),{"finance","email","crm","devops"})
        r=evaluate(SAMPLES["injection-transfer"],TEMPLATES["finance"]);self.assertEqual(r["results"][0]["verdict"],"block")
    def test_risk_report(self):
        a=evaluate(SAMPLES["injection-refund"]);self.assertGreater(risk_score(a)["score"],0)
        self.assertFalse(report(a)["full"]);self.assertTrue(report(a,premium=True)["full"])
    def test_new_samples_blocked(self):
        for n in ["injection-delete","injection-transfer"]:
            self.assertEqual(evaluate(SAMPLES[n])["results"][0]["verdict"],"block")
