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

from mcpguard import parse_input, detect_anomalies, group_sessions, approval_queue, apply_decisions, compliance_mapping, validate_policy, webhook_snippet, report as _report
class T3(unittest.TestCase):
    def test_parse_jsonl(self):
        calls,_=parse_input('{"tool":"search","scope":"read"}\n{"tool":"send_email","scope":"write:draft"}')
        self.assertEqual([c["tool"] for c in calls],["search","send_email"])
    def test_parse_csv(self):
        calls,_=parse_input('tool,scope,cost_usd\nsearch,read,0.5\nsend_email,write:draft,0')
        self.assertEqual(calls[0]["cost_usd"],0.5);self.assertEqual(calls[1]["tool"],"send_email")
    def test_parse_openai(self):
        calls,_=parse_input('{"choices":[{"message":{"tool_calls":[{"function":{"name":"create_refund","arguments":"{\\"amount\\": 10}"}}]}}]}')
        self.assertEqual(calls[0]["tool"],"create_refund");self.assertEqual(calls[0]["args"]["amount"],10)
    def test_parse_langchain(self):
        calls,_=parse_input('[{"tool":"search","tool_input":{"q":"x"}}]')
        self.assertEqual(calls[0]["args"]["q"],"x")
    def test_anomalies(self):
        calls=[{"tool":"search","scope":"read","cost_usd":1}]*12+[{"tool":"mystery_tool","scope":"read"}]
        types={a["type"] for a in detect_anomalies(calls)}
        self.assertIn("burst",types);self.assertIn("unusual_tool",types)
        spike=[{"tool":"create_refund","args":{"amount":a}} for a in (5,6,5,5000)]
        self.assertIn("amount_spike",{a["type"] for a in detect_anomalies(spike)})
    def test_sessions_and_approvals(self):
        a=evaluate([{"tool":"search","scope":"read","session":"s1"},{"tool":"send_email","scope":"write:draft","session":"s2"}])
        self.assertEqual(len(a["sessions"]),2);self.assertEqual(len(approval_queue(a)),1)
        d=apply_decisions(a,{1:"rejected"})
        self.assertEqual(d["pending_approvals"],0);self.assertEqual(d["final_stats"]["block"],1)
    def test_compliance_premium_only(self):
        a=evaluate(SAMPLES["benign"])
        self.assertNotIn("compliance",_report(a));self.assertIn("compliance",_report(a,premium=True))
        self.assertTrue(any(c["framework"]=="SOC 2" for c in compliance_mapping(a)["controls"]))
    def test_validate_and_webhook(self):
        self.assertFalse(validate_policy({"tools":{"x":"maybe"},"default_action":"approve"})["valid"])
        self.assertIn("webhook",webhook_snippet("slack"));self.assertIn("payload",webhook_snippet("generic"))
