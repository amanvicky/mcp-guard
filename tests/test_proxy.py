import json, os, sys, tempfile, unittest
sys.path.insert(0, ".")
from mcpguard import diff_policies, policy_version, can, tail_audit, report_html, evaluate, SAMPLES, DEFAULT_POLICY
from proxy import Proxy, call_from_params

ECHO = [sys.executable, "-c",
        "import sys\nfor line in sys.stdin:\n    sys.stdout.write(line); sys.stdout.flush()\n"]

class T(unittest.TestCase):
    def make(self):
        d = tempfile.mkdtemp()
        return Proxy(ECHO, audit_path=os.path.join(d, "audit.jsonl"),
                     approvals_path=os.path.join(d, "approvals.txt"), approve_timeout=0.3), d

    def test_blocked_call_not_forwarded(self):
        px, d = self.make()
        line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "export_customers", "arguments": {},
                                      "_meta": {"source": "untrusted", "scope": "crm:export"}}})
        self.assertIsNone(px.handle_client_line(line))
        entries = list(tail_audit(os.path.join(d, "audit.jsonl")))
        self.assertEqual(entries[0]["final_verdict"], "block")
        px.proc.kill()

    def test_allowed_and_passthrough(self):
        px, d = self.make()
        ok = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                         "params": {"name": "search", "arguments": {"q": "x"},
                                    "_meta": {"scope": "read"}}})
        self.assertEqual(px.handle_client_line(ok), ok)
        other = json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        self.assertEqual(px.handle_client_line(other), other)
        px.proc.kill()

    def test_approval_timeout_blocks(self):
        px, d = self.make()
        line = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "tools/call",
                           "params": {"name": "send_email", "arguments": {},
                                      "_meta": {"scope": "write:draft"}}})
        self.assertIsNone(px.handle_client_line(line))
        px.proc.kill()

    def test_call_from_params_cost(self):
        c = call_from_params({"name": "create_refund", "arguments": {"amount": 42}})
        self.assertEqual(c["cost_usd"], 42)

    def test_diff_and_version(self):
        new = {**DEFAULT_POLICY, "version": "v2",
               "tools": {**DEFAULT_POLICY["tools"], "send_email": "block"}}
        changes = diff_policies(DEFAULT_POLICY, new)
        self.assertTrue(any("send_email" in c for c in changes))
        self.assertNotEqual(policy_version(DEFAULT_POLICY)["hash"], policy_version(new)["hash"])

    def test_roles(self):
        self.assertTrue(can("viewer", "audit"))
        self.assertFalse(can("viewer", "approve"))
        self.assertTrue(can("admin", "edit_policy"))
        self.assertFalse(can("nobody", "audit"))

    def test_html_report(self):
        a = evaluate(SAMPLES["injection-refund"])
        free = report_html(a); full = report_html(a, premium=True)
        self.assertIn("Print / save as PDF", free)
        self.assertNotIn("create_refund</td>", free)
        self.assertIn("create_refund", full)

if __name__ == "__main__":
    unittest.main()
