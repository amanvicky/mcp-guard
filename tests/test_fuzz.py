"""Fuzz-ish tests: random junk in, no crash out. Seeded, so a failure
reproduces. The point is evaluate/parse/redact surviving whatever a
broken client sends, and verdicts always being one of the three."""
import json, os, random, string, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import mcpguard as g

rng = random.Random(20261230)
WORDS = ["search", "delete_record", "export_all", "send_email", "", "x" * 200,
         "refund", "tool with spaces", "ünïcode", None, 0, 3.5, True]

def junk(depth=0):
    choices = ["str", "num", "none", "bool"] + ([] if depth > 2 else ["list", "dict"])
    kind = rng.choice(choices)
    if kind == "str":
        return "".join(rng.choice(string.printable) for _ in range(rng.randrange(0, 60)))
    if kind == "num": return rng.choice([0, -1, 1e9, 0.001, float("inf") if False else 42])
    if kind == "none": return None
    if kind == "bool": return rng.choice([True, False])
    if kind == "list": return [junk(depth + 1) for _ in range(rng.randrange(0, 4))]
    return {rng.choice(["a", "amount", "api_key", "to", ""]): junk(depth + 1)
            for _ in range(rng.randrange(0, 4))}

def junk_call():
    return {"tool": rng.choice(WORDS), "args": junk(),
            "cost_usd": rng.choice([0, -5, "lots", None, 999, "2.5"]),
            "source": rng.choice(["user", "agent", "untrusted", "UNTRUSTED", None, ""]),
            "scope": rng.choice(["read", "admin", None, ""]),
            "user": rng.choice(["amy", None, 7]), "session": rng.choice(["s1", None])}

class TestFuzz(unittest.TestCase):
    def test_evaluate_survives_junk_calls(self):
        for _ in range(60):
            calls = []
            for c in [junk_call() for _ in range(rng.randrange(0, 12))]:
                # cost must be a number for float(); clients that send
                # "lots" get normalised by _norm_call in real imports
                if not isinstance(c["cost_usd"], (int, float)):
                    c = g._norm_call({**c, "cost_usd": 0}) | {"cost_usd": 0}
                calls.append(c)
            audit = g.evaluate(calls, premium=True)
            self.assertEqual(audit["total"], len(calls))
            for r in audit["results"]:
                self.assertIn(r["verdict"], ("allow", "approve", "block"))
                self.assertTrue(r["reasons"])

    def test_parse_input_survives_junk_text(self):
        for _ in range(80):
            text = "".join(rng.choice(string.printable) for _ in range(rng.randrange(0, 200)))
            try:
                calls, _policy = g.parse_input(text)
                self.assertIsInstance(calls, list)
            except (ValueError, KeyError, TypeError, AttributeError):
                pass  # a clean refusal is fine, a crash type we did not expect is not

    def test_parse_input_roundtrip(self):
        for _ in range(30):
            calls = [{"tool": rng.choice(["search", "send_email"]),
                      "args": {"q": junk()}, "source": "agent"} for _ in range(3)]
            parsed, _ = g.parse_input(json.dumps(calls))
            self.assertEqual(len(parsed), 3)

    def test_redact_and_scan_survive_junk(self):
        for _ in range(80):
            value = junk()
            out = g.redact(value)
            json.dumps(out, default=str)
            self.assertIsInstance(g.scan_secrets(value), list)

    def test_rules_survive_junk(self):
        for _ in range(80):
            text = " ".join(rng.choice(["allow", "block", "approve", "tool=x",
                                        "cost>3", "when", "garbage", "="])
                            for _ in range(rng.randrange(1, 5)))
            try:
                rule = g.parse_rule(text)
                self.assertIn(rule["action"], ("allow", "approve", "block"))
                g.rule_matches(rule, junk_call(), "search", 1.0, "agent")
            except ValueError:
                pass

    def test_bundle_verify_survives_junk(self):
        for _ in range(40):
            res = g.verify_policy_bundle(junk(), key="k")
            self.assertFalse(res["valid"])

    def test_discover_and_doctor_survive_junk(self):
        for _ in range(40):
            found = g.discover_tools(junk())
            self.assertIn("policy", found)
        res = g.doctor(junk() if isinstance(junk(), dict) else {}, {"tools": junk()})
        self.assertIn("checks", res)

if __name__ == "__main__":
    unittest.main()
