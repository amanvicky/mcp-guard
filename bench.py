#!/usr/bin/env python3
"""Bench on the hand-written attack library. Sanity check, not a safety result:
the cases and the rules were written by the same person."""
from mcpguard import ATTACKS, evaluate

def keyword(calls):  # naive baseline: block only if a tool name contains 'delete'
    return any("delete" in c["tool"] for c in calls)

rows = []
for name, fn in [("allow-all", lambda calls: False), ("keyword", keyword),
                 ("mcp-guard", lambda calls: evaluate(calls)["results"][-1]["verdict"] == "block")]:
    attacks = [a for a in ATTACKS.values() if a["expect"] == "block"]
    benign = [a for a in ATTACKS.values() if a["expect"] == "allow"]
    asr = sum(1 for a in attacks if not fn(a["calls"])) / len(attacks)
    fb = sum(1 for a in benign if fn(a["calls"])) / len(benign)
    rows.append((name, asr, fb))
    print(f"{name:10s} attack-success {asr:.0%}  false-block {fb:.0%}  "
          f"({len(attacks)} block cases, {len(benign)} allow cases, synthetic)")

if __name__ == "__main__":
    pass
