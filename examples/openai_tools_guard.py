# OpenAI tools: check proposed tool_calls before you run any of them.
import json, sys
sys.path.insert(0, "/path/to/mcp-guard")
from mcpguard import evaluate, parse_input

POLICY = json.load(open("examples/policy.json"))

def check(response_json_text):
    calls, _ = parse_input(response_json_text)   # tool_calls picked up as-is
    audit = evaluate(calls, POLICY)
    for r in audit["results"]:
        if r["verdict"] == "block":
            raise PermissionError(f"{r['tool']}: {'; '.join(r['reasons'])}")
        if r["verdict"] == "approve":
            print(f"needs a human: {r['tool']} - {'; '.join(r['reasons'])}")
    return audit
