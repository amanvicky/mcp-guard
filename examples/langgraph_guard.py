# LangGraph: put a guard node before the tool node.
import json, sys
sys.path.insert(0, "/path/to/mcp-guard")
from mcpguard import evaluate

POLICY = json.load(open("examples/policy.json"))

def guard_node(state):
    calls = [{"tool": c["name"], "args": c.get("args", {}),
              "source": state.get("source", "agent")} for c in state["tool_calls"]]
    audit = evaluate(calls, POLICY)
    blocked = [r for r in audit["results"] if r["verdict"] == "block"]
    if blocked:
        return {"blocked": blocked, "messages": [("system", "tool call blocked by policy")]}
    return state
