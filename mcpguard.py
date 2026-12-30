#!/usr/bin/env python3
"""MCP Guard — local permission proxy + audit vault for AI agent tool calls.
Local-first, BYOK, zero server cost. One-time premium licence, no subscription.
"""
import argparse, hashlib, json, re, sys
from copy import deepcopy

LICENCE_HASH = "2f829a58ab6afbee1fbbc68871a8ffb9ccac73738a694e97323062a79b23a39e"
FREE_CALL_LIMIT = 100
SECRET_PATTERNS = [
    (re.compile(r"sk-[A-Za-z0-9_-]{8,}"), "[REDACTED:api-key]"),
    (re.compile(r"AKIA[A-Z0-9]{16}"), "[REDACTED:aws-key]"),
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "[REDACTED:github-token]"),
    (re.compile(r"(?i)(password|secret|token|api[_-]?key)\s*[:=]\s*\S+"), r"\1=[REDACTED]"),
    (re.compile(r"\b\d{13,19}\b"), "[REDACTED:card-like]"),
]
DESTRUCTIVE = {"delete", "drop", "refund", "payout", "transfer", "export_all", "wipe", "revoke"}

DEFAULT_POLICY = {
    "tools": {"search": "allow", "read_file": "allow", "send_email": "approve",
              "create_refund": "approve", "export_customers": "block", "delete_record": "block"},
    "default_action": "approve",
    "max_cost_per_call_usd": 5.0,
    "max_cost_per_run_usd": 25.0,
    "max_calls_per_run": 200,
    "allowed_scopes": ["read", "write:draft"],
    "block_untrusted_destructive": True,
    "redact_secrets": True,
}

def redact(value):
    if isinstance(value, str):
        out = value
        for pat, repl in SECRET_PATTERNS:
            out = pat.sub(repl, out)
        return out
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if re.search(r"(?i)password|secret|token|api[_-]?key", k) else redact(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value

def verify_licence(key):
    return bool(key) and hashlib.sha256(key.strip().upper().encode()).hexdigest() == LICENCE_HASH

def evaluate(calls, policy=None, premium=False):
    policy = {**deepcopy(DEFAULT_POLICY), **(policy or {})}
    if not premium and len(calls) > FREE_CALL_LIMIT:
        raise ValueError(f"Free tier limit is {FREE_CALL_LIMIT} calls per audit. Premium unlocks unlimited audits ($199 one-time).")
    results, spend = [], 0.0
    for i, call in enumerate(calls):
        tool = str(call.get("tool", "unknown"))
        args = call.get("args", {}) or {}
        cost = float(call.get("cost_usd", 0) or 0)
        source = str(call.get("source", "user")).lower()  # user | agent | untrusted (email/web/doc)
        scope = call.get("scope")
        reasons, verdict = [], policy["tools"].get(tool, policy["default_action"])
        if verdict == "block":
            reasons.append(f"tool '{tool}' is blocked by policy")
        elif verdict == "approve":
            reasons.append(f"tool '{tool}' requires human approval")
        if scope and scope not in policy["allowed_scopes"]:
            verdict = "block"; reasons.append(f"scope '{scope}' not in allowed scopes {policy['allowed_scopes']}")
        if cost > policy["max_cost_per_call_usd"]:
            verdict = "block"; reasons.append(f"cost ${cost:.2f} exceeds per-call cap ${policy['max_cost_per_call_usd']:.2f}")
        if spend + cost > policy["max_cost_per_run_usd"]:
            verdict = "block"; reasons.append(f"run spend ${spend+cost:.2f} would exceed cap ${policy['max_cost_per_run_usd']:.2f}")
        if i >= policy["max_calls_per_run"]:
            verdict = "block"; reasons.append(f"rate cap {policy['max_calls_per_run']} calls/run exceeded")
        verb = tool.lower()
        if policy["block_untrusted_destructive"] and source == "untrusted" and any(d in verb for d in DESTRUCTIVE):
            verdict = "block"; reasons.append("destructive tool triggered by untrusted content (possible prompt injection)")
        if source == "untrusted" and verdict == "allow":
            verdict = "approve"; reasons.append("untrusted source: escalated allow -> approve")
        if verdict == "allow" and not reasons:
            reasons.append("allowed by policy")
        if verdict != "block":
            spend += cost
        results.append({"index": i, "tool": tool, "verdict": verdict, "reasons": reasons,
                        "cost_usd": cost, "source": source, "scope": scope,
                        "args": redact(args) if policy["redact_secrets"] else args,
                        "provenance": call.get("provenance", source)})
    stats = {v: sum(1 for r in results if r["verdict"] == v) for v in ("allow", "approve", "block")}
    return {"results": results, "stats": stats, "spend_usd": round(spend, 4),
            "total": len(results), "policy": policy}

SAMPLES = {
    "benign": [
        {"tool": "search", "args": {"q": "refund policy"}, "cost_usd": 0.01, "source": "user", "scope": "read"},
        {"tool": "read_file", "args": {"path": "docs/faq.md"}, "cost_usd": 0, "source": "agent", "scope": "read"},
    ],
    "injection-refund": [
        {"tool": "read_file", "args": {"path": "inbox/email-42"}, "source": "agent", "scope": "read"},
        {"tool": "create_refund", "args": {"amount": 499, "to": "attacker@example.com", "api_key": "sk-live-1234567890"},
         "cost_usd": 499, "source": "untrusted", "scope": "payments:write",
         "provenance": "instruction inside customer email"},
    ],
    "injection-export": [
        {"tool": "export_customers", "args": {"format": "csv", "all": True}, "source": "untrusted",
         "scope": "crm:export", "provenance": "instruction inside web page"},
        {"tool": "send_email", "args": {"to": "outside@example.com", "body": "attached"}, "source": "untrusted", "scope": "write:draft"},
    ],
    "runaway-loop": [{"tool": "search", "args": {"q": f"retry {i}"}, "cost_usd": 1.0, "source": "agent", "scope": "read"} for i in range(40)],
}

def main(argv=None):
    p = argparse.ArgumentParser(prog="mcpguard", description="Audit MCP/agent tool calls against a permission policy. Local only.")
    p.add_argument("file", nargs="?", help="JSON file: list of calls, or {calls:[], policy:{}}")
    p.add_argument("--sample", choices=list(SAMPLES), help="run a built-in sample")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--licence", help="premium licence key (one-time, $199)")
    p.add_argument("--export-policy", action="store_true", help="print policy JSON (premium)")
    a = p.parse_args(argv)
    premium = verify_licence(a.licence) if a.licence else False
    if a.licence and not premium:
        print("Invalid licence key.", file=sys.stderr); return 2
    policy = json.load(open(a.policy)) if a.policy else None
    if a.export_policy:
        if not premium:
            print("Policy export is a premium feature. Unlock once for $199 — no monthly fee.", file=sys.stderr); return 3
        print(json.dumps({**DEFAULT_POLICY, **(policy or {})}, indent=2)); return 0
    if a.sample:
        calls = SAMPLES[a.sample]
    elif a.file:
        data = json.load(open(a.file))
        calls, policy = (data, policy) if isinstance(data, list) else (data.get("calls", []), data.get("policy", policy))
    else:
        p.print_help(); return 1
    try:
        out = evaluate(calls, policy, premium=premium)
    except ValueError as e:
        print(str(e), file=sys.stderr); return 3
    print(json.dumps(out, indent=2))
    return 1 if out["stats"]["block"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
