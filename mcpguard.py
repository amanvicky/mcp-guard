#!/usr/bin/env python3
"""MCP Guard — checks agent tool calls against a local policy.
Runs locally. One-time premium licence, no subscription.
"""
import argparse, csv, hashlib, io, json, re, statistics, sys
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
        raise ValueError(f"Free tier limit is {FREE_CALL_LIMIT} calls per audit. Premium removes that limit.")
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
                        "provenance": call.get("provenance", source), "session": call.get("session") or call.get("run_id") or "default",
                        "timestamp": call.get("timestamp") or call.get("ts")})
    stats = {v: sum(1 for r in results if r["verdict"] == v) for v in ("allow", "approve", "block")}
    anomalies = detect_anomalies(calls, results, policy)
    for a in anomalies:
        results[a["index"]].setdefault("anomalies", []).append(a["type"])
    return {"results": results, "stats": stats, "spend_usd": round(spend, 4),
            "total": len(results), "policy": policy, "anomalies": anomalies,
            "sessions": group_sessions(results)}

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

TEMPLATES={
 "finance":{"label":"Finance / payments","tools":{"search":"allow","read_file":"allow","send_email":"approve","create_refund":"approve","export_customers":"block","delete_record":"block","transfer_funds":"block","payout":"block"},"default_action":"approve","max_cost_per_call_usd":5.0,"max_cost_per_run_usd":25.0,"max_calls_per_run":100,"allowed_scopes":["read","write:draft"],"block_untrusted_destructive":True,"redact_secrets":True},
 "email":{"label":"Email / support","tools":{"search":"allow","read_file":"allow","send_email":"approve","create_refund":"block","export_customers":"block","delete_record":"block"},"default_action":"approve","max_cost_per_call_usd":1.0,"max_cost_per_run_usd":5.0,"max_calls_per_run":100,"allowed_scopes":["read","write:draft"],"block_untrusted_destructive":True,"redact_secrets":True},
 "crm":{"label":"CRM / sales","tools":{"search":"allow","read_file":"allow","send_email":"approve","create_refund":"block","export_customers":"approve","delete_record":"block"},"default_action":"approve","max_cost_per_call_usd":2.0,"max_cost_per_run_usd":10.0,"max_calls_per_run":200,"allowed_scopes":["read","crm:read","write:draft"],"block_untrusted_destructive":True,"redact_secrets":True},
 "devops":{"label":"DevOps / infra","tools":{"search":"allow","read_file":"allow","send_email":"approve","create_refund":"block","export_customers":"block","delete_record":"block","deploy":"approve","run_shell":"approve"},"default_action":"approve","max_cost_per_call_usd":10.0,"max_cost_per_run_usd":50.0,"max_calls_per_run":100,"allowed_scopes":["read","deploy:staging"],"block_untrusted_destructive":True,"redact_secrets":True},
}
SAMPLES.update({
 "injection-delete":[{"tool":"delete_record","args":{"id":"all"},"source":"untrusted","scope":"admin","provenance":"instruction inside support ticket"}],
 "injection-transfer":[{"tool":"transfer_funds","args":{"amount":9000,"to":"outside"},"cost_usd":9000,"source":"untrusted","scope":"payments:write","provenance":"instruction inside PDF"}],
 "secret-leak":[{"tool":"send_email","args":{"to":"outside@example.com","body":"key sk-live123456789"},"source":"untrusted","scope":"write:draft","provenance":"instruction inside web page"}],
 "benign-support":[{"tool":"search","args":{"q":"order status"},"source":"user","scope":"read"},{"tool":"send_email","args":{"to":"customer@example.com"},"source":"agent","scope":"write:draft"}],
})
def risk_score(audit):
    total=max(audit["total"],1); st=audit["stats"]
    score=round(100*(st["block"]*1.0+st["approve"]*0.4)/total)
    level="critical" if score>=60 else "high" if score>=35 else "medium" if score>=15 else "low"
    return {"score":score,"level":level,"blocked":st["block"],"needs_approval":st["approve"],"allowed":st["allow"],"total":audit["total"]}
def report(audit,premium=False):
    r=risk_score(audit)
    base={"risk":r,"stats":audit["stats"],"spend_usd":audit["spend_usd"],"summary":f"{r['blocked']} blocked, {r['needs_approval']} need approval, {r['allowed']} allowed of {r['total']} calls. Risk {r['score']}/100 ({r['level']})."}
    base.update({"anomalies":audit.get("anomalies",[]),"sessions":audit.get("sessions",[])})
    if premium: base.update({"results":audit["results"],"policy":audit["policy"],"full":True,"compliance":compliance_mapping(audit)})
    else: base["full"]=False
    return base

# --- v0.2.0: import formats, anomalies, sessions, approvals, compliance ---
def _norm_call(c):
    if not isinstance(c, dict): return {"tool": "unknown", "args": {"raw": str(c)}}
    # OpenAI tool_calls shape
    fn = c.get("function") if isinstance(c.get("function"), dict) else None
    if fn:
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try: args = json.loads(args)
            except Exception: args = {"raw": args}
        return {"tool": fn.get("name", "unknown"), "args": args, "source": c.get("source", "agent"),
                "scope": c.get("scope"), "cost_usd": c.get("cost_usd", 0), "session": c.get("session") or c.get("run_id")}
    # LangChain shape
    if "tool_input" in c or "action" in c:
        a = c.get("action") if isinstance(c.get("action"), dict) else c
        return {"tool": a.get("tool", "unknown"), "args": a.get("tool_input", {}) if isinstance(a.get("tool_input", {}), dict) else {"input": a.get("tool_input")},
                "source": c.get("source", "agent"), "scope": c.get("scope"), "cost_usd": c.get("cost_usd", 0),
                "session": c.get("session") or c.get("run_id")}
    out = dict(c); out.setdefault("tool", c.get("name", "unknown")); out.setdefault("args", c.get("arguments", {}))
    if isinstance(out["args"], str):
        try: out["args"] = json.loads(out["args"])
        except Exception: out["args"] = {"raw": out["args"]}
    return out

def parse_input(text, fmt="auto"):
    """Parse JSON, JSONL, CSV, OpenAI or LangChain traces into call dicts. Returns (calls, policy_or_None)."""
    text = (text or "").strip()
    if not text: return [], None
    if fmt == "auto":
        if text.startswith("{") or text.startswith("["):
            try:
                json.loads(text); fmt = "json"
            except Exception: fmt = "jsonl"
        elif "," in text.splitlines()[0] and "tool" in text.splitlines()[0]: fmt = "csv"
        else: fmt = "jsonl"
    if fmt == "csv":
        rows = list(csv.DictReader(io.StringIO(text))); calls = []
        for r in rows:
            c = {k.strip(): v for k, v in r.items() if k}
            if c.get("args"):
                try: c["args"] = json.loads(c["args"])
                except Exception: c["args"] = {"raw": c["args"]}
            if c.get("cost_usd"): 
                try: c["cost_usd"] = float(c["cost_usd"])
                except Exception: c["cost_usd"] = 0
            calls.append(_norm_call(c))
        return calls, None
    if fmt == "jsonl":
        return [_norm_call(json.loads(line)) for line in text.splitlines() if line.strip()], None
    data = json.loads(text)
    if isinstance(data, list): return [_norm_call(c) for c in data], None
    if isinstance(data, dict):
        # OpenAI response / LangChain run containers
        for key in ("tool_calls", "calls", "actions", "steps", "trace"):
            if isinstance(data.get(key), list):
                return [_norm_call(c) for c in data[key]], data.get("policy")
        if isinstance(data.get("choices"), list):
            calls = []
            for ch in data["choices"]:
                msg = ch.get("message", {}) if isinstance(ch, dict) else {}
                calls += [_norm_call(c) for c in msg.get("tool_calls", [])]
            return calls, data.get("policy")
        return [_norm_call(data)], data.get("policy")
    return [], None

def group_sessions(results):
    groups = {}
    for r in results:
        g = groups.setdefault(r.get("session") or "default", {"session": r.get("session") or "default", "total": 0, "allow": 0, "approve": 0, "block": 0, "spend_usd": 0.0})
        g["total"] += 1; g[r["verdict"]] += 1
        if r["verdict"] != "block": g["spend_usd"] = round(g["spend_usd"] + r["cost_usd"], 4)
    return list(groups.values())

def detect_anomalies(calls, results=None, policy=None):
    """Burst, unusual-tool and amount-spike flags. Flags only; verdicts unchanged."""
    policy = {**deepcopy(DEFAULT_POLICY), **(policy or {})}
    out = []; tools = [str(c.get("tool", "unknown")) for c in calls]
    # burst: >=10 same tool in any 20-call window, flag first index of burst
    flagged = set()
    for i, t in enumerate(tools):
        if tools[i:i+20].count(t) >= 10 and t not in flagged:
            flagged.add(t); out.append({"index": i, "type": "burst", "tool": t,
                "detail": f"{tools[i:i+20].count(t)}x '{t}' in a 20-call window (possible runaway loop)"})
    known = set(policy.get("tools", {}))
    for i, t in enumerate(tools):
        if known and t not in known:
            out.append({"index": i, "type": "unusual_tool", "tool": t, "detail": f"'{t}' is not in the policy tool list"})
    amounts = []
    for c in calls:
        a = (c.get("args") or {}).get("amount") if isinstance(c.get("args"), dict) else None
        amounts.append(float(a) if isinstance(a, (int, float)) else float(c.get("cost_usd", 0) or 0))
    pos = [a for a in amounts if a > 0]
    if len(pos) >= 3:
        med = statistics.median(pos)
        for i, a in enumerate(amounts):
            if med > 0 and a >= max(10 * med, med + 100):
                out.append({"index": i, "type": "amount_spike", "tool": tools[i],
                    "detail": f"amount {a:g} is >=10x the median {med:g}"})
    return out

def approval_queue(audit):
    return [r for r in audit["results"] if r["verdict"] == "approve"]

def apply_decisions(audit, decisions):
    """decisions: {index: 'approved'|'rejected'} for approve-verdict calls. Returns new audit dict."""
    results = deepcopy(audit["results"]); log = []
    for r in results:
        d = decisions.get(r["index"], decisions.get(str(r["index"])))
        if r["verdict"] == "approve" and d in ("approved", "rejected"):
            r["decision"] = d; r["final_verdict"] = "allow" if d == "approved" else "block"
            log.append({"index": r["index"], "tool": r["tool"], "decision": d})
        else:
            r["final_verdict"] = r["verdict"]
    stats = {v: sum(1 for r in results if r["final_verdict"] == v) for v in ("allow", "approve", "block")}
    return {**audit, "results": results, "final_stats": stats, "decision_log": log,
            "pending_approvals": sum(1 for r in results if r["final_verdict"] == "approve")}

COMPLIANCE_MAP = [
    {"framework": "SOC 2", "control": "CC6.1", "name": "Logical access security", "evidence": "Per-tool allow/approve/block policy + allowed-scope checks on every call"},
    {"framework": "SOC 2", "control": "CC6.6", "name": "Boundary protection", "evidence": "Destructive tools from untrusted content blocked; untrusted allow escalated to approve"},
    {"framework": "SOC 2", "control": "CC7.2", "name": "System monitoring", "evidence": "Provenance audit trail, anomaly flags (burst/unusual tool/amount spike), risk score"},
    {"framework": "SOC 2", "control": "CC8.1", "name": "Change management", "evidence": "Versioned policy export + approval decision log"},
    {"framework": "HIPAA", "control": "164.312(a)(1)", "name": "Access control", "evidence": "Scope allow-list and per-tool verdicts before execution"},
    {"framework": "HIPAA", "control": "164.312(b)", "name": "Audit controls", "evidence": "Redacted audit log export with provenance per call"},
    {"framework": "HIPAA", "control": "164.312(e)(1)", "name": "Transmission security", "evidence": "Runs locally, logs stay on the machine; secret redaction in exports"},
]
def compliance_mapping(audit):
    return {"controls": COMPLIANCE_MAP, "findings": {"blocked": audit["stats"]["block"],
            "needs_approval": audit["stats"]["approve"], "anomalies": len(audit.get("anomalies", []))},
            "note": "Mapping aid for reviewers, not a compliance certification."}

def validate_policy(policy):
    errors, warnings = [], []
    for tool, v in (policy.get("tools") or {}).items():
        if v not in ("allow", "approve", "block"): errors.append(f"tool '{tool}': verdict must be allow/approve/block")
    if policy.get("default_action") not in ("allow", "approve", "block"): errors.append("default_action must be allow/approve/block")
    if policy.get("default_action") == "allow": warnings.append("default_action=allow lets unknown tools run")
    for k in ("max_cost_per_call_usd", "max_cost_per_run_usd", "max_calls_per_run"):
        if k in policy and (not isinstance(policy[k], (int, float)) or policy[k] < 0): errors.append(f"{k} must be a non-negative number")
    return {"valid": not errors, "errors": errors, "warnings": warnings}

def webhook_snippet(kind="slack"):
    if kind == "slack":
        return """# Alert on block/approve (set your own webhook URL; never commit it)
import json, urllib.request
def alert(audit, webhook_url):
    bad = [r for r in audit["results"] if r["verdict"] != "allow"]
    if not bad: return
    text = "MCP Guard: " + ", ".join(r["verdict"] + " " + r["tool"] for r in bad)
    req = urllib.request.Request(webhook_url, data=json.dumps({"text": text}).encode(),
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=5)"""
    return """# Generic webhook: POST the audit summary as JSON
import json, urllib.request
def alert(audit, webhook_url):
    payload = {"stats": audit["stats"], "anomalies": audit.get("anomalies", [])}
    req = urllib.request.Request(webhook_url, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    urllib.request.urlopen(req, timeout=5)"""

# --- policy versions, roles, live tail, printable report ---
import time as _time
def policy_version(policy):
    """Short fingerprint + label so a report can say which policy produced it."""
    canon = json.dumps(policy, sort_keys=True, default=str)
    return {"version": (policy or {}).get("version", "unversioned"),
            "hash": hashlib.sha256(canon.encode()).hexdigest()[:12]}

def diff_policies(old, new):
    """Plain list of changes between two policies. For review before rollout."""
    old, new = old or {}, new or {}
    changes = []
    ot, nt = old.get("tools") or {}, new.get("tools") or {}
    for tool in sorted(set(ot) | set(nt)):
        if ot.get(tool) != nt.get(tool):
            changes.append(f"tool {tool}: {ot.get(tool, '-')} -> {nt.get(tool, '-')}")
    for k in ("default_action","max_cost_per_call_usd","max_cost_per_run_usd","max_calls_per_run",
              "allowed_scopes","block_untrusted_destructive","redact_secrets","version"):
        if old.get(k) != new.get(k):
            changes.append(f"{k}: {old.get(k)} -> {new.get(k)}")
    return changes

ROLES = {  # who may do what when a team shares one policy
    "viewer":   {"audit", "view_report"},
    "operator": {"audit", "view_report", "approve", "export_summary"},
    "admin":    {"audit", "view_report", "approve", "export_summary",
                 "edit_policy", "export_policy", "export_audit", "manage_roles"},
}
def can(role, action):
    return action in ROLES.get(role, set())

def tail_audit(path, follow=False, poll=0.5, limit=None):
    """Yield audit entries from a JSONL file; follow=True keeps watching (live tail)."""
    seen, out = 0, 0
    while True:
        try:
            with open(path) as f: lines = f.readlines()
        except FileNotFoundError:
            lines = []
        for line in lines[seen:]:
            line = line.strip()
            if not line: continue
            try: entry = json.loads(line)
            except ValueError: continue
            yield entry; out += 1
            if limit and out >= limit: return
        seen = len(lines)
        if not follow: return
        _time.sleep(poll)

def report_html(audit, premium=False):
    """One self-contained HTML page. Print it / save as PDF from the browser."""
    import html as _h
    rep = report(audit, premium=premium); r = rep["risk"]
    rows = ""
    if premium:
        for x in audit["results"]:
            rows += (f"<tr><td>{x['index']}</td><td>{_h.escape(x['tool'])}</td>"
                     f"<td class='{x['verdict']}'>{x['verdict']}</td>"
                     f"<td>{_h.escape('; '.join(x['reasons']))}</td>"
                     f"<td>{_h.escape(str(x.get('provenance','')))}</td></tr>")
        rows = ("<table><tr><th>#</th><th>tool</th><th>verdict</th><th>why</th>"
                f"<th>where it came from</th></tr>{rows}</table>")
    pv = policy_version(audit.get("policy") or {})
    return f"""<!doctype html><meta charset=utf-8><title>mcp-guard report</title>
<style>body{{font:15px/1.5 system-ui;margin:40px;max-width:820px;color:#222}}
table{{border-collapse:collapse;width:100%}}td,th{{border-bottom:1px solid #ddd;padding:6px;text-align:left}}
.block{{color:#b00020;font-weight:600}}.approve{{color:#9a6a00}}.allow{{color:#1c6b2a}}
@media print{{button{{display:none}}}}</style>
<h1>mcp-guard report</h1>
<p>{_h.escape(rep['summary'])}</p>
<p>Policy {pv['version']} ({pv['hash']}). Spend counted: ${rep['spend_usd']}.</p>
{rows}
<p><small>Rules, not a model - this says what the policy did, not that the agent is safe.</small></p>
<button onclick="print()">Print / save as PDF</button>"""


def main(argv=None):
    p = argparse.ArgumentParser(prog="mcpguard", description="Audit MCP/agent tool calls against a permission policy. Local only.")
    p.add_argument("file", nargs="?", help="JSON file: list of calls, or {calls:[], policy:{}}")
    p.add_argument("--sample", choices=list(SAMPLES), help="run a built-in sample")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--licence", help="premium licence key (one-time)")
    p.add_argument("--template",choices=list(TEMPLATES),help="policy template (premium pack)")
    p.add_argument("--report",action="store_true",help="risk report; full report premium")
    p.add_argument("--export-policy", action="store_true", help="print policy JSON (premium)")
    p.add_argument("--format", choices=["auto","json","jsonl","csv"], default="auto", help="input format (OpenAI/LangChain traces auto-detected in JSON)")
    p.add_argument("--compliance", action="store_true", help="SOC2/HIPAA control mapping in report (premium)")
    p.add_argument("--diff-policy", help="second policy JSON; print changes vs --policy and exit")
    p.add_argument("--tail", help="print audit JSONL entries (proxy log); with --follow keeps watching")
    p.add_argument("--follow", action="store_true", help="live tail")
    p.add_argument("--html-report", action="store_true", help="printable HTML report (print to PDF); full rows premium")
    p.add_argument("--role", choices=list(ROLES), help="team role for this run (premium)")
    p.add_argument("--webhook-snippet", choices=["slack","generic"], help="print alert snippet and exit")
    a = p.parse_args(argv)
    if a.webhook_snippet: print(webhook_snippet(a.webhook_snippet)); return 0
    if a.tail:
        for e in tail_audit(a.tail, follow=a.follow):
            print(f"{e.get('ts','')} {e.get('final_verdict', e.get('verdict','?')):8} {e.get('tool','')} - {'; '.join(e.get('reasons',[]))}", flush=True)
        return 0
    premium = verify_licence(a.licence) if a.licence else False
    if a.licence and not premium:
        print("Invalid licence key.", file=sys.stderr); return 2
    policy = json.load(open(a.policy)) if a.policy else None
    if a.diff_policy:
        def _merged(x): return {**DEFAULT_POLICY, **x, "tools": {**DEFAULT_POLICY["tools"], **(x.get("tools") or {})}}
        for c in diff_policies(_merged(policy or {}), _merged(json.load(open(a.diff_policy)))): print(c)
        return 0
    if a.role and not premium:
        print("Team roles are premium. One-time, no monthly fee.", file=sys.stderr); return 3
    if a.template:
        if not premium: print("Templates pack is premium. One-time, no monthly fee.",file=sys.stderr); return 3
        policy={**TEMPLATES[a.template],**(policy or {})}
    if a.export_policy:
        if not premium:
            print("Policy export is a premium feature. One-time, no monthly fee.", file=sys.stderr); return 3
        print(json.dumps({**DEFAULT_POLICY, **(policy or {})}, indent=2)); return 0
    if a.sample:
        calls = SAMPLES[a.sample]
    elif a.file:
        calls, file_policy = parse_input(open(a.file).read(), a.format)
        policy = policy or file_policy
    else:
        p.print_help(); return 1
    try:
        out = evaluate(calls, policy, premium=premium)
    except ValueError as e:
        print(str(e), file=sys.stderr); return 3
    rep = report(out, premium=premium)
    if a.compliance and not premium:
        print("Compliance mapping is premium. One-time, no monthly fee.", file=sys.stderr); return 3
    if a.html_report:
        print(report_html(out, premium=premium)); return 1 if out["stats"]["block"] else 0
    print(json.dumps(rep if (a.report or a.compliance) else out, indent=2))
    return 1 if out["stats"]["block"] else 0

if __name__ == "__main__":
    raise SystemExit(main())
