#!/usr/bin/env python3
"""Stdio proxy between an MCP client and server.

Point your client at this instead of the server:

    python3 proxy.py --policy policy.json -- python3 your_server.py

JSON-RPC lines pass through both ways. The exception is tools/call:
that gets checked against the policy first. Blocked calls are answered
here with an error and never reach the server. Calls that need approval
wait for a line in the approvals file (--approvals, default
approvals.txt) containing the request id and yes/no, e.g. "7 yes".
If nothing shows up within --approve-timeout seconds, it's a no.

Every checked call is appended to audit.jsonl next to this file
(or --audit PATH). Tail that file if you want to watch live.

Note on source: MCP doesn't tell us where an instruction came from,
so calls are treated as source=agent unless the client passes
"_meta": {"source": "untrusted", "scope": "...", "cost_usd": 1.2}
in the params. Wire that up where your agent reads email/web content.
"""
import argparse, json, os, subprocess, sys, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpguard import evaluate, DEFAULT_POLICY, load_config, _entry_hash


def call_from_params(params):
    meta = params.get("_meta") or {}
    args = params.get("arguments") or {}
    cost = meta.get("cost_usd", args.get("amount", 0) if isinstance(args, dict) else 0)
    return {"tool": params.get("name", "unknown"), "args": args,
            "cost_usd": cost or 0, "source": meta.get("source", "agent"),
            "scope": meta.get("scope"), "provenance": meta.get("provenance", "mcp tools/call")}


def wait_for_approval(path, req_id, timeout):
    deadline = time.time() + timeout
    seen = 0
    while time.time() < deadline:
        try:
            with open(path) as f:
                lines = f.readlines()
        except FileNotFoundError:
            lines = []
        for line in lines[seen:]:
            parts = line.split()
            if len(parts) >= 2 and str(parts[0]) == str(req_id):
                return parts[1].lower() in ("yes", "y", "approve", "approved")
        seen = len(lines)
        time.sleep(0.2)
    return False


class Proxy:
    def __init__(self, server_cmd, policy=None, audit_path="audit.jsonl",
                 approvals_path="approvals.txt", approve_timeout=120, premium=True):
        self.policy = {**DEFAULT_POLICY, **(policy or {})}
        self.audit_path, self.approvals_path = audit_path, approvals_path
        self.approve_timeout, self.premium = approve_timeout, premium
        self.proc = subprocess.Popen(server_cmd, stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, text=True, bufsize=1)
        self.lock = threading.Lock()
        self.prev_hash = "0" * 64
        try:
            lines = [l for l in open(audit_path) if l.strip()]
            if lines: self.prev_hash = json.loads(lines[-1]).get("hash", self.prev_hash)
        except (FileNotFoundError, ValueError):
            pass
        self.history = []  # calls this run, so run caps mean something

    def log(self, entry):
        # hash-chained so edits to old lines show up in --verify-chain
        with self.lock:
            entry = dict(entry); entry["prev_hash"] = self.prev_hash
            entry["hash"] = _entry_hash(entry, self.prev_hash)
            self.prev_hash = entry["hash"]
            with open(self.audit_path, "a") as f:
                f.write(json.dumps(entry) + "\n")

    def check(self, params):
        call = call_from_params(params)
        self.history.append(call)
        # evaluate the whole run, take the last verdict: caps need history
        audit = evaluate(self.history, self.policy, premium=self.premium)
        return audit["results"][-1]

    def handle_client_line(self, line):
        """Returns line to forward to server, or None if answered here."""
        try:
            msg = json.loads(line)
        except ValueError:
            return line
        if msg.get("method") != "tools/call":
            return line
        result = self.check(msg.get("params") or {})
        verdict = result["verdict"]
        if verdict == "approve":
            ok = wait_for_approval(self.approvals_path, msg.get("id"), self.approve_timeout)
            verdict = "allow" if ok else "block"
            result = {**result, "decision": "approved" if ok else "rejected/timeout"}
        self.log({**result, "final_verdict": verdict, "request_id": msg.get("id"),
                  "ts": time.strftime("%Y-%m-%dT%H:%M:%S")})
        if verdict == "block":
            err = {"jsonrpc": "2.0", "id": msg.get("id"),
                   "error": {"code": -32001,
                             "message": "mcp-guard blocked this call: " + "; ".join(result["reasons"])}}
            sys.stdout.write(json.dumps(err) + "\n"); sys.stdout.flush()
            return None
        return line

    def run(self):
        def pump_server():
            for line in self.proc.stdout:
                sys.stdout.write(line); sys.stdout.flush()
        t = threading.Thread(target=pump_server, daemon=True); t.start()
        for line in sys.stdin:
            fwd = self.handle_client_line(line)
            if fwd is not None:
                self.proc.stdin.write(fwd if fwd.endswith("\n") else fwd + "\n")
                self.proc.stdin.flush()
        self.proc.stdin.close()
        return self.proc.wait()


def main(argv=None):
    p = argparse.ArgumentParser(prog="proxy", description="MCP stdio proxy that checks tools/call against a policy.")
    p.add_argument("--policy", help="policy JSON file")
    p.add_argument("--config", help="config file (JSON or key=value)")
    p.add_argument("--audit", default="audit.jsonl")
    p.add_argument("--approvals", default="approvals.txt")
    p.add_argument("--approve-timeout", type=float, default=120)
    p.add_argument("server", nargs=argparse.REMAINDER, help="-- command to run the real MCP server")
    a = p.parse_args(argv)
    cmd = a.server[1:] if a.server[:1] == ["--"] else a.server
    if not cmd:
        p.print_help(); return 1
    cfg = load_config(a.config)
    policy = json.load(open(a.policy or cfg["policy"])) if (a.policy or cfg.get("policy")) else None
    return Proxy(cmd, policy, cfg.get("audit", a.audit), cfg.get("approvals", a.approvals),
                 float(cfg.get("approve_timeout", a.approve_timeout))).run()


if __name__ == "__main__":
    raise SystemExit(main())
