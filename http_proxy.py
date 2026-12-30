#!/usr/bin/env python3
"""HTTP front door for an MCP server, with the same checks as proxy.py.

    python3 http_proxy.py --upstream http://127.0.0.1:8000/mcp --port 8765

POST JSON-RPC to /mcp. tools/call is checked first; blocked calls get a
JSON-RPC error back and are never forwarded. Approve calls wait on the
approvals file, same as the stdio proxy. Everything else is forwarded
as-is. GET /health answers ok. POST /check with {"tool": ..., "args": ...}
returns the verdict without forwarding anything.

Set --auth-token (or MCPGUARD_AUTH_TOKEN) to require
"Authorization: Bearer <token>" on /mcp and /check. Do that before you
bind anything other than localhost. This is a plain stdlib server -
put a real reverse proxy in front for TLS.
"""
import argparse, json, os, sys, time, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpguard import evaluate, DEFAULT_POLICY, load_config, chain_entries
from proxy import call_from_params, wait_for_approval


class Guard:
    def __init__(self, upstream, policy=None, audit_path="audit.jsonl",
                 approvals_path="approvals.txt", approve_timeout=120, premium=True):
        self.upstream, self.policy = upstream, {**DEFAULT_POLICY, **(policy or {})}
        self.audit_path, self.approvals_path = audit_path, approvals_path
        self.approve_timeout, self.premium = approve_timeout, premium
        self.history = []
        self.prev_hash = "0" * 64
        try:
            lines = [l for l in open(audit_path) if l.strip()]
            if lines:
                self.prev_hash = json.loads(lines[-1]).get("hash", self.prev_hash)
        except (FileNotFoundError, ValueError):
            pass

    def check(self, params):
        call = call_from_params(params)
        self.history.append(call)
        return evaluate(self.history, self.policy, premium=self.premium)["results"][-1]

    def log(self, entry):
        chained = chain_entries([{**entry, "prev_hash": self.prev_hash}])
        # chain_entries starts from zero; redo with our prev
        from mcpguard import _entry_hash
        e = dict(entry); e["prev_hash"] = self.prev_hash
        e["hash"] = _entry_hash(e, self.prev_hash); self.prev_hash = e["hash"]
        with open(self.audit_path, "a") as f:
            f.write(json.dumps(e) + "\n")
        return e

    def handle_rpc(self, msg):
        """Returns (status, body_dict_or_None_to_forward)."""
        if not isinstance(msg, dict) or msg.get("method") != "tools/call":
            return None
        result = self.check(msg.get("params") or {})
        verdict = result["verdict"]
        if verdict == "approve":
            ok = wait_for_approval(self.approvals_path, msg.get("id"), self.approve_timeout)
            verdict = "allow" if ok else "block"
            result = {**result, "decision": "approved" if ok else "rejected/timeout"}
        self.log({**result, "final_verdict": verdict, "request_id": msg.get("id"),
                  "transport": "http", "ts": time.strftime("%Y-%m-%dT%H:%M:%S")})
        if verdict == "block":
            return 200, {"jsonrpc": "2.0", "id": msg.get("id"),
                         "error": {"code": -32001,
                                   "message": "mcp-guard blocked this call: " + "; ".join(result["reasons"])}}
        return None


def make_handler(guard, auth_token=None):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, status, body, ctype="application/json"):
            data = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers(); self.wfile.write(data)

        def _authed(self):
            return not auth_token or self.headers.get("Authorization") == f"Bearer {auth_token}"

        def do_GET(self):
            if self.path == "/health":
                return self._send(200, {"ok": True, "upstream": guard.upstream})
            self._send(404, {"error": "not found"})

        def do_POST(self):
            if not self._authed():
                return self._send(401, {"error": "bad or missing bearer token"})
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            try:
                msg = json.loads(raw or b"{}")
            except ValueError:
                return self._send(400, {"error": "body is not JSON"})
            if self.path == "/check":
                call = msg if "tool" in msg else call_from_params(msg.get("params") or msg)
                guard.history.append(call)
                r = evaluate(guard.history, guard.policy, premium=guard.premium)["results"][-1]
                return self._send(200, r)
            if self.path != "/mcp":
                return self._send(404, {"error": "POST /mcp or /check"})
            blocked = guard.handle_rpc(msg)
            if blocked:
                return self._send(blocked[0], blocked[1])
            req = urllib.request.Request(guard.upstream, data=raw, method="POST",
                                         headers={"Content-Type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return self._send(resp.status, resp.read(),
                                      resp.headers.get("Content-Type", "application/json"))
            except urllib.error.HTTPError as e:
                return self._send(e.code, e.read() or b"{}")
            except Exception as e:
                return self._send(502, {"error": f"upstream unreachable: {e}"})
    return H


def serve(upstream, host="127.0.0.1", port=8765, policy=None, audit_path="audit.jsonl",
          approvals_path="approvals.txt", approve_timeout=120, auth_token=None):
    guard = Guard(upstream, policy, audit_path, approvals_path, approve_timeout)
    return ThreadingHTTPServer((host, port), make_handler(guard, auth_token))


def main(argv=None):
    p = argparse.ArgumentParser(prog="http_proxy", description="HTTP MCP proxy that checks tools/call.")
    p.add_argument("--config"); p.add_argument("--upstream")
    p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=8765)
    p.add_argument("--policy"); p.add_argument("--audit", default="audit.jsonl")
    p.add_argument("--approvals", default="approvals.txt")
    p.add_argument("--approve-timeout", type=float, default=120)
    p.add_argument("--auth-token")
    a = p.parse_args(argv)
    cfg = load_config(a.config)
    upstream = a.upstream or cfg.get("upstream")
    if not upstream:
        p.print_help(); return 1
    policy = json.load(open(a.policy or cfg["policy"])) if (a.policy or cfg.get("policy")) else None
    srv = serve(upstream, a.host, int(cfg.get("port", a.port)) if a.port == 8765 else a.port,
                policy, a.audit, a.approvals, a.approve_timeout,
                a.auth_token or cfg.get("auth_token"))
    print(f"mcp-guard http proxy on http://{a.host}:{srv.server_address[1]}/mcp -> {upstream}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
