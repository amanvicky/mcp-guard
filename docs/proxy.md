# Proxy modes

Stdio, for Claude Desktop / Cursor style configs:

    python3 proxy.py --policy policy.json -- python3 your_mcp_server.py

HTTP, for a server that already speaks HTTP:

    python3 http_proxy.py --upstream http://127.0.0.1:8000/mcp --port 8765

POST JSON-RPC to `/mcp`. `tools/call` is checked first; blocked calls
get an error back and never reach the server. Approve calls wait for a
line like `7 yes` in the approvals file. `GET /health`, and
`POST /check` returns a verdict without forwarding.

Set `--auth-token` (or `MCPGUARD_AUTH_TOKEN`) before binding anything
that isn't localhost. TLS is your reverse proxy's job, not this file's.

Both proxies append to `audit.jsonl`, hash-chained. Check nobody
edited old lines:

    python3 mcpguard.py --verify-chain audit.jsonl
    python3 mcpguard.py --replay audit.jsonl --policy policy.json
