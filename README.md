# mcp-guard

Small local tool I made after watching an agent follow instructions buried in an email. It checks tool calls before they run: allow, ask a human, or block. Nothing is sent anywhere - the page and the CLI both run on your machine.

Demo: https://amanvicky.github.io/mcp-guard/ (try the refund sample first)

## Try it

Open `index.html`, or:

    python3 mcpguard.py --sample injection-refund
    python3 mcpguard.py calls.json
    python3 mcpguard.py calls.json --report

Exit code is 1 when something gets blocked, so you can put it in CI. JSON, JSONL and CSV input; OpenAI `tool_calls` and LangChain traces are picked up too, mostly. A call looks like:

    {"tool": "create_refund", "args": {"amount": 420}, "cost_usd": 420,
     "source": "untrusted", "scope": "write", "provenance": "email from support inbox"}

`source` matters most. Anything destructive that came from untrusted content (email, a web page, a doc the agent read) gets blocked by default. Caps for spend per call / per run, call rate, and allowed scopes are in the policy section.

## Proxy mode

`proxy.py` sits between an MCP client and server over stdio. It forwards JSON-RPC both ways, but checks `tools/call` first. Blocked calls never reach the server - the client gets an error back instead. Calls marked approve wait for a yes/no on stderr... actually on a control file, see proxy.py header. Every decision goes to `audit.jsonl`.

    python3 proxy.py --policy policy.json -- python3 your_mcp_server.py

## Free / premium

Free: audits up to 100 calls, policy builder, approval queue, samples, summary report, CLI, proxy.
Premium (one-time, no subscription): unlimited audits, template policies (finance, support inbox, CRM, devops), full report with SOC 2 / HIPAA mapping notes, policy and audit export, team roles.

Paste the licence key in the page, or pass `--licence` to the CLI.

## What it won't do

This is a set of rules, not a model. If your policy allows `send_email`, it won't notice the email is a bad idea. I'd rather say that plainly than sell it as "agent safety".

## Tests

    python3 -m unittest discover -s tests -v
    python3 bench.py

Bench is 8 hand-written cases - a sanity check, not a result. Notes in CHANGELOG.md.
