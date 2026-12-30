# MCP Guard

**Your AI agent has API keys. One poisoned email can make it refund, export your customers, or delete records.**

MCP Guard is a local permission proxy + audit vault for AI agent / MCP tool calls. Every proposed tool call is checked against your policy — allow, approve, or block — with dollar caps, rate caps, scope checks, secret redaction, and a provenance audit trail. It runs on your machine. Your keys and logs never leave it.

![MCP Guard](social-preview.png)

**Live demo:** https://amanvicky.github.io/mcp-guard/ — one-click attack demo, no install.

## Free vs Premium — one-time, no monthly fee

| | Free | Premium |
|---|---|---|
| Price | Free | One-time, own forever |
| Audits | 100 calls / audit | Unlimited |
| Policy engine (allow/approve/block, $ caps, rate caps, scopes) | ✅ | ✅ |
| Attack samples + dashboard | ✅ | ✅ |
| Templates pack (finance, email, CRM, DevOps) | — | ✅ |
| Risk report | Summary | Full |
| Policy / audit vault export, team use | — | ✅ |
| Audit vault export with provenance | — | ✅ |
| CLI | ✅ | ✅ |

No subscription. No server. BYOK. Pay once, paste your licence key, done.

## Who it's for

Teams shipping AI agents with tool access (email, payments, CRM, files, APIs) who need a deterministic guardrail and an audit trail a security reviewer can read — without an enterprise IAM rollout.

## Run it

```bash
# Web app (no install)
open index.html        # or: python3 -m http.server 8000

# CLI
python3 mcpguard.py --sample injection-refund
python3 mcpguard.py your-tool-calls.json
python3 mcpguard.py your-tool-calls.json --report
python3 mcpguard.py --sample injection-transfer
python3 mcpguard.py --template finance --licence YOUR-KEY your-tool-calls.json  # premium
python3 mcpguard.py --export-policy --licence YOUR-KEY   # premium
```

Input: JSON list of calls — `{"tool", "args", "cost_usd", "source": "user|agent|untrusted", "scope", "provenance"}`.
Exit code 1 if any call is blocked, so it can gate CI.

## Honest limits

Deterministic policy engine, not a tuned model. It blocks what your policy forbids and escalates untrusted-source calls; it cannot judge intent inside an allowed tool. Sell/use it as a guardrail + audit layer, not proof of safety. Put the CLI in your agent loop for inline gating; the web app audits recorded/proposed calls.

## Tests

```bash
python3 -m unittest discover -s tests -v
python3 bench.py
```

## Integrate

MCP, LangGraph, OpenAI tools and CI snippets are in the web app (Integrate section) — audit proposed calls, block on verdict, exit 1 gates CI.
