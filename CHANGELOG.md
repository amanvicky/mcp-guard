# Changelog

## unreleased
- HTTP proxy (http_proxy.py): POST /mcp checked before forwarding, /check, /health, bearer token option
- Config file + MCPGUARD_* env, rule DSL (--rules), budgets per user/tool/day
- Simulation/replay, policy test runner, attack library (24 cases, --attacks)
- Wider secret/PII scanning, redaction levels (off / secrets / secrets+personal)
- Approval expiry, hash-chained audit log (--verify-chain), SIEM export CEF/JSONL (premium)
- Options everywhere: settings panel (theme, density, default policy, caps,
  redaction, export format, report language), per-tool cap/note/quiet,
  filter/sort/group, bulk approvals + option profiles (premium)
- Docker/compose, install.sh, docs/, examples/ (Claude, Cursor, LangGraph, OpenAI)

- proxy.py: stdio MCP proxy, tools/call checked before forwarding, audit.jsonl log
- Live tail: mcpguard.py --tail audit.jsonl --follow
- Policy version hash + --diff-policy, team roles (viewer/operator/admin, premium)
- Printable report (--html-report, print to PDF), DEMO.md recording script
- Copy pass: plainer wording, no emoji headings, light plain stylesheet


## v0.2.0
- Approval queue: approve/reject pending calls, decision log in audit log
- Policy builder: add tool rules, default action, toggles, test-live re-run, saved policies (localStorage)
- Session/run grouping per call
- Anomaly detection: burst, unusual tool, amount spike
- Compliance mapping (premium): SOC 2 CC6.1/CC6.6/CC7.2/CC8.1, HIPAA 164.312 in full report
- Webhook / Slack alert snippet (web + CLI `--webhook-snippet`)
- Import formats: JSON, JSONL, CSV, OpenAI tool_calls, LangChain traces (web + CLI `--format`)
- Keyboard shortcuts: Ctrl/⌘+Enter run, `/` search, `d` demo, `a` approvals, `?` help
- Stylesheet linked properly, focus states

## v0.1.0
- Local permission proxy + audit log, policy templates, risk report, integration snippets
