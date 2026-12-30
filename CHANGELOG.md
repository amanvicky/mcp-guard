# Changelog

## v0.2.0
- Approval queue: approve/reject pending calls, decision log in audit vault
- Policy builder: add tool rules, default action, toggles, test-live re-run, saved policies (localStorage)
- Session/run grouping per call
- Anomaly detection: burst, unusual tool, amount spike
- Compliance mapping (premium): SOC 2 CC6.1/CC6.6/CC7.2/CC8.1, HIPAA 164.312 in full report
- Webhook / Slack alert snippet (web + CLI `--webhook-snippet`)
- Import formats: JSON, JSONL, CSV, OpenAI tool_calls, LangChain traces (web + CLI `--format`)
- Keyboard shortcuts: Ctrl/⌘+Enter run, `/` search, `d` demo, `a` approvals, `?` help
- Dark polish, stylesheet now linked, focus states

## v0.1.0
- Local permission proxy + audit vault, policy templates, risk report, integration snippets
