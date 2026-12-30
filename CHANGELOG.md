# Changelog


## v2.0.0
- Live monitor: page polls an audit log, new calls land as they happen (--monitor)
- Policy tests in CI with badge (--ci-badge, --ci-workflow)
- Multi-agent session graph agents -> sessions -> tools, plain SVG (--session-graph)
- Blast-radius simulator: guard off, or off for one tool (--blast-radius)
- Approval queue phone view + downloadable narrow page (--approval-mobile)
- Markdown / Obsidian report export (--markdown-report, --obsidian)
- Search across saved audits (--search-audits), saved views (--saved-views)
- Command palette Ctrl/⌘+K on the page (--palette)

## v1.5.0
- Attack replay: step through a run in order, blocked calls pause longest (--attack-replay)
- Policy grade A-F with marks lost and fixes (--policy-grade)
- Coverage map tools x verdicts, unknown/untested tools named (--coverage)
- Fix-next remediation checklist, ordered by risk (--remediation)
- Jira / Linear issue text, copy-paste, secrets redacted (--issue)
- Saved playground scenarios + five built-ins (--scenarios, --scenario)
- Import log from URL (--import-url), paste detection (--detect-paste)
- Undo/redo policy edits on the page (buttons, Ctrl/⌘+Z)

## v1.4.0
- Playground on the page: edit one attack, verdict updates as you type (--playground)
- Policy library search (--library-search), saved audit history in the browser
- Compare two policies side by side on the same log (--compare-policy)
- Slack / Discord / generic alert preview and a webhook test button (--alert-preview, --webhook-test)
- Cron line generator (--cron), print stylesheet for PDF reports
- API page (api.html, --api-docs), changelog page, feedback by mail (--feedback-link)

## v1.3.0
- Guided first-run tour on the page, sample data sets shaped like real logs
- Policy recommender from a log, with notes; apply is a separate click
- Plain-English verdict lines, auto-fix suggestions for blocked calls
- Notion / Google Sheets CSV export, team invite file, local usage counts
- Broken-log repair (page and --recover), offline PWA (manifest + service worker)

## v1.2.0
- Sample gallery with notes, one click to run (--gallery)
- Policy templates in templates/: two free starters, premium pack listed (--marketplace)
- Shareable audit link, log encoded in fragment, secrets redacted (--share-link/--decode-share)
- README badge markdown/SVG (--badge/--badge-svg)
- Audit diff between runs (--diff-audit), what-if simulator (--what-if)
- GitHub Action / pre-commit / VS Code snippets (--snippet, examples/)
- Getting-started checklist with progress (--checklist), helpful empty states

## v1.1.0
- Environment policies dev/stage/prod (--env, page selector)
- Signed policy bundles, HMAC (--sign-policy/--verify-bundle/--bundle)
- Approval webhook callback, fails closed (--approval-webhook)
- Dry-run and shadow mode with metrics (--dry-run/--shadow-policy)
- Incident bundle zip, premium (--incident-bundle)
- Risk by user/session in report and on the page
- Tool discovery from tools/list (--discover-tools)
- Doctor checks (--doctor), perf check (--perf), fuzz tests
- Page flow: fear, sample, relief; settings folded; CTA repeated

## v1.0.0
- Installers: one command on macOS/Linux (install.sh) and Windows
  (install.ps1), pip package (pyproject, mcp-guard / -proxy / -http
  commands), Docker with healthcheck, uninstall scripts
- First-run wizard (--init), update check (--check-update)
- Custom rule plugins (--plugins; tighten-only), multi-server
  routing (--routes), rate limit per IP/user (--rate-limit, 429)
- Prometheus metrics (GET /metrics, --metrics), alert rules
  (--alert-rule, exit 2), scheduled policy tests (--schedule-tests)
- Backup/restore zip, settings profile import/export (CLI + page)
- Audit dashboard charts (plain SVG, page + --charts)
- Accessibility pass: skip link, live regions, labels, 40px targets,
  reduced motion; mobile layout stacks properly
- Docs: install, migration, troubleshooting

## unreleased (pre-1.0 work, shipped in v1.0.0)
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
