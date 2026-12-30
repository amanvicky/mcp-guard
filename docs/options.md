# Options

Page settings (saved in your browser, nothing sent anywhere):

- theme: system / light / dark
- density: comfortable / compact
- default policy on load: last used / built-in / a saved one
- caps: per call, per run, calls per run, budgets per user/tool/day
- redaction level: off / secrets only / secrets + personal data
- export format: JSON / JSONL / CSV / CEF (SIEM, premium)
- report language: English / Hindi / Spanish (headings and summary)
- per-tool: verdict, note, cap override, quiet (hide from list)
- results: filter by verdict/source/user, sort by index/cost/tool/risk,
  group by session / user / tool / none
- approval queue: expiry minutes, bulk approve/reject (premium)

CLI: `python3 mcpguard.py --help`. Config file (`--config`, JSON or
key=value) and `MCPGUARD_*` environment variables cover policy, audit
path, approvals, timeouts, upstream, host, port and auth token.

New in v1.0: --plugins, --routes, --rate-limit, --metrics,
--charts, --alert-rule, --backup/--restore, --export-profiles,
--import-profiles, --schedule-tests, --check-update, --init.
The page also does backup/restore and profile files, and shows
alert rules firing under the chart.
