# mcp-guard

[![tests](https://github.com/amanvicky/mcp-guard/actions/workflows/tests.yml/badge.svg)](https://github.com/amanvicky/mcp-guard/actions)
[![Listed on mcpservers.org](https://img.shields.io/badge/listed%20on-mcpservers.org-blue)](https://mcpservers.org/servers/amanvicky/mcp-guard)

Small local tool I made after watching an agent follow instructions buried in an email. It checks tool calls before they run: allow, ask a human, or block. Nothing is sent anywhere - the page and the CLI both run on your machine.

Demo: https://amanvicky.github.io/mcp-guard/ (try the refund sample first)

Listed on mcpservers.org: https://mcpservers.org/servers/amanvicky/mcp-guard


## Evidence

No user counts or testimonials - I do not have any to show yet.
What exists instead is in `evidence/`: snapshots rendered from real
engine output on sample data (refund blocked, a support day, the
attack library, a risk report), a three-frame demo GIF, sample
audit/report/compliance/incident outputs with secrets redacted, a
test report (150 tests, run them yourself), a bench report with
its caveats stated, security notes, and answers to the hard
questions. Start at `evidence/README.md`, or regenerate the lot
with `python3 evidence/build_evidence.py`. Checks you can run
in 30 seconds (checksums, SBOM, coverage, privacy grep, raw
comparison data) are in `evidence/trust/`.

![How it sits in the path](evidence/how-it-works.svg)

## Install

    curl -fsSL https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.sh | sh   # macOS/Linux
    irm https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.ps1 | iex          # Windows
    pip install .        # from a clone
    docker compose up    # or Docker

Then `mcp-guard --init` writes a first policy. Uninstall scripts,
update check (`--check-update`) and installer errors are covered in
docs/install.md.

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
    python3 http_proxy.py --upstream http://127.0.0.1:8000/mcp --port 8765

Both proxies write a hash-chained `audit.jsonl`. `mcpguard.py
--verify-chain audit.jsonl` tells you if an old line was edited,
`--replay` re-checks the log under today's policy. Rules can also be
written as lines (`--rules examples/rules.txt`), budgets cap spend
per user/tool/day, and `--attacks` runs the 24 hand-written cases.
Docs and examples are in `docs/` and `examples/`.

v1.0 bits: custom rule plugins (`--plugins plugins/`, they can only
tighten a verdict), multi-server routing (`--routes`), per-IP/user
rate limits, Prometheus metrics (`GET /metrics`, `--metrics`),
backup/restore (`--backup`, `--restore`), profile import/export,
alert rules (`--alert-rule 'block>=3'`, exit 2 when one fires),
scheduled policy tests (`--schedule-tests`), and plain SVG charts
(`--charts`, also on the page).

## Free / premium

Free: audits up to 100 calls, policy builder, approval queue, samples, attack library, settings and per-tool options, summary report, CLI, both proxies, environment policies, dry run, shadow checks, signed bundles, approval webhook, doctor.
Premium (one-time, no subscription): unlimited audits, template policies (finance, support inbox, CRM, devops), full report with SOC 2 / HIPAA mapping notes, policy/audit/SIEM export, incident bundle, team roles, bulk approvals, saved option profiles.

Paste the licence key in the page, or pass `--licence` to the CLI.

## What it won't do

This is a set of rules, not a model. If your policy allows `send_email`, it won't notice the email is a bad idea. I'd rather say that plainly than sell it as "agent safety".

## Tests

    python3 -m unittest discover -s tests -v
    python3 bench.py

Bench is hand-written cases - a sanity check, not a result. See BENCHMARK.md.
Fuzz tests feed it junk input on purpose; a crash there is a bug.

v1.1 bits are written up in docs/v1.1.md: dev/stage/prod policies,
signed bundles, approval webhook, dry run, shadow mode, incident
bundle, tool discovery, --doctor, --perf.

v1.2 is about passing it around: a sample gallery on the page,
policy templates in templates/ (two free starters), a shareable
audit link with the log encoded in the fragment (secrets redacted,
no server), a README badge, audit diff between runs, a what-if
simulator, and GitHub Action / pre-commit / VS Code snippets.
See docs/v1.2.md. Try: --gallery, --marketplace, --checklist,
--snippet github-action.

v1.3 is about the first five minutes: a guided tour, sample data shaped
like a real log, a policy recommender that shows its working, plain
English under every verdict, fixes for blocked calls, Notion/Sheets CSV,
a team invite file you send yourself, local usage counts, broken-log
repair, and offline use after the first load. See docs/v1.3.md.
Try: --tour, --sample-data, --recommend-policy, --explain, --autofix.

v1.4 is about poking at it: an editable attack playground on the
page, policy library search, saved audit history, two policies
compared side by side, Slack/Discord alert preview with a test
button, a cron generator, and API + changelog pages. See
docs/v1.4.md. Try: --playground, --library-search finance,
--compare-policy other.json, --cron 1d.

v1.5 is about understanding a run: attack replay on the page, a
policy grade with fixes, a tools x verdicts coverage map, a fix-next
checklist, Jira/Linear issue text, saved playground scenarios,
import from URL, paste detection, and undo/redo for policy edits.
See docs/v1.5.md. Try: --attack-replay, --policy-grade, --coverage,
--remediation, --issue linear, --scenarios.

v2.0 is about watching it work: a live monitor that polls the
proxy audit log, policy tests in CI with a badge, a session graph
(agents to sessions to tools), a blast-radius check for what the
rules are holding back, approvals readable on a phone, a markdown
report for your notes, search across saved audits, saved views,
and a command palette (Ctrl/⌘+K). See docs/v2.0.md. Try:
--monitor audit.jsonl, --ci-badge examples/policy-tests.json,
--session-graph, --blast-radius, --palette monitor.
