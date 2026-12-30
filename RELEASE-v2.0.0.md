# mcp-guard v2.0.0

Watching it work, and keeping the receipts.

- Live monitor page: poll an audit log, new calls land as they
  happen (--monitor, --monitor-since)
- Policy tests in CI with a badge (--ci-badge, --ci-workflow,
  examples/policy-tests-workflow.yml)
- Multi-agent session graph, agents -> sessions -> tools, plain
  SVG (--session-graph); calls can carry an agent field
- Blast-radius simulator: guard off, or off for one tool, what
  gets through (--blast-radius)
- Approval queue phone view + downloadable narrow page
  (--approval-mobile)
- Markdown / Obsidian report export (--markdown-report, --obsidian)
- Search across saved audits (--search-audits), saved views
  (--saved-views), command palette Ctrl/⌘+K (--palette)

Free tier is still the whole checker up to 100 calls per audit.
Premium is one-time, no subscription.
