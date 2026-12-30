# mcp-guard v1.1.0

- Environment policies: dev / stage / prod sections in one file (--env)
- Signed policy bundles (HMAC): --sign-policy, --verify-bundle, --bundle
- Approval via webhook callback, fails closed (--approval-webhook)
- Dry-run mode and shadow mode with metrics (--dry-run, --shadow-policy)
- Incident export bundle, premium (--incident-bundle)
- Risk split by user and by session, in the report and on the page
- Tool allowlist discovery from a server's tools/list (--discover-tools)
- Doctor command for config/policy/path checks (--doctor)
- Rough perf check (--perf) and fuzz tests with junk input
- Page reordered: sample first, settings folded away, defaults first

Rules, not a model. It blocks what your policy says to block.
