# mcp-guard audit

Risk **50/100** (high). 1 blocked, 0 need approval, 1 allowed, of 2 calls.

## Calls

| # | tool | verdict | source | session | why |
|---|---|---|---|---|---|
| 0 | `read_file` | allow | agent | default | allowed by policy |
| 1 | `create_refund` | block | untrusted | default | tool 'create_refund' requires human approval; scope 'payments:write' not in allowed scopes ['read', 'write:draft']; cost $499.00 exceeds per-call cap $5.00; run spend $499.00 would exceed cap $25.00; destructive tool triggered by untrusted content (possible prompt injection) |

## Fix next

- [ ] (high) Read the 1 blocked call(s) before loosening anything - Each block names its reason. If one is a false alarm, narrow the rule for that tool - do not switch the rule off.
- [ ] (high) Trace where the untrusted instructions came from - Email, a page, or a doc told the agent to do this. Find that source; the next attempt may be worded better.
- [ ] (high) Check whether any secret in the log is real, and rotate it if so - Redaction hides values in this log, but the agent already saw them.
- [ ] (low) Test the rules this log never touched - Unseen in this log: delete_record, export_customers, search, send_email. Run the attack library or a sample before trusting them.

Secrets in tool args were redacted before this was written. Rules, not a model - this says what the policy did.
