# Demo recording script (about 90 seconds)

Record your screen, talk like you'd explain it to a colleague. No intro music.

1. (0:00) "This is a tool call log from an agent that reads a support inbox.
   Second call is a refund the customer email asked for." Paste the
   injection-refund sample, hit Run audit.
2. (0:20) Point at the block: "Blocked for three reasons - scope, cost cap,
   and it came from untrusted content. The search before it was fine."
3. (0:40) Approval queue: "Send-email type stuff lands here instead of
   running. Approve or reject, either way it's logged."
4. (0:55) Policy section: change the per-call cap, re-run. "Rules are mine,
   they live in a JSON file, I can diff them before rolling out."
5. (1:10) Terminal: `python3 proxy.py -- python3 server.py` - "Or put it in
   front of the MCP server and blocked calls never arrive. audit.jsonl is
   the log, tail it live."
6. (1:25) "Free for small audits. Premium is one-time if you want the
   templates and full report. Link below."

Things not to claim: that it makes an agent safe, any user counts, any
benchmark beyond the 8 hand-written bench cases.
