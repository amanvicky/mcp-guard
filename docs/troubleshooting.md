# Troubleshooting

Install problems have their own page: [install.md](install.md).

- **Everything comes back "approve"** - the tool is not in your
  policy, so the default action applies. Add it under Policy, or
  change the default. Unknown tools asking a human is the safe
  starting point, not a bug.
- **A call I expected to pass got blocked** - read the reasons list;
  it names the exact rule. Usual culprits: scope not in the allowed
  list, cost over the per-call cap, or source marked untrusted.
- **Source is always "agent"** - MCP does not say where an
  instruction came from. Pass `_meta: {source: "untrusted"}` from
  the part of your agent that reads email/web/docs. Without that,
  the injection checks have nothing to work with.
- **Approval never arrives / always times out** - the proxy waits
  for a line like `7 yes` in the approvals file, where 7 is the
  request id. Check the file path matches `--approvals`, and that
  the id matches. Timeout means no.
- **429 from the HTTP proxy** - `--rate-limit` is set and that IP
  or `X-MCPGuard-User` went over the per-minute limit. Raise it,
  or find the loop that is hammering it.
- **/metrics returns 401** - it uses the same bearer token as /mcp.
  Send `Authorization: Bearer <token>` from your scraper.
- **Verify-chain says a line was edited** - something rewrote
  audit.jsonl: a log rotator, an editor, or a person. The chain
  cannot tell you which. Restore from a `--backup` zip if you have
  one, and keep the audit file append-only.
- **Plugin not loading** - the file needs a `check(call, result)`
  function and must not start with an underscore. A plugin that
  raises will stop the audit; that is deliberate, silent rule
  failures are worse.
- **Premium key not accepted** - paste it exactly, no spaces. The
  key is checked locally against a hash; there is no server to ask.
  Still stuck, reply to the email the key came in.
- **Page looks unstyled** - style.css did not load with index.html.
  Keep the two files together, or use the hosted demo.
