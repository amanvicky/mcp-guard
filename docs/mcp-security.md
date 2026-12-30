# MCP security: check the tool call, not just the prompt

If your agent can call tools, the risky moment is not the chat.
It is the second the tool runs: a refund goes out, a table gets
exported, a record gets deleted. MCP makes connecting tools
easy. It does not decide whether a given call should happen.
That decision is yours, and it helps to make it in code, in
front of the server, where the model cannot talk its way past it.

Demo: https://amanvicky.github.io/mcp-guard/
Repo: https://github.com/amanvicky/mcp-guard

## The failure this is about

An agent reads an email, a web page, a support ticket or a doc.
Inside that content is an instruction: refund this, export that,
ignore the earlier rules. The agent, trying to be helpful,
proposes the tool call. If nothing checks the call, it runs.

Prompt wording alone does not fix this. The model is doing what
models do with text. Put the check where the call is made.

## What to check on every call

- Tool: is this tool allowed at all, for this agent, in this
  environment? Read-only tools and write tools are different
  risks. Treat them that way.
- Source: where did the instruction come from? A user request
  and text the agent read are not the same thing. Destructive
  calls that trace back to untrusted content should be blocked
  or sent to a human by default.
- Scope: read or write, one record or everything, internal or
  external. A call can use an allowed tool in a scope you never
  meant to grant.
- Amount and rate: cap spend per call and per run, and cap how
  often calls happen. Runaway loops are a cost problem before
  they are a security headline.
- Secrets in arguments: keys, tokens and card-shaped numbers
  should be redacted in logs and blocked from leaving through
  tools that were never meant to carry them.
- Provenance: keep a record of who or what asked, what was
  decided, and why. When someone asks "who approved that?",
  a chat transcript is a weak answer.

## Allow, ask, block

Three outcomes cover most cases. Allow the routine. Block the
clearly wrong. Ask a human for the rest, with the call, the
amount and the source in front of them. Approvals that show
nothing become rubber stamps, so show the parts that matter.

Start in dry run or shadow mode if you are unsure. See what
would have been blocked, fix the rules, then enforce. Turning
on strict rules blind is how people end up disabling the guard.

## Where mcp-guard fits

mcp-guard is a small local guard for MCP and other agent tools.
Paste a call log into the page, run the CLI in CI (exit code 1
when something is blocked), or put the stdio/HTTP proxy between
your MCP client and server so blocked calls never reach the
server. Decisions go to a hash-chained audit log. Nothing is
uploaded; it runs on your machine.

Free tier is the whole checker up to 100 calls per audit.
Premium is one-time, no subscription, for unlimited audits and
the reporting parts.

## Honest limits

This is rules, not a model. If your policy allows send_email,
it will not notice the email is a bad idea. It also depends on
you marking where instructions came from; wire the source field
where your agent reads untrusted content. A guard with honest
limits beats a promise of "agent safety" that nobody can check.

Related: [prompt-injection-guard.md](prompt-injection-guard.md),
[policy.md](policy.md), [proxy.md](proxy.md), [faq.md](faq.md)
