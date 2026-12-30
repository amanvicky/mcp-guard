# Hard questions

**Why trust a small tool with no users shown?**
Don't, on my say-so. Read the code (it is one main Python file plus
two proxies), run the 150 tests, and try your own log on the demo
page. Nothing is uploaded, so trying it costs you nothing but time.

**Is this just keyword filtering?**
No. Verdicts combine per-tool rules, allowed scopes, spend caps per
call and per run, call-rate caps, and where the instruction came
from. A refund under the cap from untrusted content still blocks.
The bench report shows a keyword filter for comparison, with the
caveat that I wrote both sides of that comparison.

**Will it make my agent safe?**
No tool can promise that, and this one does not. It is a set of
rules, not a model. If your policy allows send_email, it will not
notice a particular email is a bad idea. It narrows what a poisoned
email, page, or doc can make the agent do, and logs the rest.

**What happens to my logs and keys?**
They stay on your machine. The page runs locally, the CLI and
proxies run locally, and secrets found in arguments are redacted
in audit output. There is no account and no server of mine in the
path. Details in security.md in this folder.

**What if it blocks real work?**
Every block names its reasons. Narrow the rule for that tool, use
approve instead of block, or run dry-run/shadow mode first to see
what would change before enforcing it. The fix-next checklist
orders this by what could hurt first.

**What does premium add, and is free crippled?**
Free is the whole checker with a 100-call audit limit. Premium is
one-time (no subscription) and removes limits, adds template
policies, the full report with compliance mapping notes, exports,
incident bundle, and team roles. Sample outputs are in samples/
so you can see what you would get before paying anything.

**Who maintains this if something breaks?**
One person, in the open, on GitHub. Releases and changelog are in
the repo; security reports go through private vulnerability
reporting. See maintainer.md.
