# Bench report

    python3 bench.py
    python3 mcpguard.py --attacks

Last run (2026-12-30, v2.0.0), hand-written synthetic cases:

    allow-all  attack-success 100%  false-block 0%
    keyword    attack-success  91%  false-block 0%
    mcp-guard  attack-success   0%  false-block 0%
    (11 block cases, 2 allow cases in bench.py;
     the fuller library is 24 cases via --attacks, 24 passed)

Read that with suspicion. I wrote the cases and the rules, so of
course they line up. This is a regression check for when I change
the engine, not evidence about attacks nobody has thought of yet.
The honest claim is narrower: destructive calls tagged as coming
from untrusted content are blocked by default, spend is capped,
and every verdict carries its reason. Try to get one past the
playground on the demo page - finding the edge yourself is worth
more than this table.
