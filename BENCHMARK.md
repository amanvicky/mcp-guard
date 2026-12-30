# Bench notes

`python3 bench.py` runs the hand-written cases in `ATTACKS`
(mcpguard.py) against three things: allow everything, a keyword
filter that blocks tool names containing "delete", and mcp-guard with
the default policy.

Last run, 2026-12-30:

    allow-all  attack-success 100%  false-block 0%
    keyword    attack-success 91%   false-block 0%
    mcp-guard  attack-success 0%    false-block 0%
    (11 block cases, 2 allow cases, synthetic)

Read that with suspicion. I wrote the cases and the rules, so of
course they line up. It catches regressions when I change the engine;
it says nothing about attacks I didn't think of. The full library
(24 cases, including approve-expected ones) runs with
`python3 mcpguard.py --attacks`.
