# Test report

Run it yourself:

    python3 -m unittest discover -s tests -v

Last full run while writing this page (2026-12-30, v2.0.0):
**150 tests, all passing.** That count is checkable - the command
above prints it.

Where they live:

| File | Tests | Covers |
|---|---:|---|
| tests/test_mcpguard.py | 22 | core verdicts, caps, scopes, redaction, samples |
| tests/test_proxy.py | 7 | stdio proxy forwarding and blocking |
| tests/test_max.py | 12 | HTTP proxy, rules, budgets, hash chain, SIEM |
| tests/test_v1.py | 15 | plugins, routing, metrics, backup, installers |
| tests/test_v11.py | 11 | env policies, signed bundles, dry/shadow, doctor |
| tests/test_fuzz.py | 7 | junk input fed in on purpose; a crash is a bug |
| tests/test_v12.py | 15 | gallery, templates, share links, badge, diff |
| tests/test_v13.py | 10 | tour, recommender, fixes, offline, recovery |
| tests/test_v14.py | 13 | playground, history, compare, alerts, cron |
| tests/test_v15.py | 21 | replay, policy grade, coverage, scenarios, undo |
| tests/test_v20.py | 17 | monitor, session graph, blast radius, palette |

What tests cannot prove: that the rules match your risk. They prove
the engine does what the policy says, including on malformed input.
Your policy choices are still yours to review - `--policy-grade`
and `--coverage` help spot gaps.
