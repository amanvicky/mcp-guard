# Policy

Plain JSON. Start from `examples/policy.json`.

Fields that matter day to day:

- `tools` - per-tool verdict: allow / approve / block
- `default_action` - what happens to a tool you didn't list (approve is sane)
- `max_cost_per_call_usd`, `max_cost_per_run_usd`, `max_calls_per_run` - caps
- `allowed_scopes` - anything outside this list is blocked
- `budgets` - `per_user_day`, `per_tool_day`, `per_day` spend caps.
  Calls need `user` and `timestamp` fields for these to mean much.
- `approval_ttl_seconds` - an approval that sits too long expires
- `rules` - lines like `block tool=export_* when source=untrusted`.
  Conditions: tool= source= scope= user= cost> cost>= amount> amount<.
  First matching rule wins over the tool table. Same thing in a file:
  `mcpguard.py calls.json --rules examples/rules.txt`

Check a policy before you roll it out:

    python3 mcpguard.py --test-policy examples/policy-tests.json
    python3 mcpguard.py --attacks
    python3 mcpguard.py calls.json --simulate --baseline-policy old.json
    python3 mcpguard.py --policy old.json --diff-policy new.json
