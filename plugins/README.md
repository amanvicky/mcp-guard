# Custom rule plugins

Drop a `.py` file in a folder, point `--plugins` at it:

    python3 mcpguard.py calls.json --plugins plugins/

A plugin defines `check(call, result)`. Return nothing, a verdict
(`"approve"` / `"block"`), or `{"verdict": ..., "reason": ...}`.
Plugins can only make a verdict stricter, never loosen one.

Plugins are your own code and run with your permissions. Only load
folders you trust - same as running any script someone sent you.
