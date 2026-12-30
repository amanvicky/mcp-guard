# Moving to v1.0

Short version: nothing you have breaks. Policies, audit logs,
approvals files and licence keys from v0.x keep working as they are.

What changed:

- `--version` exists now and prints 1.0.0.
- New optional flags: `--plugins`, `--routes`, `--rate-limit`,
  `--metrics`, `--charts`, `--alert-rule`, `--backup`, `--restore`,
  `--export-profiles`, `--import-profiles`, `--schedule-tests`,
  `--check-update`, `--init`. None of them change old behaviour
  unless you pass them.
- The HTTP proxy gained `GET /metrics` (Prometheus text, same auth
  as the rest) and returns 429 when `--rate-limit` is set and a
  caller goes over. If you scrape it, add the bearer token header.
- `install.sh` now installs a `mcp-guard` command instead of three
  `mcp-guard-*.py` copies. Old copies still run; delete them with
  the new uninstall script if you want a clean folder.
- The page gained backup/restore and profile export/import. Browser
  storage keys are unchanged, so saved policies and profiles are
  still there after the update.

If a plugin folder is passed, plugin verdicts can only tighten a
verdict (allow -> approve -> block), never loosen one. That is on
purpose.
