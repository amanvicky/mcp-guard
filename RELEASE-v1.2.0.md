# mcp-guard v1.2.0

Easier to try, share and wire in. Same rules engine, same one-time
premium, still local only.

- Sample gallery: eight samples with a line on what to watch, one
  click to run (`--gallery`)
- Policy templates in `templates/`: two free starters, premium pack
  listed with the files readable (`--marketplace`)
- Shareable audit link: log and policy encoded in the link fragment,
  secrets redacted, no server (`--share-link`, `--decode-share`)
- README badge, markdown or plain SVG (`--badge`, `--badge-svg`)
- Audit diff between runs (`--diff-audit`) and a what-if simulator
  that saves nothing (`--what-if`, page fold)
- GitHub Action, pre-commit and VS Code task snippets
  (`--snippet`, copies in `examples/`)
- Getting-started checklist with progress on the page (`--checklist`)
- Helpful empty states instead of blank boxes

Honest limits, same as before: rules, not a model. A share link
contains the log, so treat it like the log. The badge is a snapshot
of one run.
