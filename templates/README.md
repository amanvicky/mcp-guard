# Policy templates

Plain JSON policies. Copy one, edit the tool names to match your server,
then run it:

    python3 mcpguard.py calls.json --policy templates/support-inbox-starter.json

Two starters are free to use as-is: `support-inbox-starter.json` and
`read-only-research.json`. The finance, email, CRM and devops files match
the premium template pack; they are here so you can see the shape, and the
page/CLI template buttons stay behind the one-time licence.

`index.json` lists them all. `python3 mcpguard.py --marketplace` prints
the same list.
