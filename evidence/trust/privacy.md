# Privacy: where network calls exist, and where they do not

The audit itself makes no network calls. Paste a log into the page
or run the CLI on a file and nothing leaves the machine. There is
no analytics, no account, no telemetry in the code.

Network code does exist, but only behind features you switch on
and point at an address yourself. Raw grep output is in
`privacy-grep.txt` next to this file; check it yourself:

    grep -rnE "urllib|fetch\(|XMLHttpRequest|WebSocket" mcpguard.py app.js

The hits, honestly listed:
- `--check-update` asks GitHub for the latest release tag.
- `--import-url` fetches the URL you give it.
- Approval/alert webhooks POST to the URL you configure.
- `http_proxy.py` forwards allowed calls to your upstream server -
  that is its job.
- The page fetches only when you use import-from-URL, the webhook
  test button, or the live monitor polling an address you typed.
- `sw.js` caches the page files for offline use; logs are not cached.

If you never use those, the tool never touches the network.
