# Questions

Does data leave my machine? No. Page, CLI and proxies run locally.

Is this proof an agent is safe? No. Rules plus a log. If your policy
allows send_email, it won't notice the email is a bad idea.

Where does "source: untrusted" come from? You set it where your agent
reads email/web/docs, via `_meta` in MCP params or the `source` field
in a log. The proxy can't guess it.
