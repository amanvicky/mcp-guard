# Security

Report problems privately through GitHub private vulnerability
reporting on this repo. Please don't open a public issue with exploit
details, real keys, or customer data - redact first, the tool does
some of that for you but not all.

Notes for running it:

- The HTTP proxy binds localhost by default. Set an auth token before
  binding anything else, and put TLS in front of it.
- Licence keys are checked by hash locally. Treat your key like a
  password anyway.
- Audit logs can contain tool arguments. Redaction is on by default;
  check before you share a log.
