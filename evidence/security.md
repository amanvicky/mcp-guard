# Security notes

- Local only: page, CLI, stdio proxy, and HTTP proxy all run on
  your machine. No account, no telemetry, nothing uploaded.
- Audit logs can contain tool arguments. Redaction of keys,
  tokens, and common personal data is on by default; check a log
  before sharing it anyway.
- The HTTP proxy binds localhost by default. Set an auth token
  before binding anything else, and put TLS in front of it.
- Licence keys are checked by hash locally. Treat your key like a
  password anyway.
- Plugins are your own code running with your permissions. Only
  load plugin folders you trust.
- Signed policy bundles use a shared secret (HMAC). Anyone with
  the key can sign; it detects tampering, it is not identity proof.
- Report problems privately through GitHub private vulnerability
  reporting on this repo. Please redact keys and customer data
  first - the tool helps, but check.
