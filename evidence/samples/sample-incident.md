# Sample incident bundle (contents)

What the premium incident export contains, shown for the refund sample.
Sample data only; addresses and keys are redacted.

- audit.json - every verdict with reasons and provenance
- report - risk score and verdict counts
- policy as-run - the exact rules in force
- timeline - calls in order
- file hashes - so edits after export are visible

Verdicts: {'allow': 1, 'approve': 0, 'block': 1}
Risk: {'score': 50, 'level': 'high', 'blocked': 1, 'needs_approval': 0, 'allowed': 1, 'total': 2}/100
