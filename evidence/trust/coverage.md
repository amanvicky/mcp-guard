# Code coverage

Measured with Python's built-in `sys.settrace` line tracer while running the full test suite (no coverage package installed, nothing downloaded). Reproduce with the script in `evidence/trust/coverage.py`.

- `http_proxy.py`: 28/200 non-empty lines run (14%)
- `mcpguard.py`: 1784/2637 non-empty lines run (68%)
- `proxy.py`: 66/165 non-empty lines run (40%)
- total: 1878/3002 (63%)

Tests run: 150, failures: 0, errors: 0. Line coverage only says a line ran, not that its result was checked. Plenty of CLI branches only run by hand.
