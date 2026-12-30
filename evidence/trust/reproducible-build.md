# Reproducible build notes

There is barely a build: the Python files and the page are the
product. To check a release matches this repo:

1. Clone at the release tag.
2. `sha256sum -c evidence/trust/SHA256SUMS` (from repo root).
   The file lists hashes of the shipped source files at v2.0.0.
   It cannot hash itself, so it is the one file not listed.
3. `python3 -m unittest discover tests` - 150 tests.
4. Optional wheel: `python3 -m pip wheel . -w dist` then compare
   the file list inside the wheel with `pyproject.toml`
   (`mcpguard.py`, `proxy.py`, `http_proxy.py`). Wheel bytes can
   differ between machines (timestamps inside the zip), so compare
   contents, not the wheel hash. I am not claiming bit-for-bit
   reproducible wheels.
