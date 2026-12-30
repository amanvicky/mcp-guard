#!/bin/sh
# Copies the three scripts somewhere on your PATH. No dependencies.
set -e
DEST="${1:-$HOME/.local/bin}"
mkdir -p "$DEST"
for f in mcpguard.py proxy.py http_proxy.py; do cp "$f" "$DEST/mcp-guard-$f"; chmod +x "$DEST/mcp-guard-$f"; done
echo "installed to $DEST (mcp-guard-mcpguard.py, mcp-guard-proxy.py, mcp-guard-http_proxy.py)"
echo "try: python3 $DEST/mcp-guard-mcpguard.py --sample injection-refund"
