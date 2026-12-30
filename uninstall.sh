#!/bin/sh
# Removes what install.sh put in ~/.local/bin (or the dir you pass).
set -e
DEST="${1:-$HOME/.local/bin}"
for f in mcp-guard mcpguard.py proxy.py http_proxy.py; do rm -f "$DEST/$f"; done
echo "removed mcp-guard from $DEST (your policy/audit files were left alone)"
echo "pip install? remove that with:  pip uninstall mcp-guard"
