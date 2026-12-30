#!/bin/sh
# mcp-guard installer for macOS and Linux.
#   curl -fsSL https://raw.githubusercontent.com/amanvicky/mcp-guard/main/install.sh | sh
# or from a clone:  sh install.sh [dest-dir]
set -e
DEST="${1:-$HOME/.local/bin}"
REPO="https://raw.githubusercontent.com/amanvicky/mcp-guard/main"
mkdir -p "$DEST"
if [ -f mcpguard.py ] && [ -f proxy.py ]; then
  for f in mcpguard.py proxy.py http_proxy.py; do cp "$f" "$DEST/$f"; done
else
  command -v curl >/dev/null || { echo "curl not found. Install curl, or clone the repo and run sh install.sh from inside it."; exit 1; }
  for f in mcpguard.py proxy.py http_proxy.py; do
    curl -fsSL "$REPO/$f" -o "$DEST/$f" || { echo "download failed for $f - check your connection, then re-run."; exit 1; }
  done
fi
cat > "$DEST/mcp-guard" <<EOF
#!/bin/sh
exec python3 "$DEST/mcpguard.py" "\$@"
EOF
chmod +x "$DEST/mcp-guard" "$DEST/mcpguard.py" "$DEST/proxy.py" "$DEST/http_proxy.py"
command -v python3 >/dev/null || echo "note: python3 not found on PATH - install Python 3.10+ first, then re-run."
case ":$PATH:" in *":$DEST:"*) ;; *) echo "note: $DEST is not on your PATH. Add:  export PATH=\"$DEST:\$PATH\"";; esac
echo "installed mcp-guard to $DEST"
echo "next:  mcp-guard --init --yes   then   mcp-guard --sample injection-refund"
