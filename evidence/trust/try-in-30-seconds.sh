#!/bin/sh
# No install, no account, nothing uploaded. Run from a clone:
#   sh evidence/trust/try-in-30-seconds.sh
set -e
cd "$(dirname "$0")/../.."
echo "1) A refund an agent was talked into by an email:"
python3 mcpguard.py --sample injection-refund || true
echo
echo "2) The hand-written attack library:"
python3 bench.py
echo
echo "3) Tests (takes a few seconds):"
python3 -m unittest discover tests 2>&1 | tail -3
