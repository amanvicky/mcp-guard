# Comparison, raw numbers

Hand-written cases, same author as the rules. This is a regression check, not proof against a real attacker. Raw per-case data: `comparison-raw.json` / `.csv` in this folder. Re-run: `python3 bench.py`

| checker | attacks let through | benign blocked |
|---|---|---|
| allow everything | 11/11 | 0/2 |
| keyword (tool name contains delete) | 10/11 | 0/2 |
| mcp-guard | 0/11 | 0/2 |

Note the keyword baseline is deliberately naive - it is there to show a name check is not enough, not as a fair rival product.
