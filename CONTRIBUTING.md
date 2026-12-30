# Contributing

Small tool, plain code, no dependencies. Keep it that way if you can.

    python3 -m unittest discover -s tests -v
    python3 bench.py
    python3 mcpguard.py --attacks

Add a test with any behaviour change. Attack cases go in `ATTACKS`
in mcpguard.py with the verdict you expect and why, in the name.
Wording: plain, specific, no marketing. If a sentence would fit any
product, cut it.
