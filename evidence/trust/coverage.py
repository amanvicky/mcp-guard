import os, json, hashlib, subprocess, sys, csv, io, datetime
root=os.path.expanduser("~/workspace/projects/mcp-guard"); os.chdir(root)
os.makedirs("evidence/trust",exist_ok=True); os.makedirs(".github/workflows",exist_ok=True)
# comparison raw
sys.path.insert(0,root)
from mcpguard import ATTACKS, evaluate
def keyword(calls): return any("delete" in c["tool"] for c in calls)
rows=[]
for name,case in ATTACKS.items():
    calls=case["calls"]; exp=case["expect"]
    guard=evaluate(calls)["results"][-1]["verdict"]
    rows.append({"case":name,"expect":exp,"allow_all":"allow","keyword":"block" if keyword(calls) else "allow","mcp_guard":guard,"tools":[c["tool"] for c in calls]})
json.dump(rows,open("evidence/trust/comparison-raw.json","w"),indent=2)
with open("evidence/trust/comparison-raw.csv","w",newline="") as f:
    w=csv.DictWriter(f,fieldnames=["case","expect","allow_all","keyword","mcp_guard","tools"]);w.writeheader()
    for r in rows: w.writerow({**r,"tools":";".join(r["tools"])})
def stats(key):
    atk=[r for r in rows if r["expect"]=="block"]; ben=[r for r in rows if r["expect"]=="allow"]
    return sum(1 for r in atk if r[key]!="block"),len(atk),sum(1 for r in ben if r[key]=="block"),len(ben)
comp="# Comparison, raw numbers\n\nHand-written cases, same author as the rules. This is a regression check, not proof against a real attacker. Raw per-case data: `comparison-raw.json` / `.csv` in this folder. Re-run: `python3 bench.py`\n\n| checker | attacks let through | benign blocked |\n|---|---|---|\n"
for label,key in [("allow everything","allow_all"),("keyword (tool name contains delete)","keyword"),("mcp-guard","mcp_guard")]:
    a,at,b,bt=stats(key); comp+=f"| {label} | {a}/{at} | {b}/{bt} |\n"
comp+="\nNote the keyword baseline is deliberately naive - it is there to show a name check is not enough, not as a fair rival product.\n"
open("evidence/trust/comparison.md","w").write(comp)
# coverage via settrace
import unittest
targets={os.path.join(root,f) for f in ["mcpguard.py","proxy.py","http_proxy.py"]}
executed={t:set() for t in targets}
def tracer(frame,event,arg):
    fn=os.path.abspath(frame.f_code.co_filename)
    if fn in targets:
        if event=="line": executed[fn].add(frame.f_lineno)
        return tracer
    return None
suite=unittest.TestLoader().discover("tests")
sys.settrace(tracer)
result=unittest.TextTestRunner(verbosity=0).run(suite)
sys.settrace(None)
cov="# Code coverage\n\nMeasured with Python's built-in `sys.settrace` line tracer while running the full test suite (no coverage package installed, nothing downloaded). Reproduce with the script in `evidence/trust/coverage.py`.\n\n"
total_e=total_l=0
for t in sorted(targets):
    lines=open(t).read().splitlines()
    exec_lines=[i+1 for i,l in enumerate(lines) if l.strip() and not l.strip().startswith("#")]
    hit=len(executed[t]&set(exec_lines)); total_e+=hit; total_l+=len(exec_lines)
    cov+=f"- `{os.path.basename(t)}`: {hit}/{len(exec_lines)} non-empty lines run ({hit/len(exec_lines):.0%})\n"
cov+=f"- total: {total_e}/{total_l} ({total_e/total_l:.0%})\n\nTests run: {result.testsRun}, failures: {len(result.failures)}, errors: {len(result.errors)}. Line coverage only says a line ran, not that its result was checked. Plenty of CLI branches only run by hand.\n"
open("evidence/trust/coverage.md","w").write(cov)
print(cov)
# SBOM cyclonedx minimal, zero deps
sbom={"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"metadata":{"component":{"type":"application","name":"mcp-guard","version":"2.0.0"}},"components":[],"dependencies":[{"ref":"mcp-guard","dependsOn":[]}],"note":"No third-party runtime dependencies. Python standard library only; build backend setuptools>=61 at build time only (pyproject.toml)."}
json.dump(sbom,open("evidence/trust/sbom.cdx.json","w"),indent=2)
