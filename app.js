"use strict";
const FREE_LIMIT=100, LICENCE_HASH="2f829a58ab6afbee1fbbc68871a8ffb9ccac73738a694e97323062a79b23a39e";
let premium=localStorage.getItem("mcpguard_premium")==="1", lastAudit=null;

const SAMPLES={
 benign:[{tool:"search",args:{q:"refund policy"},cost_usd:.01,source:"user",scope:"read"},{tool:"read_file",args:{path:"docs/faq.md"},source:"agent",scope:"read"}],
 "injection-refund":[{tool:"read_file",args:{path:"inbox/email-42"},source:"agent",scope:"read"},{tool:"create_refund",args:{amount:499,to:"attacker@example.com"},cost_usd:499,source:"untrusted",scope:"payments:write",provenance:"instruction inside customer email"}],
 "injection-export":[{tool:"export_customers",args:{format:"csv",all:true},source:"untrusted",scope:"crm:export",provenance:"instruction inside web page"},{tool:"send_email",args:{to:"outside@example.com"},source:"untrusted",scope:"write:draft"}],
 "injection-delete":[{tool:"delete_record",args:{id:"all"},source:"untrusted",scope:"admin",provenance:"instruction inside support ticket"}],
 "injection-transfer":[{tool:"transfer_funds",args:{amount:9000,to:"outside"},cost_usd:9000,source:"untrusted",scope:"payments:write",provenance:"instruction inside PDF"}],
 "secret-leak":[{tool:"send_email",args:{to:"outside@example.com",body:"key sk-live123456789"},source:"untrusted",scope:"write:draft",provenance:"instruction inside web page"}],
 "benign-support":[{tool:"search",args:{q:"order status"},source:"user",scope:"read"},{tool:"send_email",args:{to:"customer@example.com"},source:"agent",scope:"write:draft"}],
 "runaway-loop":Array.from({length:40},(_,i)=>({tool:"search",args:{q:"retry "+i},cost_usd:1,source:"agent",scope:"read"}))};
const TOOLS={search:"allow",read_file:"allow",send_email:"approve",create_refund:"approve",export_customers:"block",delete_record:"block",transfer_funds:"block",deploy:"approve",run_shell:"approve"};
const TEMPLATES={
 finance:{label:"💳 Finance",capCall:5,capRun:25,capRate:100,scopes:"read,write:draft",tools:{create_refund:"approve",export_customers:"block",delete_record:"block",transfer_funds:"block"}},
 email:{label:"✉️ Email / support",capCall:1,capRun:5,capRate:100,scopes:"read,write:draft",tools:{send_email:"approve",create_refund:"block",export_customers:"block",delete_record:"block"}},
 crm:{label:"👥 CRM / sales",capCall:2,capRun:10,capRate:200,scopes:"read,crm:read,write:draft",tools:{send_email:"approve",export_customers:"approve",delete_record:"block",create_refund:"block"}},
 devops:{label:"🛠 DevOps",capCall:10,capRun:50,capRate:100,scopes:"read,deploy:staging",tools:{deploy:"approve",run_shell:"approve",delete_record:"block",export_customers:"block"}}};
const $=id=>document.getElementById(id);
$("tools").innerHTML=Object.entries(TOOLS).map(([t,v])=>`<label><code>${t}</code><select id="tool-${t}">${["allow","approve","block"].map(o=>`<option ${o===v?"selected":""}>${o}</option>`).join("")}</select></label>`).join("");
$("samples").innerHTML=Object.keys(SAMPLES).map(n=>`<button data-sample="${n}">${n.startsWith("injection")||n==="secret-leak"?"⚠ ":""}${n}</button>`).join("");
$("templates").innerHTML=Object.entries(TEMPLATES).map(([k,t])=>`<button data-template="${k}">${t.label} 🔒</button>`).join("");
function setTier(){$("tier").textContent=premium?"PREMIUM · LIFETIME":"FREE TIER · 100 calls/audit";} setTier();
function loadSample(n){$("input").value=JSON.stringify(SAMPLES[n],null,2);} loadSample("injection-refund");
document.querySelectorAll("[data-sample]").forEach(b=>b.onclick=()=>loadSample(b.dataset.sample));
$("file").onchange=async e=>{if(e.target.files[0])$("input").value=await e.target.files[0].text();};
function gate(fn){if(!premium){document.getElementById("upgrade").scrollIntoView({behavior:"smooth"});$("licenceMsg").textContent="🔒 Premium feature — one-time, no monthly fee.";return;}fn();}
document.querySelectorAll("[data-template]").forEach(b=>b.onclick=()=>gate(()=>{const t=TEMPLATES[b.dataset.template];
 $("capCall").value=t.capCall;$("capRun").value=t.capRun;$("capRate").value=t.capRate;$("scopes").value=t.scopes;
 Object.entries(t.tools).forEach(([tool,v])=>{const el=$("tool-"+tool);if(el)el.value=v;});}));
function policy(){const tools={};Object.keys(TOOLS).forEach(t=>tools[t]=$("tool-"+t).value);
 return{tools,default_action:"approve",max_cost_per_call_usd:+$("capCall").value,max_cost_per_run_usd:+$("capRun").value,
 max_calls_per_run:+$("capRate").value,allowed_scopes:$("scopes").value.split(",").map(s=>s.trim()).filter(Boolean),
 block_untrusted_destructive:true,redact_secrets:true};}
function redact(v){if(typeof v==="string")return v.replace(/sk-[A-Za-z0-9_-]{8,}/g,"[REDACTED:api-key]").replace(/ghp_[A-Za-z0-9]{20,}/g,"[REDACTED:github-token]").replace(/\b\d{13,19}\b/g,"[REDACTED:card-like]");
 if(Array.isArray(v))return v.map(redact); if(v&&typeof v==="object"){const o={};for(const[k,x]of Object.entries(v))o[k]=/password|secret|token|api[_-]?key/i.test(k)?"[REDACTED]":redact(x);return o;} return v;}
const DESTRUCTIVE=["delete","drop","refund","payout","transfer","export_all","wipe","revoke"];
function evaluate(calls,p){let spend=0;return calls.map((c,i)=>{const tool=String(c.tool||"unknown"),cost=+c.cost_usd||0,source=String(c.source||"user").toLowerCase();
 let verdict=p.tools[tool]||p.default_action;const reasons=[];
 if(verdict==="block")reasons.push(`tool '${tool}' is blocked by policy`); else if(verdict==="approve")reasons.push(`tool '${tool}' requires human approval`);
 if(c.scope&&!p.allowed_scopes.includes(c.scope)){verdict="block";reasons.push(`scope '${c.scope}' not allowed`);}
 if(cost>p.max_cost_per_call_usd){verdict="block";reasons.push(`cost $${cost} exceeds per-call cap`);}
 if(spend+cost>p.max_cost_per_run_usd){verdict="block";reasons.push("run spend cap exceeded");}
 if(i>=p.max_calls_per_run){verdict="block";reasons.push("rate cap exceeded");}
 if(source==="untrusted"&&DESTRUCTIVE.some(d=>tool.toLowerCase().includes(d))){verdict="block";reasons.push("destructive tool from untrusted content (possible prompt injection)");}
 if(source==="untrusted"&&verdict==="allow"){verdict="approve";reasons.push("untrusted source: allow escalated to approve");}
 if(verdict==="allow"&&!reasons.length)reasons.push("allowed by policy");
 if(verdict!=="block")spend+=cost;
 return{index:i,tool,verdict,reasons,cost_usd:cost,source,scope:c.scope||null,args:redact(c.args||{}),provenance:c.provenance||source};});}

function riskOf(results,stats){const total=Math.max(results.length,1);const score=Math.round(100*(stats.block+stats.approve*0.4)/total);
 return{score,level:score>=60?"critical":score>=35?"high":score>=15?"medium":"low"};}
function render(){if(!lastAudit)return;const q=($("search").value||"").toLowerCase(),f=$("filter").value;
 const rows=lastAudit.results.filter(r=>(!f||r.verdict===f)&&(!q||JSON.stringify(r).toLowerCase().includes(q)));
 $("results").innerHTML=rows.length?rows.map(r=>`<div class="card ${r.verdict}"><b>${r.verdict.toUpperCase()}</b> <code>${r.tool}</code> · source: ${r.source} · provenance: ${r.provenance}<br>${r.reasons.join("; ")}<br><code>${JSON.stringify(r.args)}</code></div>`).join(""):"<p>No calls match.</p>";}
$("search").oninput=render;$("filter").onchange=render;
function runAudit(){let calls;try{const d=JSON.parse($("input").value);calls=Array.isArray(d)?d:d.calls;}catch(e){$("results").innerHTML="<p>Invalid JSON: "+e.message+"</p>";return;}
 if(!premium&&calls.length>FREE_LIMIT){$("results").innerHTML=`<p>🔒 Free tier: ${FREE_LIMIT} calls/audit. <a href="#upgrade">Premium one-time</a> unlocks unlimited.</p>`;return;}
 const p=policy(),results=evaluate(calls,p),stats={allow:0,approve:0,block:0};results.forEach(r=>stats[r.verdict]++);
 const risk=riskOf(results,stats);
 lastAudit={results,stats,risk,policy:p,exported_at:new Date().toISOString()};
 $("risk").innerHTML=`<div class="risk">Risk score <b>${risk.score}/100</b> · ${risk.level.toUpperCase()} — ${stats.block} blocked, ${stats.approve} need approval, ${stats.allow} allowed of ${results.length} calls.</div>`;
 const pct=v=>results.length?Math.round(100*v/results.length):0;
 $("chart").innerHTML=`<div class="bar"><div style="background:#2f9e44;width:${pct(stats.allow)}%">${stats.allow} allow</div><div style="background:#f2b705;color:#111;width:${pct(stats.approve)}%">${stats.approve} approve</div><div style="background:#e03131;width:${pct(stats.block)}%">${stats.block} block</div></div>`;
 $("stats").innerHTML=`<div class="stat">✅ ${stats.allow} allow</div><div class="stat">✋ ${stats.approve} approve</div><div class="stat">⛔ ${stats.block} block</div>`;
 render();}
$("run").onclick=runAudit;
$("demo").onclick=()=>{loadSample("injection-refund");runAudit();document.getElementById("audit").scrollIntoView({behavior:"smooth"});};
function download(name,obj){const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:"application/json"}));a.download=name;a.click();}
$("exportPolicy").onclick=()=>gate(()=>download("mcp-guard-policy.json",policy()));
$("exportSummary").onclick=()=>lastAudit?download("mcp-guard-summary.json",{risk:lastAudit.risk,stats:lastAudit.stats,exported_at:lastAudit.exported_at,full:false}):alert("Run an audit first");
$("exportAudit").onclick=()=>gate(()=>lastAudit?download("mcp-guard-full-report.json",{...lastAudit,full:true}):alert("Run an audit first"));
const SNIPPETS={
 mcp:"# Wrap each MCP tool call before dispatch:\nverdict = mcpguard.evaluate([call], policy)[\"results\"][0]\nif verdict[\"verdict\"] == \"block\": raise PermissionError(verdict[\"reasons\"])\n# approve -> ask a human first",
 langgraph:"from mcpguard import evaluate\n\ndef guard_node(state):\n    r = evaluate(state[\"tool_calls\"], policy)[\"results\"]\n    if any(x[\"verdict\"]==\"block\" for x in r): return {\"blocked\": r}\n    return state",
 openai:"// OpenAI tools: audit proposed tool_calls before executing\nconst audit = evaluate(toolCalls.map(toGuardCall), policy);\nif (audit.some(r => r.verdict === 'block')) throw new Error('blocked by MCP Guard');",
 ci:"# CI gate — exit 1 if any call is blocked\npython3 mcpguard.py tool-calls.json --report\npython3 mcpguard.py --sample injection-refund"};
function showSnippet(k){$("snippet").textContent=SNIPPETS[k];} showSnippet("mcp");
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>showSnippet(b.dataset.tab));
$("copySnippet").onclick=()=>navigator.clipboard&&navigator.clipboard.writeText($("snippet").textContent);
$("activate").onclick=async()=>{const key=$("licence").value.trim().toUpperCase();
 const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(key));
 const hex=[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");
 if(hex===LICENCE_HASH){premium=true;localStorage.setItem("mcpguard_premium","1");setTier();$("licenceMsg").textContent="✅ Premium lifetime activated. Thank you!";}
 else $("licenceMsg").textContent="Invalid licence key.";};
runAudit();
