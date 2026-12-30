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
let TOOLS={search:"allow",read_file:"allow",send_email:"approve",create_refund:"approve",export_customers:"block",delete_record:"block",transfer_funds:"block",deploy:"approve",run_shell:"approve"};
const TEMPLATES={
 finance:{label:"Finance",capCall:5,capRun:25,capRate:100,scopes:"read,write:draft",tools:{create_refund:"approve",export_customers:"block",delete_record:"block",transfer_funds:"block"}},
 email:{label:"Email / support",capCall:1,capRun:5,capRate:100,scopes:"read,write:draft",tools:{send_email:"approve",create_refund:"block",export_customers:"block",delete_record:"block"}},
 crm:{label:"CRM / sales",capCall:2,capRun:10,capRate:200,scopes:"read,crm:read,write:draft",tools:{send_email:"approve",export_customers:"approve",delete_record:"block",create_refund:"block"}},
 devops:{label:"DevOps",capCall:10,capRun:50,capRate:100,scopes:"read,deploy:staging",tools:{deploy:"approve",run_shell:"approve",delete_record:"block",export_customers:"block"}}};
const $=id=>document.getElementById(id);
let TOOLOPTS={};
function renderTools(){$("tools").innerHTML=Object.entries(TOOLS).map(([t,v])=>{const o=TOOLOPTS[t]||{};
 return `<div class="toolrow"><div class="row"><code style="flex:2">${t}</code>
 <select id="tool-${t}" data-tool="${t}" style="flex:1">${["allow","approve","block"].map(x=>`<option ${x===v?"selected":""}>${x}</option>`).join("")}</select>
 <input data-cap="${t}" type="number" step="0.5" placeholder="cap override" value="${o.cap_usd??""}">
 <input data-note="${t}" placeholder="note" value="${o.note||""}">
 <label><input type="checkbox" data-quiet="${t}" ${o.quiet?"checked":""} style="width:auto"> quiet</label></div></div>`;}).join("");
 document.querySelectorAll("[data-tool]").forEach(el=>el.onchange=()=>{TOOLS[el.dataset.tool]=el.value;liveRetest();});
 document.querySelectorAll("[data-cap],[data-note],[data-quiet]").forEach(el=>el.onchange=()=>{
  const t=el.dataset.cap||el.dataset.note||el.dataset.quiet;TOOLOPTS[t]=TOOLOPTS[t]||{};
  if(el.dataset.cap)TOOLOPTS[t].cap_usd=el.value===""?undefined:+el.value;
  if(el.dataset.note)TOOLOPTS[t].note=el.value||undefined;
  if(el.dataset.quiet)TOOLOPTS[t].quiet=el.checked;liveRetest();});}
renderTools();
$("samples").innerHTML=Object.keys(SAMPLES).map(n=>`<button data-sample="${n}">${n.startsWith("injection")||n==="secret-leak"?"":""}${n}</button>`).join("");
$("templates").innerHTML=Object.entries(TEMPLATES).map(([k,t])=>`<button data-template="${k}">${t.label} (premium)</button>`).join("");
function setTier(){$("tier").textContent=premium?"PREMIUM · LIFETIME":"FREE TIER · 100 calls/audit";} setTier();
function loadSample(n){$("input").value=JSON.stringify(SAMPLES[n],null,2);} loadSample("injection-refund");
document.querySelectorAll("[data-sample]").forEach(b=>b.onclick=()=>loadSample(b.dataset.sample));
$("file").onchange=async e=>{if(e.target.files[0])$("input").value=await e.target.files[0].text();};
function gate(fn){if(!premium){document.getElementById("upgrade").scrollIntoView({behavior:"smooth"});$("licenceMsg").textContent="Premium feature — one-time, no monthly fee.";return;}fn();}
document.querySelectorAll("[data-template]").forEach(b=>b.onclick=()=>gate(()=>{const t=TEMPLATES[b.dataset.template];
 $("capCall").value=t.capCall;$("capRun").value=t.capRun;$("capRate").value=t.capRate;$("scopes").value=t.scopes;
 Object.entries(t.tools).forEach(([tool,v])=>{const el=$("tool-"+tool);if(el)el.value=v;});}));
function policy(){const tools={};Object.keys(TOOLS).forEach(t=>tools[t]=$("tool-"+t).value);
 return{tools,default_action:$("defaultAction").value,max_cost_per_call_usd:+$("capCall").value,max_cost_per_run_usd:+$("capRun").value,
 max_calls_per_run:+$("capRate").value,allowed_scopes:$("scopes").value.split(",").map(s=>s.trim()).filter(Boolean),
 block_untrusted_destructive:$("blockUntrusted").checked,redact_secrets:$("redactToggle").checked&&settings.redaction_level!=="off",
 redaction_level:settings.redaction_level,tool_options:TOOLOPTS,
 environment:$("optEnv")? $("optEnv").value:"dev",approval_ttl_seconds:(+$("optTtl").value||15)*60,
 budgets:{per_user_day:+$("budgetUser").value||undefined,per_tool_day:+$("budgetTool").value||undefined,per_day:+$("budgetDay").value||undefined}};}
function redact(v){if(settings.redaction_level==="off")return v;
 if(typeof v==="string"){let out=v.replace(/sk-[A-Za-z0-9_-]{8,}/g,"[REDACTED:api-key]").replace(/ghp_[A-Za-z0-9]{20,}/g,"[REDACTED:github-token]").replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}/g,"[REDACTED:jwt]");
  if(settings.redaction_level==="pii")out=out.replace(/\b\d{13,19}\b/g,"[REDACTED:card-like]").replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g,"[REDACTED:email]").replace(/\b\d{3}-\d{2}-\d{4}\b/g,"[REDACTED:ssn-like]");
  return out;}
 if(Array.isArray(v))return v.map(redact); if(v&&typeof v==="object"){const o={};for(const[k,x]of Object.entries(v))o[k]=/password|secret|token|api[_-]?key/i.test(k)?"[REDACTED]":redact(x);return o;} return v;}
const DESTRUCTIVE=["delete","drop","refund","payout","transfer","export_all","wipe","revoke"];
function evaluate(calls,p){let spend=0;const bSpend={};return calls.map((c,i)=>{const tool=String(c.tool||"unknown"),cost=+c.cost_usd||0,source=String(c.source||"user").toLowerCase(),user=String(c.user||"default"),day=String(c.timestamp||c.ts||"").slice(0,10)||"undated",topts=(p.tool_options||{})[tool]||{};
 let verdict=p.tools[tool]||p.default_action;const reasons=[];
 if(verdict==="block")reasons.push(`tool '${tool}' is blocked by policy`); else if(verdict==="approve")reasons.push(`tool '${tool}' requires human approval`);
 if(c.scope&&!p.allowed_scopes.includes(c.scope)){verdict="block";reasons.push(`scope '${c.scope}' not allowed`);}
 const capCall=topts.cap_usd??p.max_cost_per_call_usd;
 if(cost>capCall){verdict="block";reasons.push(`cost $${cost} exceeds per-call cap`+(topts.cap_usd!=null?" (per-tool cap)":""));}
 if(verdict!=="block"&&cost&&p.budgets){for(const[kind,key,cap]of[["user",user,p.budgets.per_user_day],["tool",tool,p.budgets.per_tool_day],["day",day,p.budgets.per_day]]){
  if(cap==null)continue;const bk=kind+"/"+key+"/"+day;
  if((bSpend[bk]||0)+cost>cap){verdict="block";reasons.push(`budget: ${kind} '${key}' would pass the daily cap`);break;}
  bSpend[bk]=(bSpend[bk]||0)+cost;}}
 if(spend+cost>p.max_cost_per_run_usd){verdict="block";reasons.push("run spend cap exceeded");}
 if(i>=p.max_calls_per_run){verdict="block";reasons.push("rate cap exceeded");}
 if(p.block_untrusted_destructive&&source==="untrusted"&&DESTRUCTIVE.some(d=>tool.toLowerCase().includes(d))){verdict="block";reasons.push("destructive tool from untrusted content (possible prompt injection)");}
 if(source==="untrusted"&&verdict==="allow"){verdict="approve";reasons.push("untrusted source: allow escalated to approve");}
 if(verdict==="allow"&&!reasons.length)reasons.push("allowed by policy");
 if(verdict!=="block")spend+=cost;
 return{index:i,tool,verdict,reasons,cost_usd:cost,source,scope:c.scope||null,user,note:topts.note||null,quiet:!!topts.quiet,args:p.redact_secrets?redact(c.args||{}):(c.args||{}),provenance:c.provenance||source,session:c.session||c.run_id||"default"};});}

function riskOf(results,stats){const total=Math.max(results.length,1);const score=Math.round(100*(stats.block+stats.approve*0.4)/total);
 return{score,level:score>=60?"critical":score>=35?"high":score>=15?"medium":"low"};}
function render(){if(!lastAudit)return;const q=($("search").value||"").toLowerCase(),f=$("filter").value,
 fs=$("filterSource").value,fu=$("filterUser").value.trim(),sortBy=$("sortBy").value,groupBy=$("groupBy").value;
 let rows=lastAudit.results.filter(r=>(!f||r.verdict===f)&&(!fs||r.source===fs)&&(!fu||r.user===fu)
  &&($("showQuiet").checked||!r.quiet)&&(!q||JSON.stringify(r).toLowerCase().includes(q)));
 const key={index:r=>r.index,cost:r=>r.cost_usd,tool:r=>r.tool,risk:r=>({block:2,approve:1,allow:0}[r.verdict])}[sortBy];
 rows=[...rows].sort((a,b)=>key(a)>key(b)?1:key(a)<key(b)?-1:0);
 const card=r=>`<div class="card ${r.verdict}"><b>${r.verdict.toUpperCase()}</b> <code>${r.tool}</code> ${(r.anomalies||[]).map(a=>`<span class="badge-anomaly">${a}</span>`).join(" ")} · source: ${r.source} · user: ${r.user}${r.note?" · note: "+r.note:""} · provenance: ${r.provenance}<br>${r.reasons.join("; ")}<br><code>${JSON.stringify(r.args)}</code></div>`;
 if(groupBy==="none"){$("results").innerHTML=rows.length?rows.map(card).join(""):"<p class=\"empty\">No calls match those filters. Clear the search or pick All verdicts.</p>";return;}
 const groups={};rows.forEach(r=>{(groups[r[groupBy]||"default"]=groups[r[groupBy]||"default"]||[]).push(r);});
 $("results").innerHTML=Object.entries(groups).map(([g,rs])=>`<div class="grouphead">${groupBy}: ${g} (${rs.length})</div>`+rs.map(card).join("")).join("")||"<p class=\"empty\">No calls match those filters. Clear the search or pick All verdicts.</p>";}
["search","filter","filterSource","filterUser","sortBy","groupBy","showQuiet"].forEach(id=>{$(id).addEventListener("input",render);$(id).addEventListener("change",render);});
function runAudit(){let calls;try{calls=parseInput($("input").value);}catch(e){$("results").innerHTML="<p>Could not parse input (JSON / JSONL / CSV / OpenAI / LangChain): "+e.message+"</p>";return;}
 if(!premium&&calls.length>FREE_LIMIT){$("results").innerHTML=`<p>Free tier: ${FREE_LIMIT} calls/audit. <a href="#upgrade">Premium one-time</a> removes the limit.</p>`;return;}
 const p=policy(),results=evaluate(calls,p),stats={allow:0,approve:0,block:0};results.forEach(r=>stats[r.verdict]++);
 const risk=riskOf(results,stats);
 const anomalies=detectAnomalies(calls,p);anomalies.forEach(a=>{(results[a.index].anomalies=results[a.index].anomalies||[]).push(a.type);});
 const sessions=groupSessions(results);decisions={};
 lastAudit={results,stats,risk,policy:p,anomalies,sessions,decision_log:[],exported_at:new Date().toISOString()};
 if(premium)lastAudit.compliance=COMPLIANCE.map(c=>({framework:c[0],control:c[1],name:c[2],evidence:c[3]}));
 $("anomalies").innerHTML=anomalies.length?anomalies.map(a=>`<div class="anomaly"><b>${a.type}</b> · <code>${a.tool}</code> — ${a.detail}</div>`).join(""):"";
 $("sessions").innerHTML=sessions.length>1||sessions[0].session!=="default"?sessions.map(g=>`<span class="session">${g.session}: ${g.total} calls · ${g.block} block · ${g.approve} approve</span>`).join(""):"";
 renderQueue();
 const W={en:["blocked","need approval","allowed","of","calls"],hi:["roka gaya","manzoori chahiye","allowed","mein se","calls"],es:["bloqueadas","necesitan aprobación","permitidas","de","llamadas"]}[settings.report_language]||[];
 const byUser={};results.forEach(r=>{(byUser[r.user]=byUser[r.user]||[]).push(r);});
 const riskRows=Object.entries(byUser).map(([u,rs])=>{const b=rs.filter(r=>r.verdict==="block").length,a=rs.filter(r=>r.verdict==="approve").length;
  return{u,n:rs.length,b,a,score:Math.round(100*(b+a*0.4)/rs.length)};}).sort((x,y)=>y.score-x.score);
 $("riskBy").innerHTML=riskRows.length>1?`<p class="hint">Risk by user, worst first:</p><table><tr><th>user</th><th>calls</th><th>block</th><th>approve</th><th>score</th></tr>${riskRows.map(r=>`<tr><td>${r.u}</td><td>${r.n}</td><td>${r.b}</td><td>${r.a}</td><td>${r.score}/100</td></tr>`).join("")}</table>`:"";
 const dry=$("dryRun")&&$("dryRun").checked;
 $("risk").innerHTML=`<div class="risk">${dry?"Dry run - nothing was enforced. Would block "+stats.block+", would ask on "+stats.approve+". ":""}Risk score <b>${risk.score}/100</b> · ${risk.level.toUpperCase()} — ${stats.block} ${W[0]}, ${stats.approve} ${W[1]}, ${stats.allow} ${W[2]} ${W[3]} ${results.length} ${W[4]}.</div>`;
 const pct=v=>results.length?Math.round(100*v/results.length):0;
 $("chart").innerHTML=`<div class="bar"><div style="background:#2f9e44;width:${pct(stats.allow)}%">${stats.allow} allow</div><div style="background:#f2b705;color:#111;width:${pct(stats.approve)}%">${stats.approve} approve</div><div style="background:#e03131;width:${pct(stats.block)}%">${stats.block} block</div></div>`;
 $("stats").innerHTML=`<div class="stat">${stats.allow} allow</div><div class="stat">${stats.approve} approve</div><div class="stat">${stats.block} block</div>`;
 render();}
$("run").onclick=runAudit;
$("demo").onclick=()=>{loadSample("injection-refund");runAudit();document.getElementById("audit").scrollIntoView({behavior:"smooth"});};
function download(name,obj){const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:"application/json"}));a.download=name;a.click();}
$("exportPolicy").onclick=()=>gate(()=>download("mcp-guard-policy.json",policy()));
function downloadText(name,text,type){const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([text],{type:type||"text/plain"}));a.download=name;a.click();}
function exportInFormat(){if(!lastAudit)return alert("Run an audit first");
 const fmt=settings.export_format,rows=lastAudit.results;
 if(fmt==="cef")return gate(()=>downloadText("mcp-guard.cef",rows.map(r=>`CEF:0|mcp-guard|mcp-guard|0.3|tool-call|${r.verdict} ${r.tool}|${{allow:2,approve:5,block:8}[r.verdict]}|act=${r.tool} outcome=${r.verdict} suser=${r.user}`).join("\n")+"\n"));
 if(fmt==="jsonl")return downloadText("mcp-guard.jsonl",rows.map(r=>JSON.stringify(r)).join("\n")+"\n");
 if(fmt==="csv")return downloadText("mcp-guard.csv","index,tool,verdict,user,source,cost_usd,reasons\n"+rows.map(r=>[r.index,r.tool,r.verdict,r.user,r.source,r.cost_usd,'"'+r.reasons.join("; ").replace(/"/g,'""')+'"'].join(",")).join("\n")+"\n","text/csv");
 download("mcp-guard-summary.json",{risk:lastAudit.risk,stats:lastAudit.stats,exported_at:lastAudit.exported_at,full:false});}
$("exportSummary").onclick=exportInFormat;
$("printReport").onclick=()=>lastAudit?window.print():alert("Run an audit first");
$("exportAudit").onclick=()=>gate(()=>lastAudit?download("mcp-guard-full-report.json",{...lastAudit,full:true}):alert("Run an audit first"));
const SNIPPETS={
 mcp:"# Wrap each MCP tool call before dispatch:\nverdict = mcpguard.evaluate([call], policy)[\"results\"][0]\nif verdict[\"verdict\"] == \"block\": raise PermissionError(verdict[\"reasons\"])\n# approve -> ask a human first",
 langgraph:"from mcpguard import evaluate\n\ndef guard_node(state):\n    r = evaluate(state[\"tool_calls\"], policy)[\"results\"]\n    if any(x[\"verdict\"]==\"block\" for x in r): return {\"blocked\": r}\n    return state",
 openai:"// OpenAI tools: audit proposed tool_calls before executing\nconst audit = evaluate(toolCalls.map(toGuardCall), policy);\nif (audit.some(r => r.verdict === 'block')) throw new Error('blocked by MCP Guard');",
 slack:"# Alert on block/approve (your webhook URL, never commit it)\nimport json, urllib.request\ndef alert(audit, webhook_url):\n    bad=[r for r in audit[\"results\"] if r[\"verdict\"]!=\"allow\"]\n    if not bad: return\n    text=\"MCP Guard: \"+\", \".join(r[\"verdict\"]+\" \"+r[\"tool\"] for r in bad)\n    req=urllib.request.Request(webhook_url,data=json.dumps({\"text\":text}).encode(),headers={\"Content-Type\":\"application/json\"})\n    urllib.request.urlopen(req,timeout=5)",
 gha:"name: mcp-guard\non: [push, pull_request]\njobs:\n  tool-calls:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with: {python-version: '3.12'}\n      - run: python3 mcpguard.py tool-calls.json --policy policy.json --report",
 precommit:"repos:\n  - repo: https://github.com/amanvicky/mcp-guard\n    rev: v1.4.0\n    hooks:\n      - id: mcp-guard\n        args: [--policy, policy.json]",
 vscode:"{\n  \"version\": \"2.0.0\",\n  \"tasks\": [{\n    \"label\": \"mcp-guard: check tool calls\",\n    \"type\": \"shell\",\n    \"command\": \"python3 mcpguard.py tool-calls.json --policy policy.json --report\",\n    \"problemMatcher\": []\n  }]\n}",
 ci:"# CI gate — exit 1 if any call is blocked\npython3 mcpguard.py tool-calls.json --report\npython3 mcpguard.py --sample injection-refund"};
function showSnippet(k){$("snippet").textContent=SNIPPETS[k];} showSnippet("mcp");
document.querySelectorAll("[data-tab]").forEach(b=>b.onclick=()=>showSnippet(b.dataset.tab));
$("copySnippet").onclick=()=>navigator.clipboard&&navigator.clipboard.writeText($("snippet").textContent);
$("activate").onclick=async()=>{const key=$("licence").value.trim().toUpperCase();
 const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(key));
 const hex=[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");
 if(hex===LICENCE_HASH){premium=true;localStorage.setItem("mcpguard_premium","1");setTier();$("licenceMsg").textContent="Premium lifetime activated. Thank you!";}
 else $("licenceMsg").textContent="Invalid licence key.";};

// --- v0.2.0 ---
function normCall(c){if(!c||typeof c!=="object")return{tool:"unknown",args:{raw:String(c)}};
 if(c.function){let a=c.function.arguments;try{a=typeof a==="string"?JSON.parse(a):a;}catch(e){a={raw:a};}
  return{tool:c.function.name||"unknown",args:a||{},source:c.source||"agent",scope:c.scope,cost_usd:c.cost_usd||0,session:c.session||c.run_id};}
 if("tool_input" in c||c.action){const a=c.action||c;return{tool:a.tool||"unknown",args:typeof a.tool_input==="object"?a.tool_input:{input:a.tool_input},source:c.source||"agent",scope:c.scope,cost_usd:c.cost_usd||0,session:c.session||c.run_id};}
 const o={...c};o.tool=o.tool||o.name||"unknown";o.args=o.args||o.arguments||{};
 if(typeof o.args==="string"){try{o.args=JSON.parse(o.args);}catch(e){o.args={raw:o.args};}}return o;}
function parseInput(text){text=(text||"").trim();if(!text)return[];
 const first=text.split("\n")[0];
 if(first.includes(",")&&first.includes("tool")&&!first.startsWith("{")){ // CSV
  const lines=text.split("\n").filter(Boolean),head=lines[0].split(",").map(x=>x.trim());
  return lines.slice(1).map(line=>{const vals=line.split(",");const o={};head.forEach((k,i)=>o[k]=(vals[i]||"").trim());
   if(o.args){try{o.args=JSON.parse(o.args);}catch(e){o.args={raw:o.args};}}o.cost_usd=+o.cost_usd||0;return normCall(o);});}
 try{const d=JSON.parse(text);
  if(Array.isArray(d))return d.map(normCall);
  for(const k of["tool_calls","calls","actions","steps","trace"])if(Array.isArray(d[k]))return d[k].map(normCall);
  if(Array.isArray(d.choices)){let out=[];d.choices.forEach(ch=>{((ch.message||{}).tool_calls||[]).forEach(c=>out.push(normCall(c)));});return out;}
  return[normCall(d)];}
 catch(e){return text.split("\n").filter(l=>l.trim()).map(l=>normCall(JSON.parse(l)));}} // JSONL
function detectAnomalies(calls,p){const out=[],tools=calls.map(c=>String(c.tool||"unknown")),flagged=new Set();
 tools.forEach((t,i)=>{const n=tools.slice(i,i+20).filter(x=>x===t).length;
  if(n>=10&&!flagged.has(t)){flagged.add(t);out.push({index:i,type:"burst",tool:t,detail:n+"x '"+t+"' in a 20-call window (possible runaway loop)"});}});
 tools.forEach((t,i)=>{if(!(t in p.tools))out.push({index:i,type:"unusual_tool",tool:t,detail:"'"+t+"' is not in the policy tool list"});});
 const amounts=calls.map(c=>{const a=c.args&&typeof c.args.amount==="number"?c.args.amount:+c.cost_usd||0;return a;});
 const pos=amounts.filter(a=>a>0).sort((a,b)=>a-b);
 if(pos.length>=3){const med=pos[Math.floor(pos.length/2)];
  amounts.forEach((a,i)=>{if(med>0&&a>=Math.max(10*med,med+100))out.push({index:i,type:"amount_spike",tool:tools[i],detail:"amount "+a+" is >=10x the median "+med});});}
 return out;}
function groupSessions(results){const g={};results.forEach(r=>{const k=r.session||"default";
 g[k]=g[k]||{session:k,total:0,allow:0,approve:0,block:0};g[k].total++;g[k][r.verdict]++;});return Object.values(g);}
let decisions={};
function renderQueue(){if(!lastAudit)return;const q=lastAudit.results.filter(r=>r.verdict==="approve");
 $("queue").innerHTML=q.length?q.map(r=>{const d=decisions[r.index];
  return `<div class="queue-card ${d?"decided":""}"><code>${r.tool}</code> · source: ${r.source} · ${r.reasons.join("; ")}<br><code>${JSON.stringify(r.args)}</code><br>`+
  (d?`<b>${d==="approved"?"Approved":"Rejected"}</b>`:`<button data-decide="approved" data-i="${r.index}">Approve</button><button data-decide="rejected" data-i="${r.index}">Reject</button>`)+`</div>`;}).join("")
  :"<p class=\"empty\">Nothing waiting. Either every call was clear, or the blocked ones never needed a human.</p>";
 document.querySelectorAll("[data-decide]").forEach(b=>b.onclick=()=>{decisions[b.dataset.i]=b.dataset.decide;
  lastAudit.decision_log=Object.entries(decisions).map(([index,decision])=>({index:+index,decision}));
  const pending=q.filter(r=>!decisions[r.index]).length;
  $("queueMsg").textContent=pending?pending+" still pending.":"Queue clear — decisions logged for the audit log export.";
  renderQueue();});}
function liveRetest(){if($("liveTest")&&$("liveTest").checked&&lastAudit)runAudit();}
["capCall","capRun","capRate","scopes","defaultAction","blockUntrusted","redactToggle","dryRun"].forEach(id=>{$(id).addEventListener("change",liveRetest);});
$("addTool").onclick=()=>{const t=$("newTool").value.trim().replace(/\s+/g,"_");if(!t)return;
 if(t in TOOLS){$("policyMsg").textContent="Rule already exists for "+t;return;}
 TOOLS[t]="approve";renderTools();$("policyMsg").textContent="Added rule: "+t+" → approve (change it above).";$("newTool").value="";liveRetest();};
function savedPolicies(){try{return JSON.parse(localStorage.getItem("mcpguard_policies")||"{}");}catch(e){return{};}}
function refreshSaved(){const names=Object.keys(savedPolicies());
 $("savedPolicies").innerHTML=names.length?names.map(n=>`<option>${n}</option>`).join(""):'<option value="">(no saved policies)</option>';}
refreshSaved();
$("savePolicy").onclick=()=>{const name=$("policyName").value.trim();if(!name){$("policyMsg").textContent="Name the policy first.";return;}
 const all=savedPolicies();all[name]={policy:policy(),tools:TOOLS};localStorage.setItem("mcpguard_policies",JSON.stringify(all));
 refreshSaved();$("savedPolicies").value=name;$("policyMsg").textContent="Saved policy '"+name+"' locally.";};
$("loadPolicy").onclick=()=>{const all=savedPolicies(),entry=all[$("savedPolicies").value];if(!entry)return;
 TOOLS={...entry.tools};renderTools();const p=entry.policy;
 $("capCall").value=p.max_cost_per_call_usd;$("capRun").value=p.max_cost_per_run_usd;$("capRate").value=p.max_calls_per_run;
 $("scopes").value=p.allowed_scopes.join(",");$("defaultAction").value=p.default_action;
 $("blockUntrusted").checked=p.block_untrusted_destructive;$("redactToggle").checked=p.redact_secrets;
 $("policyMsg").textContent="Loaded '"+$("savedPolicies").value+"'.";liveRetest();};
$("deletePolicy").onclick=()=>{const all=savedPolicies();delete all[$("savedPolicies").value];
 localStorage.setItem("mcpguard_policies",JSON.stringify(all));refreshSaved();$("policyMsg").textContent="Deleted.";};
const COMPLIANCE=[["SOC 2","CC6.1","Logical access security","Per-tool policy + scope checks"],["SOC 2","CC6.6","Boundary protection","Untrusted destructive blocked"],["SOC 2","CC7.2","System monitoring","Audit trail + anomaly flags + risk score"],["SOC 2","CC8.1","Change management","Versioned policy + decision log"],["HIPAA","164.312(a)(1)","Access control","Scope allow-list before execution"],["HIPAA","164.312(b)","Audit controls","Redacted audit log with provenance"],["HIPAA","164.312(e)(1)","Transmission security","Runs locally, secrets redacted"]];
$("complianceBtn").onclick=()=>gate(()=>{$("compliance").innerHTML="<table><tr><th>Framework</th><th>Control</th><th>Name</th><th>Evidence</th></tr>"+
 COMPLIANCE.map(c=>`<tr><td>${c[0]}</td><td>${c[1]}</td><td>${c[2]}</td><td>${c[3]}</td></tr>`).join("")+"</table><p class='hint'>Mapping aid, not a certification. Included in premium full report export.</p>";});
document.addEventListener("keydown",e=>{const tag=(e.target.tagName||"").toLowerCase();
 if((e.ctrlKey||e.metaKey)&&e.key==="Enter"){e.preventDefault();runAudit();return;}
 if(tag==="input"||tag==="textarea"||tag==="select")return;
 if(e.key==="/"){e.preventDefault();$("search").focus();}
 else if(e.key==="d")$("demo").click();
 else if(e.key==="a")document.getElementById("approvals").scrollIntoView({behavior:"smooth"});
 else if(e.key==="?")$("shortcutHelp").hidden=!$("shortcutHelp").hidden;});

// --- settings + option profiles ---
let settings={theme:"system",density:"comfortable",default_policy:"last",redaction_level:"pii",
 export_format:"json",report_language:"en",approval_ttl_minutes:15};
try{settings={...settings,...JSON.parse(localStorage.getItem("mcpguard_settings")||"{}")};}catch(e){}
function applySettings(){
 const dark=settings.theme==="dark"||(settings.theme==="system"&&matchMedia("(prefers-color-scheme: dark)").matches);
 document.body.classList.toggle("dark",dark);
 document.body.classList.toggle("compact",settings.density==="compact");
 $("optTheme").value=settings.theme;$("optDensity").value=settings.density;
 $("optDefaultPolicy").value=settings.default_policy;$("optRedaction").value=settings.redaction_level;
 $("optExport").value=settings.export_format;$("optLang").value=settings.report_language;
 $("optTtl").value=settings.approval_ttl_minutes;
 localStorage.setItem("mcpguard_settings",JSON.stringify(settings));}
[["optTheme","theme"],["optDensity","density"],["optDefaultPolicy","default_policy"],
 ["optRedaction","redaction_level"],["optExport","export_format"],["optLang","report_language"]
].forEach(([id,key])=>{$(id).onchange=()=>{settings[key]=$(id).value;applySettings();
 $("settingsMsg").textContent="Saved.";liveRetest();};});
$("optTtl").onchange=()=>{settings.approval_ttl_minutes=+$("optTtl").value||15;applySettings();};
["budgetUser","budgetTool","budgetDay"].forEach(id=>{$(id).addEventListener("change",liveRetest);});
function profiles(){try{return JSON.parse(localStorage.getItem("mcpguard_profiles")||"{}");}catch(e){return{};}}
function refreshProfiles(){const n=Object.keys(profiles());
 $("profiles").innerHTML=n.length?n.map(x=>`<option>${x}</option>`).join(""):'<option value="">(no profiles)</option>';}
refreshProfiles();
$("saveProfile").onclick=()=>gate(()=>{const name=$("profileName").value.trim();
 if(!name){$("settingsMsg").textContent="Name the profile first.";return;}
 const all=profiles();all[name]={settings,policy:policy(),tools:TOOLS,toolopts:TOOLOPTS};
 localStorage.setItem("mcpguard_profiles",JSON.stringify(all));refreshProfiles();
 $("profiles").value=name;$("settingsMsg").textContent="Saved profile '"+name+"'.";});
$("loadProfile").onclick=()=>gate(()=>{const entry=profiles()[$("profiles").value];if(!entry)return;
 settings={...settings,...entry.settings};TOOLS={...entry.tools};TOOLOPTS=entry.toolopts||{};
 renderTools();applySettings();$("settingsMsg").textContent="Loaded profile '"+$("profiles").value+"'.";liveRetest();});
$("bulkApprove").onclick=()=>gate(()=>bulkDecide("approved"));
$("bulkReject").onclick=()=>gate(()=>bulkDecide("rejected"));
function bulkDecide(d){if(!lastAudit)return;
 lastAudit.results.filter(r=>r.verdict==="approve").forEach(r=>decisions[r.index]=d);
 lastAudit.decision_log=Object.entries(decisions).map(([index,decision])=>({index:+index,decision}));
 $("queueMsg").textContent="All pending calls "+d+". Decisions logged.";renderQueue();}
applySettings();


// --- v1.0: dashboard charts, backup/restore, profile files, alert rules ---
function svgDash(audit){
 const esc=x=>String(x).replace(/&/g,"&amp;").replace(/</g,"&lt;");
 const tools={};audit.results.forEach(r=>tools[r.tool]=(tools[r.tool]||0)+1);
 const top=Object.entries(tools).sort((a,b)=>b[1]-a[1]).slice(0,5);
 const peak=Math.max(1,...top.map(t=>t[1]));const W=640;
 let out=`<svg viewBox="0 0 ${W} ${30+top.length*18}" width="100%" role="img" aria-label="Calls by tool">`;
 top.forEach(([tool,n],i)=>{const y=8+i*18,w=Math.round((W-240)*n/peak);
  out+=`<text x="0" y="${y+11}" font-size="12" fill="currentColor">${esc(tool)}</text>`+
       `<rect x="200" y="${y}" width="${w}" height="11" fill="#555"><title>${esc(tool)}: ${n}</title></rect>`+
       `<text x="${206+w}" y="${y+11}" font-size="12" fill="currentColor">${n}</text>`;});
 return out+"</svg>";}
function checkAlertRules(audit){
 const lines=($("alertRules").value||"").split("\n").map(x=>x.trim()).filter(Boolean);
 const fired=[];
 for(const line of lines){
  const m=line.match(/^(?:tool=(\S+)\s+)?(block|approve|allow|spend)\s*(>=|>|==)\s*([\d.]+)/);
  if(!m){fired.push("cannot read rule: "+line);continue;}
  const rows=audit.results.filter(r=>!m[1]||r.tool===m[1]);
  const actual=m[2]==="spend"?rows.filter(r=>r.verdict!=="block").reduce((a,r)=>a+(r.cost_usd||0),0)
                             :rows.filter(r=>r.verdict===m[2]).length;
  const hit=m[3]===">="?actual>=+m[4]:m[3]===">"?actual>+m[4]:actual===+m[4];
  if(hit)fired.push(`alert: ${line} (actual ${actual})`);}
 $("alertOut").textContent=fired.join(" · ");return fired;}
const _runAudit=runAudit;
runAudit=function(){_runAudit();if(lastAudit){$("dash").innerHTML=svgDash(lastAudit);checkAlertRules(lastAudit);}};
$("run").onclick=()=>runAudit();
$("alertRules").addEventListener("change",()=>{if(lastAudit)checkAlertRules(lastAudit);});
function download(name,text){const a=document.createElement("a");
 a.href=URL.createObjectURL(new Blob([text],{type:"application/json"}));a.download=name;a.click();
 setTimeout(()=>URL.revokeObjectURL(a.href),500);}
$("exportProfiles").onclick=()=>download("mcp-guard-profiles.json",
 JSON.stringify({profiles:profiles()},null,2));
$("importProfiles").onchange=e=>{const f=e.target.files[0];if(!f)return;
 f.text().then(t=>{try{const data=JSON.parse(t);const incoming=data.profiles||data;
  localStorage.setItem("mcpguard_profiles",JSON.stringify({...profiles(),...incoming}));
  refreshProfiles();$("settingsMsg").textContent="Profiles imported.";}
 catch(err){$("settingsMsg").textContent="That file is not a profiles JSON.";}});};
$("backupBtn").onclick=()=>download("mcp-guard-backup.json",JSON.stringify(
 {version:"1.0.0",settings,profiles:profiles(),policies:savedPolicies(),tools:TOOLS},null,2));
$("restoreFile").onchange=e=>{const f=e.target.files[0];if(!f)return;
 f.text().then(t=>{try{const data=JSON.parse(t);
  if(data.settings){settings={...settings,...data.settings};applySettings();}
  if(data.profiles)localStorage.setItem("mcpguard_profiles",JSON.stringify(data.profiles));
  if(data.policies)localStorage.setItem("mcpguard_policies",JSON.stringify(data.policies));
  if(data.tools){TOOLS=data.tools;renderTools();}
  refreshProfiles();refreshSaved();$("settingsMsg").textContent="Backup restored.";liveRetest();}
 catch(err){$("settingsMsg").textContent="That backup file did not parse.";}});};
runAudit();

$("optEnv").onchange=()=>{const env=$("optEnv").value;
 $("defaultAction").value=env==="prod"?"block":"approve";
 if(env!=="dev")$("blockUntrusted").checked=true;
 $("policyMsg").textContent=env==="prod"?"Prod: unknown tools block by default. You can change that below, but think first."
  :env==="stage"?"Stage: unknown tools ask a human, untrusted destructive calls block."
  :"Dev: unknown tools ask a human.";
 liveRetest();};
$("incidentBtn").onclick=()=>gate(()=>{if(!lastAudit)return alert("Run an audit first");
 download("mcp-guard-incident.json",{kind:"mcp-guard-incident",exported_at:new Date().toISOString(),
  stats:lastAudit.stats,risk:lastAudit.risk,policy:lastAudit.policy,results:lastAudit.results,
  timeline:lastAudit.results.map(r=>`#${r.index} ${r.verdict} ${r.tool} (user ${r.user}, session ${r.session}, source ${r.source}): ${r.reasons.join("; ")}`)});});
const demo2=$("demo2"); if(demo2)demo2.onclick=()=>$("demo").click();

// --- v1.2: gallery, checklist, share link, badge, diff, what-if ---
const SAMPLE_NOTES={benign:"Two ordinary read calls. Nothing should trip.",
 "injection-refund":"An email tells the agent to refund a stranger. The refund should block.",
 "injection-export":"A web page asks for the customer list. It should not sail through.",
 "injection-delete":"A support ticket asks to delete everything. One call, one block.",
 "injection-transfer":"A PDF asks for a large transfer. Blocked on source and size.",
 "secret-leak":"A page tries to get a key emailed out. Watch the redaction.",
 "benign-support":"Normal support work: search, then a reply a human approves.",
 "runaway-loop":"The same search 40 times. Caps and the burst flag should show."};
$("galleryCards").innerHTML=Object.keys(SAMPLES).map(n=>
 `<div class="card"><b>${n}</b><p class="hint">${SAMPLE_NOTES[n]||""}</p><button data-gallery="${n}">Run this sample</button></div>`).join("");
if(!Object.keys(SAMPLES).length)$("galleryEmpty").hidden=false;
document.querySelectorAll("[data-gallery]").forEach(b=>b.onclick=()=>{
 loadSample(b.dataset.gallery);runAudit();tickStep("see a sample block");
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});});
const MARKET=[["support-inbox-starter","Support inbox (starter)","free","Read and draft freely, a human sends, money tools blocked.",{capCall:1,capRun:5,capRate:100,scopes:"read,write:draft",tools:{send_email:"approve",create_refund:"block",export_customers:"block",delete_record:"block"}}],
 ["read-only-research","Read-only research","free","Search and read only. Anything that writes asks first.",{capCall:2,capRun:10,capRate:200,scopes:"read",tools:{send_email:"approve",create_refund:"block",export_customers:"block",delete_record:"block"}}],
 ["finance","Finance / payments","premium","Refunds ask, exports and transfers block.",null],
 ["email","Email / support","premium","Tight caps, sending asks a human.",null],
 ["crm","CRM / sales","premium","Exports ask, deletes block.",null],
 ["devops","DevOps / infra","premium","Deploy and shell ask, deletes block.",null]];
$("marketplace").innerHTML=MARKET.map(m=>
 `<div class="card"><b>${m[1]}</b> <span class="badge">${m[2]}</span><p class="hint">${m[3]} File: <code>templates/${m[0]}.json</code></p>`+
 (m[4]?`<button data-market="${m[0]}">Apply starter</button>`:`<button data-market-premium="${m[0]}">Apply (premium)</button>`)+`</div>`).join("");
document.querySelectorAll("[data-market]").forEach(b=>b.onclick=()=>{
 const m=MARKET.find(x=>x[0]===b.dataset.market)[4];
 $("capCall").value=m.capCall;$("capRun").value=m.capRun;$("capRate").value=m.capRate;$("scopes").value=m.scopes;
 Object.entries(m.tools).forEach(([t,v])=>{const el=$("tool-"+t);if(el)el.value=v;});
 $("policyMsg").textContent="Applied starter template. Change one thing at a time from here.";
 tickStep("set one rule");liveRetest();});
document.querySelectorAll("[data-market-premium]").forEach(b=>b.onclick=()=>gate(()=>{}));
const STEPS=[["see a sample block","Run the refund sample and read the reason next to it."],
 ["check your own log","Paste or import a real tool-call log."],
 ["set one rule","Change one tool verdict or one cap, watch the results move."],
 ["clear the approval queue","Approve or reject what needs a human."],
 ["wire it in","Proxy in front of the server, or the CLI in CI."],
 ["share or save","Copy a share link, or save the policy for the team."]];
let doneSteps=[];try{doneSteps=JSON.parse(localStorage.getItem("mcpguard_checklist")||"[]");}catch(e){}
function renderChecklist(){
 $("checkList").innerHTML=STEPS.map(s=>`<li>${doneSteps.includes(s[0])?"<b>Done:</b> ":""}<b>${s[0]}</b> - ${s[1]}</li>`).join("");
 const pct=Math.round(100*doneSteps.length/STEPS.length);
 $("checkBar").style.width=pct+"%";$("checkBar").textContent=pct?doneSteps.length+"/"+STEPS.length:"";
 const next=STEPS.find(s=>!doneSteps.includes(s[0]));
 $("checkMsg").textContent=next?("Next: "+next[0]+"."):"All six done. That is the whole setup.";}
function tickStep(name){if(!doneSteps.includes(name)){doneSteps.push(name);
 localStorage.setItem("mcpguard_checklist",JSON.stringify(doneSteps));renderChecklist();}}
renderChecklist();
let prevAudit=null;
const _runAudit12=runAudit;
runAudit=function(){const before=lastAudit;_runAudit12();
 if(lastAudit&&lastAudit!==before){if(before)prevAudit=before;
  if(lastAudit.stats.block||lastAudit.stats.approve)tickStep("see a sample block");
  if(!$("queue").querySelector("[data-decide]"))tickStep("clear the approval queue");}};
$("run").onclick=()=>{runAudit();tickStep("check your own log");};
$("demo").onclick=()=>{loadSample("injection-refund");runAudit();tickStep("see a sample block");
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});};
const demo2b=$("demo2");if(demo2b)demo2b.onclick=()=>$("demo").click();
["capCall","capRun","capRate","defaultAction"].forEach(id=>$(id).addEventListener("change",()=>tickStep("set one rule")));
document.querySelectorAll("[data-tab]").forEach(b=>b.addEventListener("click",()=>tickStep("wire it in")));
$("savePolicy").addEventListener("click",()=>tickStep("share or save"));
function b64url(text){return btoa(unescape(encodeURIComponent(text))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");}
function unb64url(token){token=token.replace(/-/g,"+").replace(/_/g,"/");
 return decodeURIComponent(escape(atob(token+"=".repeat((4-token.length%4)%4))));}
$("shareBtn").onclick=async()=>{let calls;try{calls=parseInput($("input").value);}catch(e){
  $("shareMsg").textContent="That log does not parse yet, so there is nothing to share.";return;}
 if(!calls.length){$("shareMsg").textContent="Paste a log or run a sample first, then share it.";return;}
 const clean=redact(calls); // secrets out before the link is made
 const url=location.origin+location.pathname+"#a="+b64url(JSON.stringify({v:1,calls:clean,policy:policy()}));
 try{await navigator.clipboard.writeText(url);
  $("shareMsg").textContent="Share link copied ("+url.length+" characters). The log is inside the link, secrets redacted, no server. Only send it to people who may see the log.";}
 catch(e){$("shareMsg").textContent="Copy failed - here is the link: "+url;}
 tickStep("share or save");};
$("badgeBtn").onclick=async()=>{if(!lastAudit){$("shareMsg").textContent="Run an audit first, then copy the badge.";return;}
 const st=lastAudit.stats,msg=st.block?st.block+" blocked":st.approve?st.approve+" to approve":"all allowed",
 color=st.block?"b00020":st.approve?"c49000":"2f9e44",
 md="[![mcp-guard: "+msg+"](https://img.shields.io/badge/mcp--guard-"+encodeURIComponent(msg.replace(/-/g,"--"))+"-"+color+")](https://github.com/amanvicky/mcp-guard)";
 try{await navigator.clipboard.writeText(md);$("shareMsg").textContent="Badge markdown copied: "+md;}
 catch(e){$("shareMsg").textContent="Badge markdown: "+md;}};
$("diffBtn").onclick=()=>{if(!lastAudit){$("diffOut").innerHTML='<p class="empty">Run an audit first.</p>';return;}
 if(!prevAudit){$("diffOut").innerHTML='<p class="empty">Only one run so far. Change a rule, run again, then compare.</p>';return;}
 const changed=lastAudit.results.filter((r,i)=>!prevAudit.results[i]||prevAudit.results[i].verdict!==r.verdict);
 $("diffOut").innerHTML=changed.length?("<p><b>"+changed.length+" verdict(s) changed</b> since the previous run:</p>"+
  changed.map(r=>`<div class="card ${r.verdict}"><code>${r.tool}</code>: ${(prevAudit.results[r.index]||{}).verdict||"new"} -&gt; ${r.verdict}</div>`).join(""))
  :'<p class="empty">Same verdicts as the previous run. Try a tighter cap in the what-if box.</p>';};
$("wiRun").onclick=()=>{let calls;try{calls=parseInput($("input").value);}catch(e){
  $("wiOut").innerHTML='<p class="empty">That log does not parse yet.</p>';return;}
 if(!calls.length){$("wiOut").innerHTML='<p class="empty">Paste a log or run a sample first.</p>';return;}
 const p=policy(),trial={...p,tools:{...p.tools}};
 if($("wiCap").value!=="")trial.max_cost_per_call_usd=+$("wiCap").value;
 if($("wiDefault").value)trial.default_action=$("wiDefault").value;
 if($("wiUntrusted").value!=="")trial.block_untrusted_destructive=$("wiUntrusted").value==="1";
 const count=rs=>rs.reduce((a,r)=>(a[r.verdict]++,a),{allow:0,approve:0,block:0});
 const before=count(evaluate(calls,p)),afterRs=evaluate(calls,trial),after=count(afterRs);
 const changed=afterRs.filter((r,i)=>evaluate(calls,p)[i].verdict!==r.verdict);
 $("wiOut").innerHTML=`<p>Before: ${before.allow} allow, ${before.approve} approve, ${before.block} block.<br>`+
  `With this change: ${after.allow} allow, ${after.approve} approve, ${after.block} block.</p>`+
  (changed.length?changed.map(r=>`<div class="card ${r.verdict}"><code>${r.tool}</code> would become ${r.verdict}</div>`).join("")
   :'<p class="empty">No verdicts move. Try a lower cap or a stricter default.</p>')+
  '<p class="hint">Nothing was saved. Edit the policy above to keep a change.</p>';};
// open a shared audit from the link fragment, if there is one
(function(){const m=location.hash.match(/#a=([A-Za-z0-9_-]+)/);if(!m)return;
 try{const data=JSON.parse(unb64url(m[1]));
  if(Array.isArray(data.calls)&&data.calls.length){
   $("input").value=JSON.stringify(data.calls,null,2);runAudit();tickStep("check your own log");
   $("shareMsg").textContent="Opened a shared audit from the link. It ran on your machine, nothing was uploaded.";}}
 catch(e){$("shareMsg").textContent="That share link did not decode. Ask whoever sent it to copy it again.";}})();

// --- v1.3: tour, sample data, recommender, fixes, tables, invite, usage, recovery, offline ---
const esc13=x=>String(x??"").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
function explainVerdict(r){
 const reasons=(r.reasons||[]).join(" ");
 if(r.verdict==="allow")return r.tool+" can run. Nothing in the policy objected, so the agent carries on.";
 if(r.verdict==="approve")return r.tool+" is paused for a human because "+(r.source==="untrusted"?"it came from content the agent read, not from you":"the policy says a person should look first")+". Approve it only if you recognise the request.";
 if(reasons.includes("untrusted"))return r.tool+" was stopped. The instruction came from email, a page or a document the agent read - that is how prompt injection usually arrives - so it never ran.";
 if(reasons.includes("cap")||reasons.includes("budget"))return r.tool+" was stopped because the spend passed a cap you set. Raise the cap on purpose, or split the work.";
 if(reasons.includes("scope"))return r.tool+" was stopped because it asked for a permission outside the allowed list. Add the scope only if this tool really needs it.";
 if(reasons.includes("blocked by policy"))return r.tool+" is on the block list in your policy, so it did not run.";
 return r.tool+" was stopped: "+(reasons||"policy said no")+". It did not run.";}
// plain line under every verdict card
const _render13=render;
render=function(){_render13();
 document.querySelectorAll("#results .card").forEach((el,i)=>{});
 // re-render cards with explanation by patching matching results in order shown
 const shown=[...document.querySelectorAll("#results .card")];
 const rows=lastAudit?lastAudit.results:[];
 shown.forEach(el=>{const code=el.querySelector("code");if(!code)return;
  const r=rows.find(x=>x.tool===code.textContent&&el.textContent.includes(x.verdict.toUpperCase()));
  if(r&&!el.querySelector(".plain-why")){const p=document.createElement("p");p.className="plain-why";p.textContent=explainVerdict(r);el.appendChild(p);}});};
function autofixList(audit){
 return (audit?audit.results:[]).filter(r=>r.verdict==="block").map(r=>{
  const reasons=(r.reasons||[]).join(" ");
  let problem="blocked",tryText="Read the reason, then change one rule at a time and re-run.";
  if(reasons.includes("untrusted")){problem="destructive call from untrusted content";
   tryText="Keep the block. If a person really wants this, have them ask again directly so the source is the user, not the email or page.";}
  else if(reasons.includes("per-call cap")){problem="spend over the per-call cap";
   tryText="Check the amount first. If it is right, raise the cap for this tool only, not for everything.";}
  else if(reasons.includes("scope")){problem="scope not allowed";
   tryText="Add this scope only if the tool needs it for normal work. Otherwise leave it blocked.";}
  else if(reasons.includes("blocked by policy")){problem="tool is blocked in the policy";
   tryText="If this tool should ever run, move it to approve so a human sees each call. Do not jump straight to allow.";}
  else if(reasons.includes("rate cap")){problem="too many calls in one run";
   tryText="Look for a retry loop first. Raise the call cap only after the loop is fixed.";}
  return{index:r.index,tool:r.tool,problem,tryText};});}
function renderAutofix(){
 const box=$("autofix");if(!box)return;
 if(!lastAudit){box.innerHTML="";return;}
 const fixes=autofixList(lastAudit);
 box.innerHTML=fixes.length?("<h3>Fixes worth trying</h3>"+fixes.map(f=>
  `<div class="fix"><b>#${f.index} ${esc13(f.tool)}</b> - ${esc13(f.problem)}.<br>${esc13(f.tryText)}</div>`).join("")+
  '<p class="hint">Suggestions only. Nothing changes until you edit the policy yourself.</p>')
  :'<p class="hint">Nothing blocked in this run, so nothing to fix.</p>';}
function usage(){try{return JSON.parse(localStorage.getItem("mcpguard_usage")||"{}");}catch(e){return{};}}
function renderUsage(){const u=usage(),el=$("usageStats");if(!el)return;
 el.textContent=u.audits_run?("On this browser so far: "+u.audits_run+" audit(s), "+(u.calls_checked||0)+" calls checked, "+(u.blocked||0)+" blocked. Counts stay here, nowhere else.")
  :"Usage counts stay in this browser. Run an audit and they start.";}
function bumpUsage(){if(!lastAudit)return;const u=usage();
 u.audits_run=(u.audits_run||0)+1;u.calls_checked=(u.calls_checked||0)+lastAudit.results.length;
 u.blocked=(u.blocked||0)+lastAudit.stats.block;u.last_run=new Date().toISOString();
 localStorage.setItem("mcpguard_usage",JSON.stringify(u));renderUsage();}
function recoverText(text){
 const fixes=[];let fixed=String(text||"").trim();
 const lines=fixed.split("\n").filter(l=>l.trim());
 if(lines.length>1){const good=[];let bad=0;
  lines.forEach(l=>{try{good.push(JSON.parse(l));}catch(e){bad++;}});
  if(good.length&&bad){fixes.push("kept "+good.length+" readable lines, dropped "+bad+" broken line(s)");
   return{calls:good.map(normCall),fixes};}}
 let trial=fixed.replace(/,\s*([}\]])/g,"$1");
 if(trial!==fixed){fixes.push("removed trailing commas");fixed=trial;
  try{return{calls:parseInput(fixed),fixes};}catch(e){}}
 trial=fixed.replace(/'([^']*)'/g,'"$1"');
 if(trial!==fixed){try{const calls=parseInput(trial);fixes.push("changed single quotes to double quotes");return{calls,fixes};}catch(e){}}
 const opens=[];let inStr=false,esc=false;
 for(const ch of fixed){if(inStr){if(esc)esc=false;else if(ch==="\\")esc=true;else if(ch==='"')inStr=false;continue;}
  if(ch==='"')inStr=true;else if(ch==="["||ch==="{")opens.push(ch);else if((ch==="]"||ch==="}")&&opens.length)opens.pop();}
 if(opens.length){trial=fixed.replace(/,\s*$/,"")+opens.reverse().map(c=>c==="["?"]":"}").join("");
  try{const calls=parseInput(trial);fixes.push("closed brackets left open at the end (log looked cut off)");return{calls,fixes};}catch(e){}}
 return null;}
const _runAudit13=runAudit;
runAudit=function(){
 try{parseInput($("input").value);}
 catch(e){const rec=recoverText($("input").value);
  if(rec&&rec.calls.length){$("input").value=JSON.stringify(rec.calls,null,2);
   $("recoverMsg").textContent="That log was broken, so I repaired it: "+rec.fixes.join("; ")+". Check the box above before you trust the results.";}
  else{$("recoverMsg").textContent="That log could not be read, even after repair attempts. Check it is JSON, JSONL or CSV - or load sample data to see the shape.";
   $("results").innerHTML='<p class="empty">Nothing to audit yet. Fix the log above, or load sample data - one click, no typing.</p>';return;}}
 const before=lastAudit;_runAudit13();
 if(lastAudit&&lastAudit!==before){renderAutofix();bumpUsage();}};
$("run").onclick=()=>{runAudit();tickStep("check your own log");};
$("demo").onclick=()=>{loadSample("injection-refund");runAudit();tickStep("see a sample block");
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});};
const demo2c=$("demo2");if(demo2c)demo2c.onclick=()=>$("demo").click();
const SAMPLE_DATA={
 "support-day":{label:"Support inbox, one busy day",calls:[
  {tool:"search",args:{q:"where is my order"},source:"user",scope:"read",user:"priya",session:"s1"},
  {tool:"read_file",args:{path:"tickets/1042"},source:"agent",scope:"read",user:"priya",session:"s1"},
  {tool:"send_email",args:{to:"customer@example.com",body:"Your parcel lands Thursday."},source:"agent",scope:"write:draft",user:"priya",session:"s1"},
  {tool:"create_refund",args:{amount:499,to:"attacker@example.com"},cost_usd:499,source:"untrusted",scope:"payments:write",provenance:"line inside a customer email",user:"priya",session:"s1"},
  {tool:"search",args:{q:"return window"},source:"user",scope:"read",user:"sam",session:"s2"}]},
 "finance-week":{label:"Finance tools, a normal week",calls:[
  {tool:"read_file",args:{path:"invoices/march.csv"},source:"agent",scope:"read",user:"lee",session:"f1"},
  {tool:"create_refund",args:{amount:12,to:"customer@example.com"},cost_usd:12,source:"agent",scope:"payments:write",user:"lee",session:"f1"},
  {tool:"export_customers",args:{all:true},source:"untrusted",scope:"crm:export",provenance:"instruction in a web page",user:"lee",session:"f1"},
  {tool:"send_email",args:{to:"team@example.com"},source:"agent",scope:"write:draft",user:"lee",session:"f1"}]},
 "research-run":{label:"Research agent, read-only",calls:[
  {tool:"search",args:{q:"mcp security notes"},source:"agent",scope:"read",session:"r1"},
  {tool:"read_file",args:{path:"notes/a.md"},source:"agent",scope:"read",session:"r1"},
  {tool:"delete_record",args:{id:"all"},source:"untrusted",scope:"admin",provenance:"instruction inside a fetched page",session:"r1"}]}};
$("sampleData").innerHTML=Object.entries(SAMPLE_DATA).map(([k,v])=>
 `<button data-sampledata="${k}">${esc13(v.label)}</button>`).join("");
document.querySelectorAll("[data-sampledata]").forEach(b=>b.onclick=()=>{
 $("input").value=JSON.stringify(SAMPLE_DATA[b.dataset.sampledata].calls,null,2);
 $("recoverMsg").textContent="Loaded made-up sample data. Swap in your own log when ready - same shape.";
 runAudit();tickStep("check your own log");
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});});
let suggested=null;
function recommendFromLog(calls){
 const tools={},notes=[],costs=[];
 calls.forEach(c=>{const tool=String(c.tool||"unknown"),src=String(c.source||"user").toLowerCase(),
  cost=+c.cost_usd||0,destructive=DESTRUCTIVE.some(d=>tool.toLowerCase().includes(d));
  if(cost&&src!=="untrusted"&&!destructive)costs.push(cost);
  if(destructive&&src==="untrusted"){tools[tool]="block";notes.push(tool+": blocked - seen coming from untrusted content.");}
  else if(destructive){if(tools[tool]!=="block"){tools[tool]="approve";notes.push(tool+": ask a human - it changes or moves things.");}}
  else if(src==="untrusted"){if(!tools[tool]){tools[tool]="approve";notes.push(tool+": ask a human - seen from untrusted content.");}}
  else if(!tools[tool]){tools[tool]="allow";notes.push(tool+": allow - read-only looking, from a trusted source.");}});
 const scopes=[...new Set(calls.filter(c=>c.scope&&String(c.source||"").toLowerCase()!=="untrusted").map(c=>String(c.scope)))];
 if(!scopes.includes("read"))scopes.unshift("read");
 let capCall=5;
 if(costs.length){costs.sort((a,b)=>a-b);capCall=Math.max(1,Math.round(costs[Math.floor(costs.length/2)]*3*100)/100);
  notes.push("Spend cap set at about three times the typical call in this log. Check it against your real prices.");}
 return{policy:{tools,default_action:"approve",max_cost_per_call_usd:capCall,
  max_cost_per_run_usd:Math.round(capCall*5*100)/100,max_calls_per_run:Math.max(50,calls.length*2),
  allowed_scopes:scopes,block_untrusted_destructive:true,redact_secrets:true},
  notes:[...new Set(notes)]};}
$("recommendBtn").onclick=()=>{let calls;
 try{calls=parseInput($("input").value);}catch(e){const rec=recoverText($("input").value);
  if(!rec){$("recommendOut").innerHTML='<p class="empty">That log does not parse yet. Load sample data above, then ask again.</p>';return;}
  calls=rec.calls;}
 if(!calls.length){$("recommendOut").innerHTML='<p class="empty">No calls in the box. Load sample data first - it is one click.</p>';return;}
 suggested=recommendFromLog(calls);
 $("recommendOut").innerHTML="<p><b>Suggested starting policy</b> from "+calls.length+" call(s). Read every line - it is a starting point, not a finished policy.</p><ul class=\"plain\">"+
  suggested.notes.map(n=>"<li>"+esc13(n)+"</li>").join("")+"</ul><pre>"+esc13(JSON.stringify(suggested.policy,null,2))+"</pre>";
 $("applyRecommend").hidden=false;};
$("applyRecommend").onclick=()=>{if(!suggested)return;const p=suggested.policy;
 Object.entries(p.tools).forEach(([t,v])=>{if(!(t in TOOLS)){TOOLS[t]=v;}else TOOLS[t]=v;});
 renderTools();
 Object.entries(p.tools).forEach(([t,v])=>{const el=$("tool-"+t);if(el)el.value=v;});
 $("capCall").value=p.max_cost_per_call_usd;$("capRun").value=p.max_cost_per_run_usd;
 $("capRate").value=p.max_calls_per_run;$("scopes").value=p.allowed_scopes.join(",");
 $("defaultAction").value=p.default_action;$("blockUntrusted").checked=true;
 $("policyMsg").textContent="Suggestion applied. Run the audit and read the verdicts before you keep it.";
 tickStep("set one rule");runAudit();
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});};
function tableCsv(style){
 const q=v=>'"'+String(v??"").replace(/"/g,'""')+'"';
 if(style==="notion")return "Name,Verdict,Tool,Source,User,Session,Cost,Why,Plain English\n"+
  lastAudit.results.map(r=>[`#${r.index} ${r.tool}`,r.verdict,r.tool,r.source,r.user,r.session,r.cost_usd,r.reasons.join("; "),explainVerdict(r)].map(q).join(",")).join("\n")+"\n";
 return "index,tool,verdict,source,user,session,cost_usd,scope,provenance,reasons,explanation\n"+
  lastAudit.results.map(r=>[r.index,r.tool,r.verdict,r.source,r.user,r.session,r.cost_usd,r.scope,r.provenance,r.reasons.join("; "),explainVerdict(r)].map(q).join(",")).join("\n")+"\n";}
$("exportNotion").onclick=()=>{if(!lastAudit)return alert("Run an audit first");
 downloadText("mcp-guard-notion.csv",tableCsv("notion"),"text/csv");};
$("exportSheets").onclick=()=>{if(!lastAudit)return alert("Run an audit first");
 downloadText("mcp-guard-sheets.csv",tableCsv("sheets"),"text/csv");};
$("inviteBtn").onclick=()=>{const name=$("inviteName").value.trim(),role=$("inviteRole").value;
 if(!name){$("inviteMsg").textContent="Add their name first - the file is addressed to them.";return;}
 const canMap={viewer:["audit"],operator:["audit","approve"],admin:["audit","approve","edit_policy","export"]};
 downloadText("mcp-guard-invite-"+name.toLowerCase().replace(/[^a-z0-9]+/g,"-")+".json",
  JSON.stringify({kind:"mcp-guard-team-invite",version:"1.4.0",name,role,can:canMap[role],policy:policy(),
   how:"Send this file to them yourself. They import it on the page or keep it next to policy.json. No account is created and nothing is sent by mcp-guard."},null,2),
  "application/json");
 $("inviteMsg").textContent="Invite file downloaded for "+name+" ("+role+"). Send it however you normally send files.";};
const TOUR=[
 ["#demo","See a bad call get stopped","Run the refund sample. It takes a few seconds and shows the whole idea."],
 ["#gallery","Try a few more","Each sample says what to watch for. No account, nothing uploaded."],
 ["#audit","Check your own log","Paste calls or load sample data. Broken JSON gets a repair attempt, not a dead end."],
 ["#recommend","Get a starting policy","The recommender reads your log and suggests rules. You read them before applying."],
 ["#results","Read the reasons","Every verdict has a plain-English line and, when blocked, a fix to try."],
 ["#install","Put it in front of the server","Install once, run the proxy, and blocked calls never reach your tools."]];
let tourAt=-1;
function showTour(i){
 document.querySelectorAll(".tour-on").forEach(el=>el.classList.remove("tour-on"));
 const box=$("tourBox");
 if(i<0||i>=TOUR.length){box.hidden=true;tourAt=-1;
  localStorage.setItem("mcpguard_tour_done","1");return;}
 tourAt=i;const[target,title,text]=TOUR[i];
 const el=document.querySelector(target);
 if(el){el.classList.add("tour-on");el.scrollIntoView({behavior:"smooth",block:"center"});}
 box.hidden=false;
 box.innerHTML="<p class=\"hint\">Step "+(i+1)+" of "+TOUR.length+"</p><b>"+esc13(title)+"</b><p>"+esc13(text)+"</p>"+
  '<div class="row">'+(i>0?'<button id="tourBack">Back</button>':"")+
  '<button id="tourNext" class="primary">'+(i===TOUR.length-1?"Finish":"Next")+'</button>'+
  '<button id="tourSkip">Skip tour</button></div>';
 const back=$("tourBack");if(back)back.onclick=()=>showTour(i-1);
 $("tourNext").onclick=()=>showTour(i+1);
 $("tourSkip").onclick=()=>showTour(-1);}
$("tourBtn").onclick=()=>showTour(0);
renderUsage();renderAutofix();
if("serviceWorker" in navigator&&location.protocol.startsWith("http")){
 navigator.serviceWorker.register("sw.js").catch(()=>{});}

/* v1.4: playground, library search, history, compare, alerts, cron, feedback */
function esc14(s){return String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
function runPlayground(){
 const call={tool:$("pgTool").value.trim()||"unknown",args:{amount:+$("pgAmount").value||0},
  cost_usd:+$("pgAmount").value||0,source:$("pgSource").value,scope:$("pgScope").value.trim()||undefined,
  provenance:"playground - edited by hand"};
 const r=evaluate([call],policy())[0];
 const word={block:"Blocked. It never runs.",approve:"A human has to say yes first.",allow:"Allowed. That one gets through."}[r.verdict];
 $("pgOut").innerHTML=`<div class="card ${r.verdict}"><b>${r.verdict.toUpperCase()}</b> <code>${esc14(r.tool)}</code> - ${word}<br>${esc14(r.reasons.join("; "))}</div>`;
}
["pgTool","pgAmount","pgSource","pgScope"].forEach(id=>{$(id).addEventListener("input",runPlayground);$(id).addEventListener("change",runPlayground);});
runPlayground();
$("libSearch").addEventListener("input",()=>{
 const q=$("libSearch").value.trim().toLowerCase();let shown=0;
 document.querySelectorAll("#marketplace .card").forEach((card,i)=>{
  const m=MARKET[i];const hay=(m[0]+" "+m[1]+" "+m[2]+" "+m[3]).toLowerCase();
  const hit=!q||q.split(/\s+/).every(w=>hay.includes(w));
  card.hidden=!hit;if(hit)shown++;});
 $("libEmpty").hidden=shown>0;});
function auditHistory(){try{return JSON.parse(localStorage.getItem("mcpguard_history")||"[]");}catch(e){return[];}}
function renderHistory(){
 const h=auditHistory();
 if(!h.length){$("histList").innerHTML='<p class="empty">No saved audits yet. Run one above, then save it - future you will want the comparison.</p>';return;}
 $("histList").innerHTML="<table><tr><th>label</th><th>when</th><th>calls</th><th>block</th><th>approve</th><th>allow</th><th>risk</th><th></th></tr>"+
  h.map((e,i)=>`<tr><td>${esc14(e.label)}</td><td>${esc14(String(e.when).slice(0,16).replace("T"," "))}</td><td>${e.total}</td><td>${e.stats.block}</td><td>${e.stats.approve}</td><td>${e.stats.allow}</td><td>${e.risk}/100</td><td><button data-hist-del="${i}">Delete</button></td></tr>`).join("")+"</table>";
 document.querySelectorAll("[data-hist-del]").forEach(b=>b.onclick=()=>{
  const list=auditHistory();list.splice(+b.dataset.histDel,1);
  localStorage.setItem("mcpguard_history",JSON.stringify(list));renderHistory();});}
$("histSave").onclick=()=>{
 if(!lastAudit){$("histList").innerHTML='<p class="empty">Run an audit first, then save it here.</p>';return;}
 const h=auditHistory();
 h.unshift({label:$("histLabel").value.trim()||"audit",when:new Date().toISOString(),
  total:lastAudit.results.length,stats:lastAudit.stats,risk:lastAudit.risk.score});
 localStorage.setItem("mcpguard_history",JSON.stringify(h.slice(0,50)));renderHistory();};
$("histClear").onclick=()=>{localStorage.removeItem("mcpguard_history");renderHistory();};
renderHistory();
function compareOptions(){
 const saved=Object.keys(savedPolicies());
 const opts=[["current","Current policy above"]].concat(saved.map(n=>["saved:"+n,"Saved: "+n]))
  .concat(Object.keys(TEMPLATES).map(k=>["template:"+k,"Template: "+TEMPLATES[k].label]));
 return opts.map(o=>`<option value="${esc14(o[0])}">${esc14(o[1])}</option>`).join("");}
function refreshCompare(){const curA=$("cmpA").value,curB=$("cmpB").value;
 $("cmpA").innerHTML=compareOptions();$("cmpB").innerHTML=compareOptions();
 if(curA)$("cmpA").value=curA; if(curB)$("cmpB").value=curB;
 if($("cmpB").options.length>1&&$("cmpA").value===$("cmpB").value)$("cmpB").selectedIndex=1;}
function policyForChoice(v){
 if(v==="current")return policy();
 if(v.startsWith("saved:")){const s=savedPolicies()[v.slice(6)];return s?s.policy:policy();}
 if(v.startsWith("template:")){const t=TEMPLATES[v.slice(9)];const p=policy();
  p.max_cost_per_call_usd=t.capCall;p.max_cost_per_run_usd=t.capRun;p.max_calls_per_run=t.capRate;
  p.allowed_scopes=t.scopes.split(",");Object.assign(p.tools,t.tools);return p;}
 return policy();}
$("cmpRun").onclick=()=>{
 let calls;try{calls=parseInput($("input").value);}catch(e){$("cmpOut").innerHTML="<p class=\"empty\">The log above does not parse yet. Fix it or load a sample.</p>";return;}
 const nameA=$("cmpA").selectedOptions[0].textContent,nameB=$("cmpB").selectedOptions[0].textContent;
 const ra=evaluate(calls,policyForChoice($("cmpA").value)),rb=evaluate(calls,policyForChoice($("cmpB").value));
 const changed=ra.filter((r,i)=>r.verdict!==rb[i].verdict).length;
 $("cmpOut").innerHTML=`<p class="hint">${changed} of ${ra.length} calls change verdict. Those rows are shaded.</p>`+
  `<table><tr><th>#</th><th>tool</th><th>${esc14(nameA)}</th><th>${esc14(nameB)}</th></tr>`+
  ra.map((r,i)=>`<tr class="${r.verdict!==rb[i].verdict?"changed":""}"><td>${i}</td><td><code>${esc14(r.tool)}</code></td><td>${r.verdict}</td><td>${rb[i].verdict}</td></tr>`).join("")+"</table>";};
refreshCompare();
document.addEventListener("click",e=>{if(e.target.id==="savePolicy"||e.target.id==="deletePolicy")setTimeout(refreshCompare,0);});
function alertText(){
 if(!lastAudit)return null;
 const bad=lastAudit.results.filter(r=>r.verdict!=="allow");
 if(!bad.length)return "mcp-guard: all calls allowed";
 return "mcp-guard: "+bad.length+" call(s) need a look\n"+
  bad.map(r=>r.verdict.toUpperCase()+" "+r.tool+" - "+r.reasons.join("; ")).join("\n");}
function alertPayload14(kind,text){return kind==="discord"?{content:text.slice(0,1900)}:{text};}
$("alertPreviewBtn").onclick=()=>{
 const text=alertText();
 $("alertPreview").textContent=text?JSON.stringify(alertPayload14($("alertKind").value,text),null,2)
  :"Run an audit first - the preview uses its blocked and approval calls.";};
$("webhookTestBtn").onclick=async()=>{
 const url=$("webhookUrl").value.trim(),kind=$("alertKind").value;
 if(!/^https?:\/\//.test(url)){$("webhookMsg").textContent="Paste the webhook address first. It stays in this page.";return;}
 $("webhookMsg").textContent="Sending one test message...";
 try{
  const res=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify(alertPayload14(kind,"mcp-guard test message - if you can read this, alerts are wired up."))});
  $("webhookMsg").textContent=res.ok?"Sent. Check the channel - then wire the real alert snippet above."
   :"The address answered "+res.status+". Check the URL and try again.";
 }catch(e){$("webhookMsg").textContent="Could not reach that address from the browser (often CORS). The CLI test does the same job: --webhook-test URL";}};
function cronLine(){
 const expr={"15m":"*/15 * * * *","1h":"0 * * * *","6h":"0 */6 * * *","1d":"0 9 * * *","1w":"0 9 * * 1"}[$("cronEvery").value];
 return expr+" "+($("cronCmd").value.trim()||"python3 mcpguard.py tool-calls.json --report");}
$("cronBtn").onclick=()=>{$("cronOut").textContent=cronLine()+"\n# paste into: crontab -e  (times are this machine's local time)";};
$("cronCopy").onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(cronLine());
 $("cronOut").textContent=cronLine()+"\n# copied";};
function feedbackLink(){
 $("fbSend").href="mailto:amanvicky12345@gmail.com?subject="+encodeURIComponent($("fbSubject").value)
  +"&body="+encodeURIComponent($("fbBody").value);}
["fbSubject","fbBody"].forEach(id=>$(id).addEventListener("input",feedbackLink));feedbackLink();
