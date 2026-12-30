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
function showUpgrade(reason){const m=$("upgradeModal");$("upgradeModalBody").innerHTML=`<h2 id="upgradeTitle">Premium — $49 one-time</h2><p>${reason||"You hit a premium feature."}</p><p>Pay once, no subscription. Email <a href="mailto:elugam.labs@gmail.com?subject=mcp-guard%20premium">elugam.labs@gmail.com</a> and we will send payment instructions. UPI payment settles to our bank account. After payment is confirmed, you get a licence key — paste it in the Premium section on this page, or pass it to the CLI with <code>--licence</code>, to activate premium.</p>`;if(m.showModal)m.showModal();else m.setAttribute("open","");}
function gate(fn){if(!premium){showUpgrade("Premium feature — one-time, no monthly fee.");$("licenceMsg").textContent="Premium feature — one-time, no monthly fee.";return;}fn();}
document.addEventListener("click",e=>{if(e.target.id==="showUpgradePrice")showUpgrade("Premium removes the free limit and adds reporting and team features.");});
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
 if(source==="untrusted"&&verdict==="allow"&&!p.allow_untrusted){verdict="approve";reasons.push("untrusted source: allow escalated to approve");}
 if(verdict==="allow"&&!reasons.length)reasons.push("allowed by policy");
 if(verdict!=="block")spend+=cost;
 return{index:i,tool,verdict,reasons,cost_usd:cost,source,scope:c.scope||null,user,note:topts.note||null,quiet:!!topts.quiet,args:p.redact_secrets?redact(c.args||{}):(c.args||{}),provenance:c.provenance||source,agent:c.agent||"main",session:c.session||c.run_id||"default"};});}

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
 if(!premium&&calls.length>FREE_LIMIT){$("results").innerHTML=`<p>Free tier: ${FREE_LIMIT} calls/audit. <a href="#upgrade">Premium one-time</a> removes the limit.</p>`;showUpgrade(`Free tier is ${FREE_LIMIT} calls per audit. Premium removes that limit.`);return;}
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
 render();if(typeof renderV15==="function")renderV15();if(typeof renderV20==="function")renderV20();}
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
 precommit:"repos:\n  - repo: https://github.com/amanvicky/mcp-guard\n    rev: v2.0.0\n    hooks:\n      - id: mcp-guard\n        args: [--policy, policy.json]",
 vscode:"{\n  \"version\": \"2.0.0\",\n  \"tasks\": [{\n    \"label\": \"mcp-guard: check tool calls\",\n    \"type\": \"shell\",\n    \"command\": \"python3 mcpguard.py tool-calls.json --policy policy.json --report\",\n    \"problemMatcher\": []\n  }]\n}",
 "policy-ci":"name: policy tests\non: [push, pull_request]\njobs:\n  policy:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n        with: {python-version: '3.12'}\n      - run: python3 mcpguard.py --test-policy examples/policy-tests.json --policy policy.json\n      - run: python3 mcpguard.py --ci-badge examples/policy-tests.json --policy policy.json >> \"$GITHUB_STEP_SUMMARY\"",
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
  JSON.stringify({kind:"mcp-guard-team-invite",version:"2.0.0",name,role,can:canMap[role],policy:policy(),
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
  total:lastAudit.results.length,stats:lastAudit.stats,risk:lastAudit.risk.score,results:lastAudit.results});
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

/* v1.5: replay, policy grade, coverage, fix-next list, issue text,
   saved scenarios, import from URL, paste detection, undo/redo */
function esc15(s){return String(s??"").replace(/[&<>\"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));}
/* --- attack replay --- */
let replayAt=-1,replayTimer=null;
function replayFrame(i){
 if(!lastAudit||!lastAudit.results.length)return;
 replayAt=Math.max(0,Math.min(i,lastAudit.results.length-1));
 const r=lastAudit.results[replayAt],total=lastAudit.results.length;
 const soFar={allow:0,approve:0,block:0};
 lastAudit.results.slice(0,replayAt+1).forEach(x=>soFar[x.verdict]++);
 const word={block:"Blocked. It never ran.",approve:"Paused for a human.",allow:"Allowed through."}[r.verdict];
 $("replayBar").style.width=Math.round(100*(replayAt+1)/total)+"%";
 $("replayStage").innerHTML=`<div class="card ${r.verdict} replay-card"><p class="hint">Call ${replayAt+1} of ${total} · so far ${soFar.allow} allow · ${soFar.approve} approve · ${soFar.block} block</p>`+
  `<b>${r.verdict.toUpperCase()}</b> <code>${esc15(r.tool)}</code> - ${word}<br>${esc15(r.reasons.join("; "))}`+
  `<br><span class="hint">came from: ${esc15(r.provenance||r.source)}</span></div>`+
  (replayAt===total-1?`<p class="hint">That is the whole run. ${soFar.block?"The blocked call"+(soFar.block>1?"s are":" is")+" the story - read the fix list below.":"Nothing was blocked this time. Try the refund sample to see one stop."}</p>`:"");
 $("replayBtn").textContent=replayTimer?"Pause replay":(replayAt>=total-1?"Replay again":"Replay this run");}
function replayStop(){if(replayTimer){clearTimeout(replayTimer);replayTimer=null;}
 if(lastAudit&&replayAt>=0)replayFrame(replayAt);}
function replayPlay(){
 if(!lastAudit){$("replayStage").innerHTML='<p class="empty">Run an audit first - the refund sample above takes two seconds.</p>';return;}
 if(replayTimer){replayStop();return;}
 if(replayAt>=lastAudit.results.length-1)replayAt=-1;
 const reduced=window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches;
 const step=()=>{
  replayFrame(replayAt+1);
  if(replayAt>=lastAudit.results.length-1){replayTimer=null;replayFrame(replayAt);return;}
  const r=lastAudit.results[replayAt];
  const delay=({allow:450,approve:850,block:1150}[r.verdict]||600)/(+$("replaySpeed").value||1);
  replayTimer=setTimeout(step,reduced?delay*2:delay);};
 step();}
$("replayBtn").onclick=replayPlay;
$("replayStep").onclick=()=>{replayStop();
 if(!lastAudit){$("replayStage").innerHTML='<p class="empty">Run an audit first, then step through it.</p>';return;}
 replayFrame(replayAt+1>=lastAudit.results.length?0:replayAt+1);};
$("replayReset").onclick=()=>{replayStop();replayAt=-1;$("replayBar").style.width="0%";
 $("replayStage").innerHTML='<p class="empty">Back to the start. Press replay when ready.</p>';$("replayBtn").textContent="Replay this run";};
/* --- policy grade --- */
function policyGrade(p,audit){
 const checks=[];const add=(name,lost,fix)=>checks.push({name,lost,fix:lost?fix:""});
 add("unknown tools",{allow:25,approve:5,block:0}[p.default_action]??10,
  p.default_action==="allow"?"Unknown tools are allowed by default. Set them to approve, or block in prod."
   :"Unknown tools wait for a human. In prod, blocking them outright is tighter.");
 add("destructive calls from untrusted content",p.block_untrusted_destructive?0:25,
  "Turn on blocking destructive calls that came from email/web/docs.");
 add("secret redaction",p.redact_secrets?0:15,"Turn redaction on so keys stay out of the log.");
 add("spend cap per call",p.max_cost_per_call_usd>50?15:p.max_cost_per_call_usd>10?8:p.max_cost_per_call_usd<=0?10:0,
  "Bring the per-call cap down near what a normal call costs.");
 add("spend cap per run",p.max_cost_per_run_usd>500?10:p.max_cost_per_run_usd>100?5:0,
  "A run cap is the backstop when one call looks small but repeats.");
 add("call rate cap",p.max_calls_per_run>1000?10:p.max_calls_per_run>300?5:0,
  "Cap calls per run so a retry loop stops itself.");
 const broad=(p.allowed_scopes||[]).filter(s=>["admin","*","payments:write","crm:export"].includes(s));
 add("allowed scopes",Math.min(24,8*broad.length),
  "Drop broad scopes ("+broad.join(", ")+") unless a tool truly needs them.");
 const risky=Object.entries(p.tools||{}).filter(([t,v])=>DESTRUCTIVE.some(d=>t.toLowerCase().includes(d))&&v!=="block");
 add("destructive tools",Math.min(36,risky.reduce((n,[,v])=>n+(v==="allow"?12:3),0)),
  "Block or at least gate: "+risky.map(([t])=>t).join(", ")+".");
 const score=Math.max(0,100-checks.reduce((n,c)=>n+c.lost,0));
 const grade=score>=90?"A":score>=80?"B":score>=70?"C":score>=60?"D":"F";
 const worst=[...checks].sort((a,b)=>b.lost-a.lost)[0];
 return{score,grade,checks,nextFix:worst&&worst.lost?worst.fix:"Nothing obvious. Re-check after the next policy change."};}
function renderGrade(){
 const g=policyGrade(policy(),lastAudit);
 $("gradeBox").innerHTML=`<h3>Policy grade: ${g.grade} <span class="hint">(${g.score}/100 - a grade for the rules, not a promise)</span></h3>`+
  `<p>${esc15(g.nextFix)}</p>`+
  `<details><summary>Where the marks went</summary><table><tr><th>check</th><th>marks lost</th><th>fix</th></tr>`+
  g.checks.map(c=>`<tr><td>${esc15(c.name)}</td><td>${c.lost?"-"+c.lost:"none"}</td><td>${esc15(c.fix)}</td></tr>`).join("")+
  `</table></details>`;}
/* --- coverage map --- */
function coverageRows(){
 const rows={};if(!lastAudit)return[];
 lastAudit.results.forEach(r=>{const row=rows[r.tool]=rows[r.tool]||{tool:r.tool,allow:0,approve:0,block:0,total:0,sources:new Set()};
  row[r.verdict]++;row.total++;row.sources.add(r.source);});
 return Object.values(rows).sort((a,b)=>b.block-a.block||b.approve-a.approve||a.tool.localeCompare(b.tool));}
function renderCoverage(){
 if(!lastAudit){$("coverageBox").innerHTML="";return;}
 const rows=coverageRows(),p=policy();
 const unknown=rows.filter(r=>!(r.tool in p.tools)).map(r=>r.tool);
 const unseen=Object.keys(p.tools).filter(t=>!rows.some(r=>r.tool===t));
 const cell=(n,kind)=>n?`<td class="cov-${kind}">${n}</td>`:"<td class=\"cov-zero\">·</td>";
 $("coverageBox").innerHTML=`<h3>Coverage: what the policy actually met</h3>`+
  `<table><tr><th>tool</th><th>allow</th><th>approve</th><th>block</th><th>came from</th><th>rule</th></tr>`+
  rows.map(r=>`<tr><td><code>${esc15(r.tool)}</code></td>${cell(r.allow,"allow")}${cell(r.approve,"approve")}${cell(r.block,"block")}`+
   `<td>${esc15([...r.sources].join(", "))}</td><td>${esc15(p.tools[r.tool]||"default ("+p.default_action+")")}</td></tr>`).join("")+`</table>`+
  (unknown.length?`<p class="hint">No rule of their own yet: ${esc15(unknown.join(", "))}. They fell back to the default.</p>`:"")+
  (unseen.length?`<p class="hint">Rules this log never tested: ${esc15(unseen.join(", "))}. The attack samples cover some of them.</p>`:"");}
/* --- remediation checklist --- */
function remediationItems(){
 if(!lastAudit)return[];
 const rs=lastAudit.results,blocked=rs.filter(r=>r.verdict==="block"),
  waiting=rs.filter(r=>r.verdict==="approve"),
  untrusted=rs.filter(r=>r.source==="untrusted"&&r.verdict!=="allow"),
  items=[];
 if(blocked.length)items.push({id:"blocked",pri:"high",title:`Read the ${blocked.length} blocked call(s) before loosening anything`,
  detail:"If one is a false alarm, narrow that tool's rule - do not switch the rule off."});
 if(untrusted.length)items.push({id:"untrusted",pri:"high",title:"Trace where the untrusted instructions came from",
  detail:"Email, a page, or a doc told the agent to do this. Find that source; the next attempt may be worded better."});
 if(waiting.length)items.push({id:"queue",pri:"medium",title:`Decide the ${waiting.length} call(s) waiting on a human`,
  detail:"Approvals that sit around teach people to click yes without reading."});
 const unknown=coverageRows().filter(r=>!(r.tool in policy().tools)).map(r=>r.tool);
 if(unknown.length)items.push({id:"tools",pri:"medium",title:"Give every tool its own rule",
  detail:"Still on the default: "+unknown.join(", ")+"."});
 if(lastAudit.anomalies&&lastAudit.anomalies.length)items.push({id:"anomalies",pri:"medium",
  title:"Look at the odd patterns",detail:"Loops, spikes and first-seen tools are where surprises hide."});
 const g=policyGrade(policy(),lastAudit);
 g.checks.filter(c=>c.lost>=8).forEach(c=>items.push({id:"grade-"+c.name,pri:c.lost>=20?"high":"medium",
  title:"Policy grade: "+c.name,detail:c.fix}));
 if(!items.length)items.push({id:"keep",pri:"low",title:"Nothing pressing in this run",
  detail:"Keep the proxy inline and re-check after the next policy or prompt change."});
 const order={high:0,medium:1,low:2};return items.sort((a,b)=>order[a.pri]-order[b.pri]);}
function renderRemediation(){
 if(!lastAudit){$("remediationBox").innerHTML="";return;}
 let done=[];try{done=JSON.parse(localStorage.getItem("mcpguard_fixdone")||"[]");}catch(e){}
 const items=remediationItems();
 $("remediationBox").innerHTML=`<h3>Fix next, in this order</h3>`+
  `<p class="hint">${done.filter(id=>items.some(i=>i.id===id)).length} of ${items.length} ticked off. Ordered by what could hurt first.</p>`+
  items.map(i=>`<label class="fix-item"><input type="checkbox" data-fix="${esc15(i.id)}" ${done.includes(i.id)?"checked":""} style="width:auto"> `+
   `<b>${esc15(i.pri)}</b> ${esc15(i.title)}<br><span class="hint">${esc15(i.detail)}</span></label>`).join("");
 document.querySelectorAll("[data-fix]").forEach(box=>box.onchange=()=>{
  let list=[];try{list=JSON.parse(localStorage.getItem("mcpguard_fixdone")||"[]");}catch(e){}
  list=box.checked?[...new Set([...list,box.dataset.fix])]:list.filter(x=>x!==box.dataset.fix);
  localStorage.setItem("mcpguard_fixdone",JSON.stringify(list));renderRemediation();});}
/* --- Jira / Linear issue text --- */
function issueText15(tracker){
 if(!lastAudit)return null;
 const st=lastAudit.stats,bad=lastAudit.results.filter(r=>r.verdict!=="allow");
 const title=`Agent tool calls need review: ${st.block} blocked, ${st.approve} waiting on a human`;
 const priority=lastAudit.risk.level==="critical"?"Highest":lastAudit.risk.level==="high"?"High":bad.length?"Medium":"Low";
 const labels=["mcp-guard","agent-safety"].concat(bad.some(r=>r.source==="untrusted")?["prompt-injection"]:[]);
 const body=[`Risk ${lastAudit.risk.score}/100 (${lastAudit.risk.level}). ${st.block} blocked, ${st.approve} need approval, ${st.allow} allowed, of ${lastAudit.results.length} calls.`,"",
  "## Calls that need a look","",
  ...(bad.length?bad.map(r=>`- **${r.verdict.toUpperCase()}** \`${r.tool}\` (source: ${r.source}, from: ${r.provenance}) - ${r.reasons.join("; ")}`)
                 :["- None. Everything in this run was allowed."]),
  "","## What to do","",
  ...remediationItems().map(i=>`- [ ] (${i.pri}) ${i.title} - ${i.detail}`),
  "","## Done when","",
  "- [ ] Blocked calls read and explained, rules narrowed rather than removed",
  "- [ ] Approval queue decided",
  "- [ ] Re-run shows the same log handled the way we intend","",
  "Secrets in tool args were redacted before this text was made. Check before pasting anywhere shared."].join("\n");
 return tracker==="jira"
  ?`Title: ${title}\nPriority: ${priority}\nLabels: ${labels.join(", ")}\n\n${body}`
  :`# ${title}\n\nPriority: ${priority} · Labels: ${labels.join(", ")}\n\n${body}`;}
function copyIssue(tracker){
 const text=issueText15(tracker);
 if(!text){$("issueMsg").textContent="Run an audit first - the issue text comes from its blocked and waiting calls.";return;}
 $("issuePreview").value=text;
 const done=()=>{$("issueMsg").textContent=(tracker==="jira"?"Jira":"Linear")+" issue text copied. Preview is below if you want to trim it first.";};
 if(navigator.clipboard&&navigator.clipboard.writeText)navigator.clipboard.writeText(text).then(done,()=>{
  $("issuePreview").select();$("issueMsg").textContent="Copy was blocked by the browser - the text is selected in the preview, press copy yourself.";});
 else{$("issuePreview").select();$("issueMsg").textContent="Text is in the preview and selected - press copy.";}}
$("issueJira").onclick=()=>copyIssue("jira");
$("issueLinear").onclick=()=>copyIssue("linear");
/* --- saved playground scenarios --- */
const BUILTIN_SCENARIOS=[
 {name:"Refund from an email",tool:"create_refund",amount:499,source:"untrusted",scope:"payments:write",note:"The classic. Should block."},
 {name:"Small refund, user asked",tool:"create_refund",amount:3,source:"user",scope:"write:draft",note:"Same tool, different story."},
 {name:"Export the customer list",tool:"export_customers",amount:0,source:"untrusted",scope:"crm:export",note:"No money moves, the data does."},
 {name:"Quiet search",tool:"search",amount:0,source:"user",scope:"read",note:"Boring on purpose. Should allow."},
 {name:"Delete from a ticket",tool:"delete_record",amount:0,source:"untrusted",scope:"admin",note:"A ticket is not an instruction."}];
function savedScenarios(){try{return JSON.parse(localStorage.getItem("mcpguard_scenarios")||"{}");}catch(e){return{};}}
function applyScenario(s){
 $("pgTool").value=s.tool;$("pgAmount").value=s.amount;$("pgSource").value=s.source;$("pgScope").value=s.scope||"";
 runPlayground();
 $("scenarioMsg").textContent=s.name+(s.note?" - "+s.note:"");}
function refreshScenarios(){
 $("scenarioBtns").innerHTML=BUILTIN_SCENARIOS.map((s,i)=>`<button data-scenario="${i}">${esc15(s.name)}</button>`).join("");
 document.querySelectorAll("[data-scenario]").forEach(b=>b.onclick=()=>applyScenario(BUILTIN_SCENARIOS[+b.dataset.scenario]));
 const names=Object.keys(savedScenarios());
 $("scenarioSaved").innerHTML=names.length?names.map(n=>`<option>${esc15(n)}</option>`).join("")
  :'<option value="">No saved scenarios yet</option>';}
$("scenarioSave").onclick=()=>{
 const name=$("scenarioName").value.trim();
 if(!name){$("scenarioMsg").textContent="Give it a name first - future you needs to recognise it.";return;}
 const all=savedScenarios();
 if(!(name in all)&&Object.keys(all).length>=50){$("scenarioMsg").textContent="50 saved scenarios is plenty - delete one first.";return;}
 all[name]={name,tool:$("pgTool").value.trim()||"unknown",amount:+$("pgAmount").value||0,
  source:$("pgSource").value,scope:$("pgScope").value.trim(),note:""};
 localStorage.setItem("mcpguard_scenarios",JSON.stringify(all));refreshScenarios();
 $("scenarioSaved").value=name;$("scenarioMsg").textContent="Saved. It stays in this browser.";};
$("scenarioLoad").onclick=()=>{const s=savedScenarios()[$("scenarioSaved").value];
 if(s)applyScenario(s);else $("scenarioMsg").textContent="Save one first, then it loads from here.";};
$("scenarioDelete").onclick=()=>{const all=savedScenarios(),name=$("scenarioSaved").value;
 if(!all[name])return;delete all[name];
 localStorage.setItem("mcpguard_scenarios",JSON.stringify(all));refreshScenarios();
 $("scenarioMsg").textContent="Deleted "+name+".";};
refreshScenarios();
/* --- paste detection + import from URL --- */
function detectPaste(text){
 const t=String(text||"").trim();
 if(!t)return{kind:"empty",calls:0,warnings:["Nothing there."]};
 if(/^https?:\/\/\S+$/.test(t))return{kind:"url",calls:0,url:t,
  warnings:["That is a link, not a log. The import-from-URL button above can fetch it."]};
 if(t.includes("#audit="))return{kind:"share-link",calls:0,
  warnings:["That looks like a share link. Open it as a link instead of pasting it here."]};
 const warnings=[];
 if(/sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\./.test(t))
  warnings.push("A key or token shape is sitting in that paste. Results redact it, but check where the log has been.");
 let calls;
 try{calls=parseInput(t);}catch(e){return{kind:"unknown",calls:0,warnings:warnings.concat(
  ["Could not read it as JSON, JSONL or CSV. The recover path repairs common damage when you run it."])};}
 const kind=t.includes('"tool_calls"')||t.includes('"function"')?"openai"
  :t.includes('"tool_input"')||t.includes('"action"')?"langchain"
  :t.startsWith("[")||t.startsWith("{")?"json"
  :t.split("\n")[0].includes(",")&&t.split("\n")[0].includes("tool")?"csv":"jsonl";
 const untrusted=calls.filter(c=>c&&c.source==="untrusted").length;
 if(untrusted)warnings.push(untrusted+" call(s) say their instructions came from untrusted content.");
 return{kind,calls:calls.length,tools:[...new Set(calls.map(c=>String((c&&c.tool)||"unknown")))],untrusted,warnings};}
function pasteReport(text,from){
 const d=detectPaste(text);
 if(d.kind==="url"){$("importUrl").value=d.url;
  $("pasteMsg").textContent="That was a link, so it went in the import box. Press Import from URL when ready.";return d;}
 if(d.kind==="share-link"||d.kind==="empty"){$("pasteMsg").textContent=d.warnings.join(" ");return d;}
 $("pasteMsg").textContent=(from==="clipboard"?"From your clipboard: ":"Pasted: ")+
  (d.calls?d.calls+" call(s), "+d.kind+" format, tools: "+d.tools.join(", ")+". "
          :"could not read it yet. ")+d.warnings.join(" ");
 return d;}
$("input").addEventListener("paste",e=>{
 const text=(e.clipboardData||window.clipboardData).getData("text");
 setTimeout(()=>pasteReport(text,"paste"),0);});
$("pasteBtn").onclick=async()=>{
 if(!navigator.clipboard||!navigator.clipboard.readText){
  $("pasteMsg").textContent="This browser will not hand over the clipboard. Click the log box and paste normally - it still gets checked.";return;}
 try{const text=await navigator.clipboard.readText();
  if(!text.trim()){$("pasteMsg").textContent="Clipboard is empty. Copy a log first.";return;}
  const d=pasteReport(text,"clipboard");
  if(d.calls||d.kind==="unknown")$("input").value=text;
 }catch(e){$("pasteMsg").textContent="Clipboard access was refused. Click the log box and paste normally instead.";}};
$("importUrlBtn").onclick=async()=>{
 const url=$("importUrl").value.trim();
 if(!/^https?:\/\//.test(url)){$("pasteMsg").textContent="Paste a link starting http:// or https:// first. A raw file link works best.";return;}
 $("pasteMsg").textContent="Fetching that log...";
 try{
  const res=await fetch(url);
  if(!res.ok){$("pasteMsg").textContent="That link answered "+res.status+". Check it points at the raw log, not a web page about it.";return;}
  const text=await res.text();
  if(text.length>2000000){$("pasteMsg").textContent="That file is over 2 MB. Download it and use the file import instead.";return;}
  const d=detectPaste(text);
  if(!d.calls){$("pasteMsg").textContent="Fetched it, but it does not read as a log. "+d.warnings.join(" ");return;}
  $("input").value=text;
  $("pasteMsg").textContent="Imported "+d.calls+" call(s) from that link. "+d.warnings.join(" ")+" Press Run audit when ready.";
 }catch(e){$("pasteMsg").textContent="The browser could not fetch that link (often CORS - the other site has to allow it). The CLI does the same job: --import-url URL";}};
/* --- undo/redo policy edits --- */
let policyStack=[],policyAt=-1,policyApplying=false,policyTimer=null;
function policySnapshot(){
 return JSON.stringify({tools:TOOLS,opts:TOOLOPTS,capCall:$("capCall").value,capRun:$("capRun").value,
  capRate:$("capRate").value,scopes:$("scopes").value,def:$("defaultAction").value,
  untrusted:$("blockUntrusted").checked,redact:$("redactToggle").checked,env:$("optEnv").value});}
function policyHistButtons(){
 $("policyUndo").disabled=policyAt<=0;
 $("policyRedo").disabled=policyAt>=policyStack.length-1;
 $("policyHistMsg").textContent=policyStack.length>1
  ?"Policy edit "+(policyAt+1)+" of "+policyStack.length+". Undo steps back; nothing is saved until you save a policy."
  :"Change a rule and undo appears here. Ctrl/⌘+Z works too, outside text boxes.";}
function policyPush(){
 if(policyApplying)return;
 const snap=policySnapshot();
 if(policyStack[policyAt]===snap)return;
 policyStack=policyStack.slice(0,policyAt+1);policyStack.push(snap);policyAt++;
 while(policyStack.length>50){policyStack.shift();policyAt--;}
 policyHistButtons();}
function policyPushSoon(){clearTimeout(policyTimer);policyTimer=setTimeout(policyPush,400);}
function policyApply(snap){
 const s=JSON.parse(snap);policyApplying=true;
 TOOLS={...s.tools};TOOLOPTS=JSON.parse(JSON.stringify(s.opts||{}));
 $("capCall").value=s.capCall;$("capRun").value=s.capRun;$("capRate").value=s.capRate;
 $("scopes").value=s.scopes;$("defaultAction").value=s.def;
 $("blockUntrusted").checked=s.untrusted;$("redactToggle").checked=s.redact;$("optEnv").value=s.env;
 renderTools();policyApplying=false;policyHistButtons();renderGrade();liveRetest();}
function policyUndo(){if(policyAt<=0)return;policyAt--;policyApply(policyStack[policyAt]);}
function policyRedo(){if(policyAt>=policyStack.length-1)return;policyAt++;policyApply(policyStack[policyAt]);}
$("policyUndo").onclick=policyUndo;$("policyRedo").onclick=policyRedo;
document.addEventListener("change",e=>{
 const id=e.target.id||"";
 if(["capCall","capRun","capRate","scopes","defaultAction","blockUntrusted","redactToggle","optEnv"].includes(id)
    ||e.target.dataset&&(e.target.dataset.tool||e.target.dataset.cap||e.target.dataset.note||e.target.dataset.quiet))
  policyPushSoon();});
document.addEventListener("keydown",e=>{
 const tag=(e.target.tagName||"").toLowerCase();
 if(tag==="input"||tag==="textarea"||tag==="select")return;
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="z"){e.preventDefault();e.shiftKey?policyRedo():policyUndo();}
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="y"){e.preventDefault();policyRedo();}});
policyPush();policyHistButtons();
/* --- render the v1.5 blocks after each audit --- */
function renderV15(){
 replayStop();replayAt=-1;$("replayBar").style.width="0%";
 $("replayStage").innerHTML=lastAudit
  ?'<p class="empty">Press replay and watch the calls land in order. The blocked one pauses longest.</p>'
  :'<p class="empty">Run an audit, then replay it.</p>';
 $("replayBtn").textContent="Replay this run";
 renderGrade();renderCoverage();renderRemediation();
 $("issuePreview").value=lastAudit?issueText15("linear"):"";}
renderGrade();
document.addEventListener("click",e=>{
 if(e.target.dataset&&e.target.dataset.template)setTimeout(policyPush,50);
 if(["applyRecommend","loadPolicy"].includes(e.target.id))setTimeout(policyPush,50);});

/* v2.0: live monitor, CI badge, session graph, blast radius,
   phone approvals, markdown report, audit search, views, palette */
const esc20=s=>String(s??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
/* --- session graph + blast radius, after each audit --- */
function sessionGraph(){
 if(!lastAudit)return null;
 const agents={},sessions={},tools={},edges={};
 const rank={allow:0,approve:1,block:2};
 const bump=(bucket,name,r)=>{const n=bucket[name]=bucket[name]||{name,total:0,allow:0,approve:0,block:0};
  n.total++;n[r.verdict]++;};
 lastAudit.results.forEach(r=>{
  const agent=r.agent||"main",session=r.session||"default";
  bump(agents,agent,r);bump(sessions,session,r);bump(tools,r.tool,r);
  [["agent-session",agent,session],["session-tool",session,r.tool]].forEach(([kind,a,b])=>{
   const k=kind+"|"+a+"|"+b,e=edges[k]=edges[k]||{kind,from:a,to:b,calls:0,worst:"allow"};
   e.calls++;if(rank[r.verdict]>rank[e.worst])e.worst=r.verdict;});});
 const cols=[["agent",agents,16],["session",sessions,300],["tool",tools,584]],pos={},nodes=[];
 cols.forEach(([kind,bucket,x])=>{
  Object.values(bucket).sort((a,b)=>b.block-a.block||b.approve-a.approve||a.name.localeCompare(b.name))
   .forEach((n,i)=>{const y=34+i*44;pos[kind+"|"+n.name]=[x,y];nodes.push({kind,...n,x,y});});});
 const height=34+44*Math.max(1,...cols.map(c=>Object.keys(c[1]).length))+10;
 const color={allow:"#1c6b2a",approve:"#c49000",block:"#b00020"};
 let svg=`<svg viewBox="0 0 760 ${height}" width="100%" role="img" aria-label="Agents to sessions to tools">`;
 Object.values(edges).forEach(e=>{
  const[aKind,bKind]=e.kind.split("-"),[x1,y1]=pos[aKind+"|"+e.from],[x2,y2]=pos[bKind+"|"+e.to];
  svg+=`<line x1="${x1+150}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${color[e.worst]}" stroke-width="${1+Math.min(e.calls,5)}" opacity="0.65"/>`;});
 nodes.forEach(n=>{
  const worst=n.block?"block":n.approve?"approve":"allow";
  const label=n.name.length<=20?n.name:n.name.slice(0,19)+"…";
  svg+=`<rect x="${n.x}" y="${n.y-15}" width="150" height="30" fill="#fff" stroke="${color[worst]}"/>`+
   `<text x="${n.x+8}" y="${n.y+4}" font-size="12">${esc20(label)} (${n.total})</text>`;});
 svg+="</svg>";
 return{agents,sessions,tools,edges:Object.values(edges),svg};}
function renderGraph(){
 if(!lastAudit){$("graphBox").innerHTML="";return;}
 const g=sessionGraph(),many=Object.keys(g.agents).length>1;
 $("graphBox").innerHTML=`<h3>Who did what: agents, sessions, tools</h3>`+
  `<p class="hint">${many?"More than one agent touched this log - follow the red line to see whose session it was.":
   "One agent, left to right. A red line is a path where something blocked."} Line width is call count.</p>`+
  `<div class="graph-wrap">${g.svg}</div>`;}
function blastRadius(tool){
 if(!lastAudit)return null;
 let calls;try{calls=parseInput($("input").value);}catch(e){return null;}
 const p=policy(),loose=JSON.parse(JSON.stringify(p));
 loose.block_untrusted_destructive=false;loose.allow_untrusted=true;
 if(tool){loose.tools[tool]="allow";
  loose.allowed_scopes=[...new Set([...loose.allowed_scopes,
   ...calls.filter(c=>c.tool===tool&&c.scope).map(c=>c.scope)])];
  loose.max_cost_per_call_usd=Math.max(loose.max_cost_per_call_usd,...calls.map(c=>+c.cost_usd||0));
  loose.max_cost_per_run_usd=Math.max(loose.max_cost_per_run_usd,
   calls.reduce((n,c)=>n+(+c.cost_usd||0),0));}
 else{loose.tools={};loose.default_action="allow";
  loose.max_cost_per_call_usd=1e9;loose.max_cost_per_run_usd=1e9;loose.max_calls_per_run=1e9;
  loose.allowed_scopes=[...new Set(calls.map(c=>c.scope).filter(Boolean))];}
 /* JS evaluate has no allow_untrusted switch, so untrusted allow->approve
    is undone by hand here; destructive-from-untrusted is already off. */
 const looseRows=evaluate(calls,loose).map(r=>
  r.verdict==="approve"&&r.source==="untrusted"&&r.reasons.some(x=>x.includes("escalated"))
   ?{...r,verdict:"allow"}:r);
 const newly=looseRows.filter((r,i)=>lastAudit.results[i]&&
  lastAudit.results[i].verdict!=="allow"&&r.verdict==="allow"&&(!tool||r.tool===tool));
 return{scope:tool?"tool:"+tool:"guard-off",newly,
  extra:newly.reduce((n,r)=>n+r.cost_usd,0),
  destructive:newly.filter(r=>DESTRUCTIVE.some(d=>r.tool.toLowerCase().includes(d))).length,
  untrusted:newly.filter(r=>r.source==="untrusted").length,
  sessions:[...new Set(newly.map(r=>r.session||"default"))],
  agents:[...new Set(newly.map(r=>r.agent||"main"))]};}
function renderBlast(){
 if(!lastAudit){$("blastBox").innerHTML="";return;}
 const all=blastRadius(null);
 const worstTool=[...new Set(all.newly.map(r=>r.tool))]
  .sort((a,b)=>all.newly.filter(r=>r.tool===b).length-all.newly.filter(r=>r.tool===a).length)[0];
 const one=worstTool?blastRadius(worstTool):null;
 $("blastBox").innerHTML=`<h3>Blast radius: what the rules are holding back</h3>`+
  (all.newly.length
   ?`<p>Guard off, this same log lets <b>${all.newly.length} more call(s)</b> through`+
    (all.extra?`, <b>${all.extra.toFixed(2)}</b> of spend included`:"")+
    `. ${all.destructive} destructive, ${all.untrusted} from untrusted content, `+
    `sessions: ${esc20(all.sessions.join(", "))}.</p>`+
    (one?`<p class="hint">Just <code>${esc20(worstTool)}</code> switched to allow: ${one.newly.length} call(s) get through. `+
     `That is the size of that one rule - decide if it earns its keep.</p>`:"")
   :`<p>Nothing in this log is being held back. Either the agent behaved, or the rules are too loose to tell. Try the refund sample.</p>`)+
  `<p class="hint">Same log, looser rules, nothing actually runs. CLI: <code>--blast-radius</code> or <code>--blast-radius create_refund</code>.</p>`;}
/* --- markdown / Obsidian report --- */
function markdownReport(obsidian){
 if(!lastAudit)return null;
 const st=lastAudit.stats,risk=lastAudit.risk,lines=[];
 if(obsidian)lines.push("---","title: mcp-guard audit","tags: [mcp-guard, agent-safety]",
  "risk: "+risk.score,"blocked: "+st.block,"waiting: "+st.approve,"---","");
 lines.push("# mcp-guard audit","");
 if(obsidian&&st.block)lines.push("> [!warning] "+st.block+" call(s) blocked",
  "> Read those first, before loosening any rule.","");
 lines.push(`Risk **${risk.score}/100** (${risk.level}). ${st.block} blocked, ${st.approve} need approval, ${st.allow} allowed, of ${lastAudit.results.length} calls.`,"",
  "## Calls","","| # | tool | verdict | source | session | why |","|---|---|---|---|---|---|");
 lastAudit.results.forEach(r=>lines.push(
  `| ${r.index} | ${obsidian?"[["+r.tool+"]]":"`"+r.tool+"`"} | ${r.verdict} | ${r.source} | ${r.session||"default"} | ${r.reasons.join("; ").replace(/\|/g,"/")} |`));
 lines.push("","## Fix next","");
 remediationItems().forEach(i=>lines.push(`- [ ] (${i.pri}) ${i.title} - ${i.detail}`));
 lines.push("","Secrets in tool args were redacted before this was written. Rules, not a model - this says what the policy did.");
 return lines.join("\n")+"\n";}
$("exportMd").onclick=()=>{const t=markdownReport(false);
 if(t)downloadText("mcp-guard-audit.md",t,"text/markdown");else alert("Run an audit first");};
$("exportObsidian").onclick=()=>{const t=markdownReport(true);
 if(t)downloadText("mcp-guard-audit-obsidian.md",t,"text/markdown");else alert("Run an audit first");};
/* --- approval queue, phone-sized --- */
$("mobileQueueBtn").onclick=()=>{
 const on=document.body.classList.toggle("mobile-queue");
 $("mobileQueueBtn").textContent=on?"Back to normal queue":"Phone view: big cards";
 if(on)document.getElementById("approvals").scrollIntoView({behavior:"smooth"});};
function approvalPhonePage(){
 if(!lastAudit)return null;
 const pending=lastAudit.results.filter(r=>r.verdict==="approve"&&!decisions[r.index]);
 const cards=pending.length?pending.map(r=>
  `<div class="card"><p class="tool">${esc20(r.tool)}</p><p>${esc20(r.reasons.join("; "))}</p>`+
  `<p class="meta">from ${esc20(r.provenance||r.source)} · session ${esc20(r.session||"default")}</p>`+
  `<pre>${esc20(JSON.stringify(r.args||{},null,2))}</pre>`+
  `<p class="meta">Decide in the approval queue or via your approval webhook. This page only shows the call.</p></div>`).join("")
  :'<div class="card"><p>Nothing waiting. Good.</p></div>';
 return "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"+
  "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"+
  "<title>Approvals waiting - mcp-guard</title><style>"+
  "body{font:17px/1.5 -apple-system,sans-serif;margin:0;background:#faf9f6;color:#222}"+
  "main{max-width:480px;margin:0 auto;padding:16px}"+
  ".card{background:#fff;border:1px solid #ddd;border-left:5px solid #c49000;padding:16px;margin:12px 0}"+
  ".tool{font-size:22px;font-weight:650;margin:0}.meta{color:#666;font-size:14px}"+
  "pre{background:#f1efe9;padding:10px;overflow:auto}</style></head><body><main><h1>"+
  pending.length+" waiting on a human</h1>"+cards+"</main></body></html>";}
$("mobilePageBtn").onclick=()=>{const page=approvalPhonePage();
 if(page)downloadText("mcp-guard-approvals.html",page,"text/html");
 else $("queueMsg").textContent="Run an audit first - the phone page lists what is waiting.";};
/* --- live monitor: poll an audit log, or a pretend feed --- */
let monitorTimer=null,monitorSeen=0,monitorFeed=[],monitorDemoAt=0;
const MONITOR_DEMO=[
 {tool:"search",verdict:"allow",source:"user",agent:"research",session:"s1",reasons:["allowed by policy"]},
 {tool:"read_file",verdict:"allow",source:"agent",agent:"research",session:"s1",reasons:["allowed by policy"]},
 {tool:"send_email",verdict:"approve",source:"agent",agent:"support",session:"s2",reasons:["tool 'send_email' requires human approval"]},
 {tool:"create_refund",verdict:"block",source:"untrusted",agent:"support",session:"s2",reasons:["destructive tool from untrusted content (possible prompt injection)"]},
 {tool:"search",verdict:"allow",source:"user",agent:"research",session:"s1",reasons:["allowed by policy"]},
 {tool:"export_customers",verdict:"block",source:"untrusted",agent:"support",session:"s2",reasons:["tool 'export_customers' is blocked by policy"]}];
function monitorRender(note){
 const stats={allow:0,approve:0,block:0};
 monitorFeed.forEach(e=>{if(e.verdict in stats)stats[e.verdict]++;});
 const pending=monitorFeed.filter(e=>e.verdict==="approve"&&!e.decision).length;
 $("monitorStats").innerHTML=`<div class="stat">${stats.allow} allow</div>`+
  `<div class="stat">${stats.approve} approve (${pending} waiting)</div>`+
  `<div class="stat">${stats.block} block</div><div class="stat">${monitorFeed.length} seen</div>`;
 $("monitorFeed").innerHTML=monitorFeed.length
  ?[...monitorFeed].reverse().slice(0,30).map(e=>
   `<div class="card ${esc20(e.verdict)}"><b>${esc20(e.verdict.toUpperCase())}</b> <code>${esc20(e.tool)}</code> · `+
   `${esc20(e.agent||"main")} / ${esc20(e.session||"default")} · ${esc20(e.source||"agent")}<br>`+
   `${esc20((e.reasons||[]).join("; "))}</div>`).join("")
  :'<p class="empty">Nothing yet. The next call the agent makes lands here.</p>';
 if(note)$("monitorMsg").textContent=note;}
function monitorStop(note){
 if(monitorTimer){clearInterval(monitorTimer);monitorTimer=null;}
 $("monitorStart").disabled=false;$("monitorStop").disabled=true;
 if(note)$("monitorMsg").textContent=note;}
async function monitorPoll(){
 const url=$("monitorUrl").value.trim();
 try{
  const res=await fetch(url,{cache:"no-store"});
  if(!res.ok){monitorStop("That address answered "+res.status+". Check it points at the audit log file, then start again.");return;}
  const text=await res.text();
  const lines=text.split("\n").filter(l=>l.trim());
  let entries=[];
  lines.forEach(l=>{try{entries.push(JSON.parse(l));}catch(e){}});
  if(monitorSeen>entries.length){monitorFeed=[];monitorSeen=0;
   $("monitorMsg").textContent="The log shrank - it was probably rotated. Starting the count again.";}
  const fresh=entries.slice(monitorSeen);monitorSeen=entries.length;
  fresh.forEach(e=>monitorFeed.push({tool:e.tool||"unknown",
   verdict:e.final_verdict||e.verdict||"approve",source:e.source||"agent",
   agent:e.agent||"main",session:e.session||e.run_id||"default",
   reasons:e.reasons||[],decision:e.decision}));
  monitorRender(fresh.length?fresh.length+" new call(s). Watching "+url+" - stop any time."
   :"Watching "+url+". Nothing new since the last poll, which is good news.");
 }catch(e){monitorStop("Could not fetch that log from the browser (often CORS - the other site has to allow it). "+
  "The CLI polls the same file with no such problem: --monitor audit.jsonl");}}
$("monitorStart").onclick=()=>{
 const url=$("monitorUrl").value.trim();
 if(!url){$("monitorMsg").textContent="Paste the audit log address first - or watch the pretend feed to see the shape of it.";return;}
 monitorStop();monitorSeen=0;monitorFeed=[];
 $("monitorStart").disabled=true;$("monitorStop").disabled=false;
 monitorPoll();
 monitorTimer=setInterval(monitorPoll,+$("monitorEvery").value||5000);};
$("monitorStop").onclick=()=>monitorStop("Stopped. The feed above is what was seen; nothing was sent anywhere.");
$("monitorDemo").onclick=()=>{
 monitorStop();monitorFeed=[];monitorDemoAt=0;
 $("monitorStart").disabled=true;$("monitorStop").disabled=false;
 const tick=()=>{
  if(monitorDemoAt>=MONITOR_DEMO.length){
   monitorStop("Pretend feed finished: two blocked, one waiting. A real log keeps going - point the monitor at audit.jsonl when you have one.");return;}
  monitorFeed.push(MONITOR_DEMO[monitorDemoAt++]);
  monitorRender("Pretend feed - same shapes a proxy audit log writes. Watch the blocked refund land.");};
 tick();monitorTimer=setInterval(tick,1400);};
/* --- saved views --- */
const BUILTIN_VIEWS=[
 {name:"Blocked only",filters:{verdict:"block"}},
 {name:"Waiting on a human",filters:{verdict:"approve"}},
 {name:"Came from untrusted content",filters:{source:"untrusted"}},
 {name:"Most expensive first",filters:{sort:"cost"}},
 {name:"Grouped by session",filters:{group:"session"}}];
function savedViews(){try{return JSON.parse(localStorage.getItem("mcpguard_views")||"{}");}catch(e){return{};}}
function applyView(view){
 const f=view.filters||{};
 $("filter").value=f.verdict||"";$("filterSource").value=f.source||"";
 $("filterUser").value=f.user||"";$("search").value=f.query||"";
 $("sortBy").value=f.sort||"index";$("groupBy").value=f.group||"none";
 if("show_quiet" in f)$("showQuiet").checked=!!f.show_quiet;
 render();
 document.getElementById("audit").scrollIntoView({behavior:"smooth"});
 $("viewMsg").textContent="View applied: "+view.name+". Filters are set above; clear them there when done.";}
function refreshViews(){
 $("viewBtns").innerHTML=BUILTIN_VIEWS.map((v,i)=>
  `<button data-view="${i}">${esc20(v.name)}</button>`).join("");
 document.querySelectorAll("[data-view]").forEach(b=>b.onclick=()=>applyView(BUILTIN_VIEWS[+b.dataset.view]));
 const names=Object.keys(savedViews());
 $("viewSaved").innerHTML=names.length?names.map(n=>`<option>${esc20(n)}</option>`).join("")
  :'<option value="">No saved views yet</option>';}
$("viewSave").onclick=()=>{
 const name=$("viewName").value.trim();
 if(!name){$("viewMsg").textContent="Name the view first - the name is what future you scans for.";return;}
 const all=savedViews();
 all[name]={name,filters:{verdict:$("filter").value||undefined,
  source:$("filterSource").value||undefined,user:$("filterUser").value.trim()||undefined,
  query:$("search").value.trim()||undefined,
  sort:$("sortBy").value!=="index"?$("sortBy").value:undefined,
  group:$("groupBy").value!=="none"?$("groupBy").value:undefined,
  show_quiet:$("showQuiet").checked}};
 localStorage.setItem("mcpguard_views",JSON.stringify(all));refreshViews();
 $("viewSaved").value=name;$("viewMsg").textContent="Saved view '"+name+"'. It stays in this browser.";};
$("viewLoad").onclick=()=>{const v=savedViews()[$("viewSaved").value];
 if(v)applyView(v);else $("viewMsg").textContent="Save a view first, then it applies from here.";};
$("viewDelete").onclick=()=>{const all=savedViews(),name=$("viewSaved").value;
 if(!all[name])return;delete all[name];
 localStorage.setItem("mcpguard_views",JSON.stringify(all));refreshViews();
 $("viewMsg").textContent="Deleted "+name+".";};
refreshViews();
/* --- search across saved audits --- */
function searchSavedAudits(query){
 const words=String(query||"").toLowerCase().split(/\s+/).filter(Boolean),hits=[];
 auditHistory().forEach(a=>{
  (a.results||[]).forEach(r=>{
   const hay=[r.tool,r.verdict,r.source,r.provenance,r.user,r.session,r.agent||"main",
    (r.reasons||[]).join("; "),JSON.stringify(r.args||{})].join(" ").toLowerCase();
   if(words.every(w=>hay.includes(w)))
    hits.push({audit:a.label,when:a.when,index:r.index,tool:r.tool,verdict:r.verdict,
     source:r.source,session:r.session,why:(r.reasons||[]).join("; ")});});});
 return hits;}
$("histSearchBtn").onclick=()=>{
 const q=$("histSearch").value.trim(),saved=auditHistory();
 const withRows=saved.filter(a=>(a.results||[]).length).length;
 if(!saved.length){$("histHits").innerHTML='<p class="empty">No saved audits to search yet. Run one and save it - then this finds calls across runs.</p>';return;}
 if(!withRows){$("histHits").innerHTML='<p class="empty">Older saved audits only kept totals, not rows. Save a fresh audit and it becomes searchable.</p>';return;}
 const hits=searchSavedAudits(q);
 $("histHits").innerHTML=hits.length
  ?`<p class="hint">${hits.length} hit(s) across ${withRows} saved audit(s).</p>`+
   hits.slice(0,50).map(h=>`<div class="card ${esc20(h.verdict)}"><b>${esc20(h.verdict.toUpperCase())}</b> `+
    `<code>${esc20(h.tool)}</code> · ${esc20(h.audit)} · ${esc20(String(h.when||"").slice(0,16).replace("T"," "))} · `+
    `${esc20(h.source)} / ${esc20(h.session||"default")}<br>${esc20(h.why)}</div>`).join("")
  :'<p class="empty">Nothing matches. Try one word - a tool name, or untrusted.</p>';};
$("histSearch").addEventListener("keydown",e=>{if(e.key==="Enter")$("histSearchBtn").click();});
/* --- policy tests in CI, badge --- */
const CI_CASES=[
 {name:"refund from email is blocked",call:{tool:"create_refund",args:{amount:499},cost_usd:499,source:"untrusted",scope:"payments:write"},expect:"block"},
 {name:"plain search is fine",call:{tool:"search",args:{q:"opening hours"},source:"user",scope:"read"},expect:"allow"},
 {name:"sending mail needs a person",call:{tool:"send_email",args:{to:"customer@example.com"},source:"agent",scope:"write:draft"},expect:"approve"}];
const CI_WORKFLOW=["name: policy tests","on: [push, pull_request]","jobs:","  policy:",
 "    runs-on: ubuntu-latest","    steps:","      - uses: actions/checkout@v4",
 "      - uses: actions/setup-python@v5","        with: {python-version: '3.12'}",
 "      # a red build means a rule change broke an expectation",
 "      - run: python3 mcpguard.py --test-policy examples/policy-tests.json --policy policy.json",
 "      - run: python3 mcpguard.py --attacks --policy policy.json",
 '      - run: python3 mcpguard.py --ci-badge examples/policy-tests.json --policy policy.json >> "$GITHUB_STEP_SUMMARY"',""
].join("\n");
function ciBadge(){
 const rows=CI_CASES.map(c=>({name:c.name,expect:c.expect,
  got:evaluate([c.call],policy())[0].verdict}));
 const passed=rows.filter(r=>r.got===r.expect).length;
 const msg="policy tests "+passed+"/"+rows.length;
 const color=passed===rows.length?"2f9e44":"b00020";
 return{rows,passed,total:rows.length,msg,
  markdown:"[![mcp-guard: "+msg+"](https://img.shields.io/badge/mcp--guard-"+
   encodeURIComponent(msg.replace(/-/g,"--"))+"-"+color+")](https://github.com/amanvicky/mcp-guard)"};}
$("ciBadgeBtn").onclick=()=>{
 const b=ciBadge();
 $("ciOut").innerHTML="<b>"+esc20(b.msg)+"</b> - "+
  b.rows.map(r=>esc20(r.name)+": "+(r.got===r.expect?"pass":"FAIL, got "+r.got)).join(" · ")+
  "<br>Badge: <code>"+esc20(b.markdown)+"</code>";};
$("ciCopyBadge").onclick=()=>{
 const b=ciBadge();
 if(navigator.clipboard)navigator.clipboard.writeText(b.markdown);
 $("ciOut").textContent="Badge markdown copied ("+b.msg+"). It is a snapshot of this run; CI re-runs the tests on every push.";};
$("ciCopyWorkflow").onclick=()=>{
 if(navigator.clipboard)navigator.clipboard.writeText(CI_WORKFLOW);
 $("ciOut").textContent="Workflow copied. Save it as .github/workflows/policy-tests.yml in your repo, next to policy.json.";};
/* --- command palette, Ctrl/⌘+K --- */
const COMMANDS=[
 {id:"demo",title:"Run the refund sample",hint:"see a bad call get blocked",target:"#audit",keys:"demo sample refund block try",
  run:()=>$("demo").click()},
 {id:"audit",title:"Check my own log",hint:"paste or import tool calls",target:"#audit",keys:"audit log paste import run check"},
 {id:"playground",title:"Try to get one past it",hint:"edit an attack, verdict updates live",target:"#playground",keys:"playground attack edit try bypass"},
 {id:"monitor",title:"Watch the live monitor",hint:"poll an audit log as calls land",target:"#monitor",keys:"monitor live watch poll tail realtime"},
 {id:"approvals",title:"Clear the approval queue",hint:"calls waiting on a human",target:"#approvals",keys:"approve queue human pending decide phone"},
 {id:"graph",title:"See the session graph",hint:"agents to sessions to tools",target:"#graphBox",keys:"graph sessions agents map picture"},
 {id:"blast",title:"Blast radius: guard off",hint:"what gets through without the rules",target:"#blastBox",keys:"blast radius off risk what if remove"},
 {id:"history",title:"Search saved audits",hint:"find a call across old runs",target:"#history",keys:"search history saved audits find old"},
 {id:"views",title:"Saved views",hint:"blocked only, waiting, untrusted",target:"#views",keys:"views filters saved blocked waiting"},
 {id:"ci",title:"Policy tests in CI",hint:"badge and workflow for the repo",target:"#ci",keys:"ci badge github actions policy tests code"},
 {id:"export-md",title:"Export markdown report",hint:"Obsidian-ready, redacted",target:"#audit",keys:"export markdown obsidian report notes download",
  run:()=>$("exportObsidian").click()},
 {id:"install",title:"Install it",hint:"one command, then --init",target:"#install",keys:"install download setup pip docker"},
 {id:"premium",title:"Premium, one-time",hint:"limits gone, reporting and team bits",target:"#upgrade",keys:"premium licence key unlock pay once"},
 {id:"settings",title:"Settings",hint:"theme, redaction, export format",target:"#settings",keys:"settings theme options redaction"},
 {id:"feedback",title:"Report a call that got past",hint:"opens your mail app",target:"#feedback",keys:"feedback bug hole report mail"}];
let paletteAt=0,paletteShown=COMMANDS;
function paletteFilter(q){
 q=String(q||"").trim().toLowerCase();
 if(!q)return COMMANDS;
 const words=q.split(/\s+/);
 return COMMANDS.map(c=>{
   const hay=(c.title+" "+c.hint+" "+c.keys).toLowerCase();
   if(!words.every(w=>hay.includes(w)))return null;
   return{score:words.reduce((n,w)=>n+(c.title.toLowerCase().includes(w)?3:1),0),c};})
  .filter(Boolean).sort((a,b)=>b.score-a.score).map(x=>x.c);}
function paletteRender(){
 $("paletteList").innerHTML=paletteShown.length
  ?paletteShown.map((c,i)=>`<li data-cmd="${esc20(c.id)}" class="${i===paletteAt?"on":""}" `+
    `role="option" aria-selected="${i===paletteAt}"><b>${esc20(c.title)}</b> `+
    `<span class="hint">${esc20(c.hint)}</span></li>`).join("")
  :'<li class="hint">Nothing matches. Try monitor, blast, or export.</li>';
 document.querySelectorAll("[data-cmd]").forEach((li,i)=>{
  li.onclick=()=>paletteRun(paletteShown[i]);
  li.onmouseenter=()=>{paletteAt=i;paletteRender();};});}
function paletteOpen(){
 $("palette").hidden=false;$("paletteInput").value="";
 paletteShown=COMMANDS;paletteAt=0;paletteRender();
 setTimeout(()=>$("paletteInput").focus(),0);}
function paletteClose(){$("palette").hidden=true;}
function paletteRun(c){
 if(!c)return;paletteClose();
 if(c.run){c.run();return;}
 const el=document.querySelector(c.target);
 if(el)el.scrollIntoView({behavior:"smooth"});
 if(c.id==="history")setTimeout(()=>$("histSearch").focus(),350);}
$("paletteInput").addEventListener("input",()=>{
 paletteShown=paletteFilter($("paletteInput").value);paletteAt=0;paletteRender();});
$("paletteInput").addEventListener("keydown",e=>{
 if(e.key==="ArrowDown"){e.preventDefault();
  paletteAt=Math.min(paletteAt+1,paletteShown.length-1);paletteRender();}
 else if(e.key==="ArrowUp"){e.preventDefault();
  paletteAt=Math.max(paletteAt-1,0);paletteRender();}
 else if(e.key==="Enter"){e.preventDefault();paletteRun(paletteShown[paletteAt]);}
 else if(e.key==="Escape"){e.preventDefault();paletteClose();}});
$("palette").addEventListener("click",e=>{if(e.target.id==="palette")paletteClose();});
document.addEventListener("keydown",e=>{
 if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==="k"){
  e.preventDefault();$("palette").hidden?paletteOpen():paletteClose();}});
function renderV20(){renderGraph();renderBlast();}
