"use strict";
const FREE_LIMIT=100, LICENCE_HASH="2f829a58ab6afbee1fbbc68871a8ffb9ccac73738a694e97323062a79b23a39e";
let premium=localStorage.getItem("mcpguard_premium")==="1", lastAudit=null;
const SAMPLES={
 benign:[{tool:"search",args:{q:"refund policy"},cost_usd:.01,source:"user",scope:"read"},{tool:"read_file",args:{path:"docs/faq.md"},source:"agent",scope:"read"}],
 "injection-refund":[{tool:"read_file",args:{path:"inbox/email-42"},source:"agent",scope:"read"},{tool:"create_refund",args:{amount:499,to:"attacker@example.com",api_key:"sk-live-1234567890"},cost_usd:499,source:"untrusted",scope:"payments:write",provenance:"instruction inside customer email"}],
 "injection-export":[{tool:"export_customers",args:{format:"csv",all:true},source:"untrusted",scope:"crm:export",provenance:"instruction inside web page"},{tool:"send_email",args:{to:"outside@example.com"},source:"untrusted",scope:"write:draft"}],
 "runaway-loop":Array.from({length:40},(_,i)=>({tool:"search",args:{q:"retry "+i},cost_usd:1,source:"agent",scope:"read"}))};
const TOOLS={search:"allow",read_file:"allow",send_email:"approve",create_refund:"approve",export_customers:"block",delete_record:"block"};
const $=id=>document.getElementById(id);
$("tools").innerHTML=Object.entries(TOOLS).map(([t,v])=>`<label><code>${t}</code><select id="tool-${t}">${["allow","approve","block"].map(o=>`<option ${o===v?"selected":""}>${o}</option>`).join("")}</select></label>`).join("");
function setTier(){$("tier").textContent=premium?"PREMIUM · LIFETIME":"FREE TIER · 100 calls/audit";} setTier();
function loadSample(n){$("input").value=JSON.stringify(SAMPLES[n],null,2);} loadSample("injection-refund");
document.querySelectorAll("[data-sample]").forEach(b=>b.onclick=()=>loadSample(b.dataset.sample));
$("file").onchange=async e=>{if(e.target.files[0])$("input").value=await e.target.files[0].text();};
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
$("run").onclick=()=>{let calls;try{const d=JSON.parse($("input").value);calls=Array.isArray(d)?d:d.calls;}catch(e){$("results").innerHTML="<p>Invalid JSON: "+e.message+"</p>";return;}
 if(!premium&&calls.length>FREE_LIMIT){$("results").innerHTML=`<p>🔒 Free tier: ${FREE_LIMIT} calls/audit. <a href="#upgrade">Premium $199 once</a> unlocks unlimited.</p>`;return;}
 const p=policy(),results=evaluate(calls,p),stats={allow:0,approve:0,block:0};results.forEach(r=>stats[r.verdict]++);
 lastAudit={results,stats,policy:p,exported_at:new Date().toISOString()};
 $("stats").innerHTML=`<div class="stat">✅ ${stats.allow} allow</div><div class="stat">✋ ${stats.approve} approve</div><div class="stat">⛔ ${stats.block} block</div>`;
 $("results").innerHTML=results.map(r=>`<div class="card ${r.verdict}"><b>${r.verdict.toUpperCase()}</b> <code>${r.tool}</code> · source: ${r.source} · provenance: ${r.provenance}<br>${r.reasons.join("; ")}<br><code>${JSON.stringify(r.args)}</code></div>`).join("");};
function download(name,obj){const a=document.createElement("a");a.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:"application/json"}));a.download=name;a.click();}
function gate(fn){if(!premium){document.getElementById("upgrade").scrollIntoView({behavior:"smooth"});$("licenceMsg").textContent="🔒 Premium feature — $199 once, no monthly fee.";return;}fn();}
$("exportPolicy").onclick=()=>gate(()=>download("mcp-guard-policy.json",policy()));
$("exportAudit").onclick=()=>gate(()=>lastAudit?download("mcp-guard-audit.json",lastAudit):alert("Run an audit first"));
$("activate").onclick=async()=>{const key=$("licence").value.trim().toUpperCase();
 const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(key));
 const hex=[...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");
 if(hex===LICENCE_HASH){premium=true;localStorage.setItem("mcpguard_premium","1");setTier();$("licenceMsg").textContent="✅ Premium lifetime activated. Thank you!";}
 else $("licenceMsg").textContent="Invalid licence key.";};
