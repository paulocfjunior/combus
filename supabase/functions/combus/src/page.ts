// The owner console page: one static shell (no per-request data) that drives the
// JSON owner API with plain browser JavaScript. Shared by the Edge Function (served
// with a nonce CSP where HTML is allowed) and the Cloudflare Worker front (served
// with a hash CSP, because the platform's default domain rewrites HTML to text).
// Keep this file free of imports so both runtimes can bundle it.

export const CONSOLE_TITLE = "Combus owner console";
export const CONSENT_TITLE = "Approve a connection";

export function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

export interface Page {
  html: string;
  /** Exact text content of the single <script> element (what a CSP hash covers). */
  script: string;
  /** Exact text content of the single <style> element. */
  style: string;
}

/** A single self-contained page; all dynamic text is set with textContent, never innerHTML. */
export function renderPage(title: string, base: string, nonce?: string): Page {
  // JSON in a script element: escape "<" so no value can close the element.
  const script = "const BASE=" + JSON.stringify(base).replace(/</g, "\\u003c") + ";" + JS;
  const style = CSS;
  const n = nonce ? " nonce='" + nonce + "'" : "";
  const html = "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>" +
    "<title>" + esc(title) + "</title><style" + n + ">" + style + "</style></head><body><main><h1>" + esc(title) + "</h1>" +
    "<p id=msg role=status></p><section id=app></section></main><script" + n + ">" + script + "</script></body></html>";
  return { html, script, style };
}

const CSS = "body{font:16px system-ui,sans-serif;margin:0;background:#f6f7f9;color:#111}main{max-width:720px;margin:auto;padding:16px}" +
  "button{font:inherit;padding:10px 14px;margin:4px 4px 4px 0;border-radius:8px;border:1px solid #888;background:#fff}" +
  "input,select{font:inherit;padding:8px;margin:4px 0;width:100%;box-sizing:border-box}section div{background:#fff;border-radius:8px;padding:12px;margin:8px 0}" +
  ".warn{color:#a40000}.mono{font-family:ui-monospace,monospace;word-break:break-all}";

// Plain browser JavaScript (no build step). Uses the WebAuthn JSON helpers where available.
const JS = String.raw`
let CSRF="";
const $=(t,p,txt)=>{const e=document.createElement(t);if(txt!==undefined)e.textContent=txt;if(p)p.appendChild(e);return e};
const app=document.getElementById("app"),msg=document.getElementById("msg");
const say=(t,bad)=>{msg.textContent=t;msg.className=bad?"warn":""};
async function api(path,body){const r=await fetch(BASE+path,{method:body===undefined?"GET":"POST",credentials:"same-origin",
 headers:body===undefined?{}:{"content-type":"application/json","x-combus-csrf":CSRF},body:body===undefined?undefined:JSON.stringify(body)});
 const j=await r.json().catch(()=>({}));if(j.csrf)CSRF=j.csrf;if(!r.ok)throw Object.assign(new Error(j.error||("HTTP "+r.status)),{code:j.error});return j}
const b2u=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const u2b=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"===".slice((s.length+3)%4)),c=>c.charCodeAt(0));
function creationOpts(o){if(PublicKeyCredential.parseCreationOptionsFromJSON)return PublicKeyCredential.parseCreationOptionsFromJSON(o);
 return {...o,challenge:u2b(o.challenge),user:{...o.user,id:u2b(o.user.id)},excludeCredentials:(o.excludeCredentials||[]).map(c=>({...c,id:u2b(c.id)}))}}
function requestOpts(o){if(PublicKeyCredential.parseRequestOptionsFromJSON)return PublicKeyCredential.parseRequestOptionsFromJSON(o);
 return {...o,challenge:u2b(o.challenge),allowCredentials:(o.allowCredentials||[]).map(c=>({...c,id:u2b(c.id)}))}}
function credJSON(c){if(c.toJSON)return c.toJSON();const r=c.response,out={id:c.id,rawId:b2u(c.rawId),type:c.type,clientExtensionResults:c.getClientExtensionResults(),
 authenticatorAttachment:c.authenticatorAttachment,response:{clientDataJSON:b2u(r.clientDataJSON)}};
 if(r.attestationObject){out.response.attestationObject=b2u(r.attestationObject);out.response.transports=r.getTransports?r.getTransports():[]}
 else{out.response.authenticatorData=b2u(r.authenticatorData);out.response.signature=b2u(r.signature);if(r.userHandle)out.response.userHandle=b2u(r.userHandle)}return out}
async function signIn(){const o=await api("/owner/login/options",{});const c=await navigator.credentials.get({publicKey:requestOpts(o.options)});
 await api("/owner/login/verify",{challengeId:o.challengeId,response:credJSON(c)});say("Signed in.")}
async function enroll(bootstrap){const nick=prompt("Name this passkey (for example: phone)")||"";const body=bootstrap?{bootstrap}:{};
 const o=await api("/owner/register/options",body);const c=await navigator.credentials.create({publicKey:creationOpts(o.options)});
 await api("/owner/register/verify",{...body,challengeId:o.challengeId,response:credJSON(c),nickname:nick});say("Passkey saved.")}
async function stepped(fn){try{return await fn()}catch(e){if(e.code==="stepup_required"){await signIn();return await fn()}throw e}}
function signInView(){app.textContent="";const d=$("div",app);$("p",d,"Sign in with your passkey.");$("button",d,"Sign in").onclick=()=>signIn().then(route).catch(e=>say(e.message,1));
 const b=$("div",app);$("p",b,"First time? Paste the one-time bootstrap code.");const i=$("input",b);i.autocomplete="off";
 $("button",b,"Create passkey").onclick=()=>enroll(i.value.trim()).then(route).catch(e=>say(e.message,1))}
async function consentView(id){const j=await api("/owner/consent?request="+encodeURIComponent(id));const r=j.request;app.textContent="";const d=$("div",app);
 $("p",d,"An app wants to act on the bus as one of your agents. Approve only if you started this yourself.");
 $("p",d,"App: "+r.client_name+(r.client_status==="pending"?" (new, unapproved app)":""));$("p",d,"Returns to: "+r.redirect_host).className="mono";
 $("label",d,"Agent name");const a=$("input",d);a.placeholder="for example: phone-assistant";const l=$("datalist",d);l.id="ag";a.setAttribute("list","ag");
 r.agents.forEach(n=>$("option",l).value=n);const boxes=r.scopes.map(s=>{const p=$("p",d);const c=$("input",p);c.type="checkbox";c.checked=true;c.value=s;c.style.width="auto";$("span",p," "+s);return c});
 const go=async decision=>{const out=await stepped(()=>api("/owner/consent",{request:r.id,decision,agent:a.value.trim(),createAgent:!r.agents.includes(a.value.trim()),
  scopes:boxes.filter(b=>b.checked).map(b=>b.value)}));location.assign(out.redirect)};
 $("button",d,"Approve").onclick=()=>go("approve").catch(e=>say(e.message,1));$("button",d,"Deny").onclick=()=>go("deny").catch(e=>say(e.message,1))}
async function adminView(){const s=await api("/owner/state");app.textContent="";
 const sec=(t)=>{const d=$("div",app);$("h2",d,t);return d};
 const ag=sec("Agents");s.agents.forEach(x=>{const p=$("p",ag,x.name+" — "+x.status+(x.status_line?" — "+x.status_line:""));if(x.status==="active")$("button",p,"Revoke").onclick=()=>
  confirm("Revoke "+x.name+" and all its credentials?")&&stepped(()=>api("/owner/admin/agent.revoke",{name:x.name})).then(adminView).catch(e=>say(e.message,1))});
 const cl=sec("Connected apps");s.clients.forEach(x=>{const p=$("p",cl,x.name+" ("+x.status+", "+x.registration+")");$("button",p,"Revoke").onclick=()=>
  stepped(()=>api("/owner/admin/client.revoke",{id:x.id})).then(adminView).catch(e=>say(e.message,1))});
 const ks=sec("Agent keys");s.keys.forEach(x=>{const p=$("p",ks,x.agent+" "+x.display_hint+" "+x.label+" ["+x.scopes.join(" ")+"]");$("button",p,"Revoke").onclick=()=>
  stepped(()=>api("/owner/admin/key.revoke",{id:x.id})).then(adminView).catch(e=>say(e.message,1))});
  if(!s.agentKeys)$("p",ks,"Static agent keys are off. Connect apps with OAuth (recommended), or set COMBUS_AGENT_KEYS_ENABLED=true.");
 else $("button",ks,"New key ("+s.agentKeys.maxDays+" days)").onclick=async()=>{const agent=prompt("Agent name");if(!agent)return;const out=await stepped(()=>api("/owner/admin/key.mint",{agent,scopes:["bus:read","bus:write","tasks:write"],label:"console",days:s.agentKeys.maxDays})).catch(e=>say(e.message,1));
  if(out){const k=$("p",ks,out.key);k.className="mono";say("Copy the key now; it is shown only once.")}};
 const pk=sec("Passkeys");s.passkeys.forEach(x=>$("p",pk,(x.nickname||"passkey")+" — "+x.device_type+(x.backed_up?" (synced)":"")));
 $("button",pk,"Add passkey").onclick=()=>stepped(()=>enroll()).then(adminView).catch(e=>say(e.message,1));
 const au=sec("Recent activity");s.audit.forEach(x=>$("p",au,x.at+" "+x.actor+" "+x.action+" "+(x.target||"")));
 $("button",app,"Sign out").onclick=()=>api("/owner/logout",{}).then(route)}
async function route(){const id=new URLSearchParams(location.search).get("request");
 try{if(id)await consentView(id);else await adminView()}catch(e){if(e.code==="sign_in_required")signInView();else say(e.message,1)}}
if(!window.PublicKeyCredential)say("This browser does not support passkeys.",1);else route();
`;
