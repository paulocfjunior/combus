// Owner console: passkey-only sign-in, OAuth consent, and administration.
// There are no passwords. The first passkey is enrolled with a one-time bootstrap
// code printed by "deno task bootstrap" (needs database access, so whoever can
// run it already controls the deployment). Later passkeys need a signed-in,
// recently re-verified session.
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type { AuthenticationResponseJSON, RegistrationResponseJSON } from "@simplewebauthn/server";
import { json, withHeaders } from "./app.ts";
import { audit } from "./audit.ts";
import type { Config } from "./config.ts";
import { b64url, constantTimeEqual, newToken, randomBytes, type SecretHasher } from "./crypto.ts";
import type { Sql } from "./db.ts";
import { type OAuth, OAuthError } from "./oauth.ts";
import { rateLimit } from "./ratelimit.ts";
import { SCOPES, type Scope } from "./service.ts";
import { BusError } from "./errors.ts";
import type { Webhooks } from "./webhooks.ts";

export const SESSION_COOKIE = "__Host-combus_owner";
export const SESSION_ABSOLUTE_S = 8 * 3600;
export const SESSION_IDLE_S = 30 * 60;
export const STEPUP_WINDOW_S = 5 * 60;
export const BOOTSTRAP_TTL_S = 15 * 60;
const CHALLENGE_TTL_S = 5 * 60;

export interface ConsoleDeps {
  cfg: Config;
  sql: Sql;
  oauth: OAuth;
  hasher: SecretHasher;
  webhooks?: Webhooks;
}

interface Session {
  idHash: Uint8Array;
  csrf: string;
  stepupFresh: boolean;
}

class ConsoleError extends Error {
  constructor(public status: number, public code: string) {
    super(code);
  }
}

/** Create a one-time bootstrap code (shown once, stored hashed). */
export async function createBootstrapCode(sql: Sql, hasher: SecretHasher): Promise<string> {
  const code = newToken("cbbs");
  await sql`insert into combus.owner_bootstrap (code_hash, expires_at)
    values (${await hasher.hash(code)}, now() + make_interval(secs => ${BOOTSTRAP_TTL_S}))`;
  await audit(sql, "operator", "owner.bootstrap_code", null);
  return code;
}

function readCookie(req: Request, name: string): string | null {
  for (const part of (req.headers.get("cookie") ?? "").split(";")) {
    const [k, ...v] = part.trim().split("=");
    if (k === name) return v.join("=");
  }
  return null;
}

function sessionCookie(value: string, maxAge: number): string {
  return SESSION_COOKIE + "=" + value + "; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=" + maxAge;
}

export function createConsole(deps: ConsoleDeps): (req: Request, path: string, ip: string) => Promise<Response | null> {
  const { cfg, sql, oauth, hasher, webhooks } = deps;

  const csrfFor = async (sessionId: string) => b64url((await hasher.hash("csrf:" + sessionId)).slice(0, 24));

  const loadSession = async (req: Request): Promise<Session | null> => {
    const sid = readCookie(req, SESSION_COOKIE);
    if (!sid || !sid.startsWith("cbsn_") || sid.length > 100) return null;
    const idHash = await hasher.hash(sid);
    const [s] = await sql`update combus.owner_sessions set last_seen_at = now()
      where id_hash = ${idHash} and revoked_at is null and expires_at > now()
        and last_seen_at > now() - make_interval(secs => ${SESSION_IDLE_S})
      returning stepup_at > now() - make_interval(secs => ${STEPUP_WINDOW_S}) as fresh`;
    if (!s) return null;
    return { idHash, csrf: await csrfFor(sid), stepupFresh: s.fresh === true };
  };

  const newSession = async (previous: Session | null) => {
    if (previous) await sql`update combus.owner_sessions set revoked_at = now() where id_hash = ${previous.idHash}`;
    const sid = newToken("cbsn");
    await sql`insert into combus.owner_sessions (id_hash, expires_at, stepup_at)
      values (${await hasher.hash(sid)}, now() + make_interval(secs => ${SESSION_ABSOLUTE_S}), now())`;
    return { cookie: sessionCookie(sid, SESSION_ABSOLUTE_S), csrf: await csrfFor(sid) };
  };

  const newChallenge = async (ceremony: "register" | "authenticate", challenge: string) => {
    const [c] = await sql`insert into combus.webauthn_challenges (ceremony, challenge, expires_at)
      values (${ceremony}, ${challenge}, now() + make_interval(secs => ${CHALLENGE_TTL_S})) returning id`;
    return c.id as string;
  };

  /** Single use: the challenge is burned whether or not verification succeeds. */
  const takeChallenge = async (ceremony: string, id: unknown): Promise<string> => {
    if (typeof id !== "string" || !/^[0-9a-f-]{36}$/.test(id)) throw new ConsoleError(400, "bad_challenge");
    const [c] = await sql`update combus.webauthn_challenges set used_at = now()
      where id = ${id} and ceremony = ${ceremony} and used_at is null and expires_at > now() returning challenge`;
    if (!c) throw new ConsoleError(400, "challenge_expired");
    return c.challenge as string;
  };

  const ownerUser = async (create: boolean) => {
    let [o] = await sql`select webauthn_user_id, display_name from combus.owner where id = 1`;
    if (!o && create) {
      [o] = await sql`insert into combus.owner (webauthn_user_id) values (${randomBytes(32)})
        on conflict (id) do update set id = excluded.id returning webauthn_user_id, display_name`;
    }
    return o ? { userId: new Uint8Array(o.webauthn_user_id), name: o.display_name as string } : null;
  };

  const bootstrapValid = async (code: unknown) => {
    if (typeof code !== "string" || !code.startsWith("cbbs_") || code.length > 100) return null;
    const h = await hasher.hash(code);
    const [b] = await sql`select code_hash from combus.owner_bootstrap where code_hash = ${h} and used_at is null and expires_at > now()`;
    return b && constantTimeEqual(new Uint8Array(b.code_hash), h) ? h : null;
  };

  const readJson = async (req: Request): Promise<Record<string, unknown>> => {
    if (!(req.headers.get("content-type") ?? "").startsWith("application/json")) throw new ConsoleError(415, "use_json");
    const text = await req.text();
    if (text.length > 32 * 1024) throw new ConsoleError(413, "too_large");
    try {
      const v = JSON.parse(text);
      if (v && typeof v === "object" && !Array.isArray(v)) return v;
    } catch { /* fall through */ }
    throw new ConsoleError(400, "bad_json");
  };

  const limited = async (key: string, limit: number, windowS: number) => {
    const h = await hasher.hash("rl:console:" + key);
    return !(await rateLimit(sql, b64url(h.slice(0, 12)), limit, windowS));
  };

  const requireSession = async (req: Request, opts: { stepup?: boolean } = {}) => {
    const s = await loadSession(req);
    if (!s) throw new ConsoleError(401, "sign_in_required");
    // Synchronizer token on every state-changing call, on top of SameSite=Strict and the Origin check.
    if (req.method !== "GET") {
      const t = req.headers.get("x-combus-csrf") ?? "";
      if (!constantTimeEqual(new TextEncoder().encode(t), new TextEncoder().encode(s.csrf))) throw new ConsoleError(403, "csrf");
    }
    if (opts.stepup && !s.stepupFresh) throw new ConsoleError(403, "stepup_required");
    return s;
  };

  const page = (title: string) => {
    const nonce = b64url(randomBytes(18));
    return withHeaders(new Response(consoleHtml(title, nonce, cfg), { headers: { "content-type": "text/html; charset=utf-8" } }), {
      "content-security-policy": "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; " +
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    });
  };

  const scopesFrom = (v: unknown): Scope[] => {
    if (!Array.isArray(v)) throw new ConsoleError(400, "bad_scopes");
    const out = v.filter((s): s is Scope => typeof s === "string" && (SCOPES as readonly string[]).includes(s));
    if (!out.length || out.length !== v.length) throw new ConsoleError(400, "bad_scopes");
    return out;
  };

  return async (req, path, ip) => {
    try {
      // ---------------------------------------------------------------- pages
      if (req.method === "GET" && (path === "/console" || path === "/console/consent")) {
        if (!cfg.htmlAllowed) return withHeaders(new Response("The console needs a custom domain or front proxy (see docs/ARCHITECTURE.md).", { status: 501, headers: { "content-type": "text/plain" } }));
        return page(path === "/console" ? "Combus owner console" : "Approve a connection");
      }
      if (!path.startsWith("/owner/")) return null;

      // Every owner API call must come from our own origin (CSRF, cross-site WebAuthn relay).
      if (req.method !== "GET" && req.headers.get("origin") !== cfg.origin) return json({ error: "forbidden_origin" }, 403);
      if (await limited("ip:" + ip, 120, 60)) return json({ error: "slow_down" }, 429);

      // ---------------------------------------------------------------- passkey enrollment
      if (path === "/owner/register/options" && req.method === "POST") {
        const body = await readJson(req);
        if (body.bootstrap !== undefined) {
          if (await limited("bootstrap:" + ip, 10, 3600)) return json({ error: "slow_down" }, 429);
          if (!(await bootstrapValid(body.bootstrap))) {
            await audit(sql, "anonymous", "owner.bootstrap_rejected", null);
            throw new ConsoleError(403, "invalid_bootstrap_code");
          }
        } else {
          await requireSession(req, { stepup: true });
        }
        const user = (await ownerUser(true))!;
        const existing = await sql`select id, transports from combus.owner_credentials`;
        const options = await generateRegistrationOptions({
          rpName: "Combus", rpID: cfg.rpId, userName: user.name, userID: user.userId, attestationType: "none",
          excludeCredentials: existing.map((c) => ({ id: c.id as string, transports: c.transports as string[] })),
          authenticatorSelection: { residentKey: "required", userVerification: "required" },
          supportedAlgorithmIDs: [-8, -7, -257],
        });
        return json({ challengeId: await newChallenge("register", options.challenge), options });
      }
      if (path === "/owner/register/verify" && req.method === "POST") {
        const body = await readJson(req);
        let session: Session | null = null;
        let bootstrapHash: Uint8Array | null = null;
        if (body.bootstrap !== undefined) {
          bootstrapHash = await bootstrapValid(body.bootstrap);
          if (!bootstrapHash) throw new ConsoleError(403, "invalid_bootstrap_code");
        } else {
          session = await requireSession(req, { stepup: true });
        }
        const expectedChallenge = await takeChallenge("register", body.challengeId);
        const v = await verifyRegistrationResponse({
          response: body.response as RegistrationResponseJSON, expectedChallenge, expectedOrigin: cfg.origin,
          expectedRPID: cfg.rpId, requireUserVerification: true,
        }).catch(() => ({ verified: false as const }));
        if (!v.verified) throw new ConsoleError(400, "registration_failed");
        const info = v.registrationInfo;
        const nickname = typeof body.nickname === "string" ? body.nickname.slice(0, 60) : "";
        await sql.begin(async (tx) => {
          if (bootstrapHash) {
            const used = await tx`update combus.owner_bootstrap set used_at = now() where code_hash = ${bootstrapHash} and used_at is null returning 1`;
            if (!used.length) throw new ConsoleError(403, "invalid_bootstrap_code");
          }
          await tx`insert into combus.owner_credentials (id, public_key, counter, transports, device_type, backed_up, nickname)
            values (${info.credential.id}, ${info.credential.publicKey}, ${info.credential.counter}, ${info.credential.transports ?? []},
                    ${info.credentialDeviceType}, ${info.credentialBackedUp}, ${nickname})`;
          await audit(tx, "owner", "owner.passkey_added", info.credential.id.slice(0, 12), { via: bootstrapHash ? "bootstrap" : "session" });
        });
        if (session) return json({ ok: true, csrf: session.csrf });
        const s = await newSession(null);
        return json({ ok: true, csrf: s.csrf }, 200, { "set-cookie": s.cookie });
      }

      // ---------------------------------------------------------------- sign-in and step-up
      if (path === "/owner/login/options" && req.method === "POST") {
        if (await limited("login:" + ip, 30, 600)) return json({ error: "slow_down" }, 429);
        const options = await generateAuthenticationOptions({ rpID: cfg.rpId, userVerification: "required", allowCredentials: [] });
        return json({ challengeId: await newChallenge("authenticate", options.challenge), options });
      }
      if (path === "/owner/login/verify" && req.method === "POST") {
        const body = await readJson(req);
        const expectedChallenge = await takeChallenge("authenticate", body.challengeId);
        const response = body.response as AuthenticationResponseJSON;
        const credId = typeof response?.id === "string" ? response.id : "";
        const [cred] = await sql`select id, public_key, counter, transports from combus.owner_credentials where id = ${credId}`;
        if (!cred) {
          await audit(sql, "anonymous", "owner.login_failed", null, { reason: "unknown_credential" });
          throw new ConsoleError(401, "login_failed");
        }
        const v = await verifyAuthenticationResponse({
          response, expectedChallenge, expectedOrigin: cfg.origin, expectedRPID: cfg.rpId, requireUserVerification: true,
          credential: { id: cred.id, publicKey: new Uint8Array(cred.public_key), counter: Number(cred.counter), transports: cred.transports },
        }).catch(() => null);
        if (!v?.verified) {
          await audit(sql, "anonymous", "owner.login_failed", String(cred.id).slice(0, 12), { reason: "bad_assertion" });
          throw new ConsoleError(401, "login_failed");
        }
        // Signature counters must increase when the authenticator uses them (clone detection).
        const updated = await sql`update combus.owner_credentials set counter = ${v.authenticationInfo.newCounter}, last_used_at = now()
          where id = ${cred.id} and (counter = 0 or counter < ${v.authenticationInfo.newCounter}) returning 1`;
        if (!updated.length) {
          await audit(sql, "anonymous", "owner.login_failed", String(cred.id).slice(0, 12), { reason: "counter_regression" });
          throw new ConsoleError(401, "login_failed");
        }
        const s = await newSession(await loadSession(req));
        await audit(sql, "owner", "owner.login", String(cred.id).slice(0, 12));
        return json({ ok: true, csrf: s.csrf }, 200, { "set-cookie": s.cookie });
      }
      if (path === "/owner/logout" && req.method === "POST") {
        const s = await requireSession(req);
        await sql`update combus.owner_sessions set revoked_at = now() where id_hash = ${s.idHash}`;
        return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
      }

      // ---------------------------------------------------------------- consent
      if (path === "/owner/consent" && req.method === "GET") {
        const s = await requireSession(req);
        const r = await oauth.describeRequest(new URL(req.url).searchParams.get("request") ?? "");
        if (!r) throw new ConsoleError(404, "request_not_found");
        return json({ request: r, csrf: s.csrf, stepupFresh: s.stepupFresh });
      }
      if (path === "/owner/consent" && req.method === "POST") {
        await requireSession(req, { stepup: true });
        const body = await readJson(req);
        const requestId = String(body.request ?? "");
        if (body.decision === "deny") return json(await oauth.deny(requestId));
        if (body.decision !== "approve") throw new ConsoleError(400, "bad_decision");
        return json(await oauth.approve(requestId, { agent: String(body.agent ?? ""), createAgent: body.createAgent === true, scopes: scopesFrom(body.scopes) }));
      }

      // ---------------------------------------------------------------- administration
      if (path === "/owner/state" && req.method === "GET") {
        const s = await requireSession(req);
        const [agents, clients, keys, hooks, passkeys, recent] = await Promise.all([
          sql`select name, status, status_line, last_seen_at, created_at from combus.agents order by name`,
          sql`select id, name, registration, status, created_at, approved_at from combus.oauth_clients where status <> 'revoked' order by created_at desc limit 200`,
          sql`select k.id, a.name as agent, k.display_hint, k.label, k.scopes, k.expires_at, k.last_used_at from combus.agent_keys k
              join combus.agents a on a.id = k.agent_id where k.revoked_at is null and k.expires_at > now() order by k.created_at desc`,
          sql`select w.id, a.name as agent, w.url, w.events, w.active, w.failure_count from combus.webhooks w join combus.agents a on a.id = w.agent_id`,
          sql`select left(id, 12) as id, nickname, device_type, backed_up, created_at, last_used_at from combus.owner_credentials order by created_at`,
          sql`select at, actor, action, target from combus.audit_events order by id desc limit 50`,
        ]);
        return json({ csrf: s.csrf, stepupFresh: s.stepupFresh, agents, clients, keys, webhooks: hooks, passkeys, audit: recent });
      }
      if (req.method === "POST" && path.startsWith("/owner/admin/")) {
        await requireSession(req, { stepup: true });
        const body = await readJson(req);
        const action = path.slice("/owner/admin/".length);
        if (action === "agent.create") {
          const name = String(body.name ?? "");
          if (!/^[a-z0-9][a-z0-9_-]{1,31}$/.test(name)) throw new ConsoleError(400, "bad_name");
          const rows = await sql`insert into combus.agents (name) values (${name}) on conflict (name) do nothing returning id`;
          if (!rows.length) throw new ConsoleError(409, "exists");
          await audit(sql, "owner", "agent.create", name);
          return json({ ok: true });
        }
        const uuid = (v: unknown) => {
          if (typeof v !== "string" || !/^[0-9a-f-]{36}$/.test(v)) throw new ConsoleError(400, "bad_id");
          return v;
        };
        if (action === "agent.revoke") {
          await oauth.revokeAgent(String(body.name ?? ""));
          return json({ ok: true });
        }
        if (action === "client.revoke") {
          if (typeof body.id !== "string" || body.id.length > 100) throw new ConsoleError(400, "bad_id");
          await oauth.revokeClient(body.id);
          return json({ ok: true });
        }
        if (action === "key.mint") {
          const days = Number(body.days ?? 30);
          if (!Number.isInteger(days) || days < 1 || days > 365) throw new ConsoleError(400, "bad_days");
          return json(await oauth.mintAgentKey(String(body.agent ?? ""), scopesFrom(body.scopes), String(body.label ?? "").slice(0, 60), days));
        }
        if (action === "key.revoke") {
          await oauth.revokeAgentKey(uuid(body.id));
          return json({ ok: true });
        }
        if (action === "webhook.create" && webhooks) {
          const events = Array.isArray(body.events) ? body.events.map(String) : undefined;
          return json(await webhooks.create(String(body.agent ?? ""), String(body.url ?? ""), events));
        }
        if (action === "webhook.delete" && webhooks) {
          await webhooks.remove(uuid(body.id));
          return json({ ok: true });
        }
        throw new ConsoleError(404, "unknown_action");
      }
      return json({ error: "not_found" }, 404);
    } catch (e) {
      if (e instanceof ConsoleError) return json({ error: e.code }, e.status);
      if (e instanceof OAuthError) return json({ error: e.error, error_description: e.description }, e.status);
      if (e instanceof BusError) return json({ error: e.code, error_description: e.message }, e.code === "not_found" ? 404 : 400);
      throw e;
    }
  };
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

/** A single self-contained page; all dynamic text is set with textContent, never innerHTML. */
function consoleHtml(title: string, nonce: string, cfg: Config): string {
  const base = JSON.stringify(cfg.publicUrl);
  return "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>" +
    "<title>" + esc(title) + "</title><style nonce='" + nonce + "'>" + CSS + "</style></head><body><main><h1>" + esc(title) + "</h1>" +
    "<p id=msg role=status></p><section id=app></section></main><script nonce='" + nonce + "'>const BASE=" + base + ";" + JS + "<\/script></body></html>";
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
 $("button",ks,"New key").onclick=async()=>{const agent=prompt("Agent name");if(!agent)return;const out=await stepped(()=>api("/owner/admin/key.mint",{agent,scopes:["bus:read","bus:write","tasks:write"],label:"console",days:30})).catch(e=>say(e.message,1));
  if(out){const k=$("p",ks,out.key);k.className="mono";say("Copy the key now; it is shown only once.")}};
 const pk=sec("Passkeys");s.passkeys.forEach(x=>$("p",pk,(x.nickname||"passkey")+" — "+x.device_type+(x.backed_up?" (synced)":"")));
 $("button",pk,"Add passkey").onclick=()=>stepped(()=>enroll()).then(adminView).catch(e=>say(e.message,1));
 const au=sec("Recent activity");s.audit.forEach(x=>$("p",au,x.at+" "+x.actor+" "+x.action+" "+(x.target||"")));
 $("button",app,"Sign out").onclick=()=>api("/owner/logout",{}).then(route)}
async function route(){const id=new URLSearchParams(location.search).get("request");
 try{if(id)await consentView(id);else await adminView()}catch(e){if(e.code==="sign_in_required")signInView();else say(e.message,1)}}
if(!window.PublicKeyCredential)say("This browser does not support passkeys.",1);else route();
`;
