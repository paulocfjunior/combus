import { assert, assertEquals } from "@std/assert";
import { createHandler } from "../src/app.ts";
import { createBootstrapCode, createConsole } from "../src/console.ts";
import { b64url, fromB64url, randomBytes, sha256 } from "../src/crypto.ts";
import { Webhooks } from "../src/webhooks.ts";
import { freshDb, type TestDb } from "./helpers.ts";

// ------------------------------------------------------------------ a minimal software authenticator (ES256, "none" attestation)
function cbor(v: unknown): Uint8Array {
  const head = (major: number, n: number): number[] => {
    if (n < 24) return [(major << 5) | n];
    if (n < 256) return [(major << 5) | 24, n];
    if (n < 65536) return [(major << 5) | 25, n >> 8, n & 255];
    return [(major << 5) | 26, (n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255];
  };
  const parts: number[] = [];
  const enc = (x: unknown) => {
    if (typeof x === "number") parts.push(...(x >= 0 ? head(0, x) : head(1, -1 - x)));
    else if (typeof x === "string") { const s = new TextEncoder().encode(x); parts.push(...head(3, s.length), ...s); }
    else if (x instanceof Uint8Array) parts.push(...head(2, x.length), ...x);
    else if (x instanceof Map) { parts.push(...head(5, x.size)); for (const [k, val] of x) { enc(k); enc(val); } }
    else throw new Error("cbor: unsupported");
  };
  enc(v);
  return new Uint8Array(parts);
}
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
const u32 = (n: number) => new Uint8Array([(n >>> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255]);
function derInt(b: Uint8Array) { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; let x = b.slice(i); if (x[0] & 0x80) x = cat(new Uint8Array([0]), x); return cat(new Uint8Array([2, x.length]), x); }
function p1363ToDer(sig: Uint8Array) { const r = derInt(sig.slice(0, 32)), s = derInt(sig.slice(32)); return cat(new Uint8Array([0x30, r.length + s.length]), r, s); }

class SoftAuthenticator {
  credId = randomBytes(16);
  counter = 0;
  private constructor(private keys: CryptoKeyPair, public rpId: string, public origin: string) {}
  static async create(rpId: string, origin: string) {
    const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
    return new SoftAuthenticator(k, rpId, origin);
  }
  private clientData(type: string, challenge: string, origin = this.origin) {
    return new TextEncoder().encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }
  async register(options: { challenge: string }, origin?: string) {
    const jwk = await crypto.subtle.exportKey("jwk", this.keys.publicKey);
    const cose = cbor(new Map<number, unknown>([[1, 2], [3, -7], [-1, 1], [-2, fromB64url(jwk.x!)], [-3, fromB64url(jwk.y!)]]));
    const authData = cat(await sha256(this.rpId), new Uint8Array([0x45]), u32(this.counter), new Uint8Array(16),
      new Uint8Array([0, this.credId.length]), this.credId, cose);
    const att = cbor(new Map<string, unknown>([["fmt", "none"], ["attStmt", new Map()], ["authData", authData]]));
    return { id: b64url(this.credId), rawId: b64url(this.credId), type: "public-key", clientExtensionResults: {},
      response: { clientDataJSON: b64url(this.clientData("webauthn.create", options.challenge, origin)), attestationObject: b64url(att), transports: ["internal"] } };
  }
  async assert(options: { challenge: string }, opts: { origin?: string; counter?: number } = {}) {
    this.counter = opts.counter ?? this.counter + 1;
    const authData = cat(await sha256(this.rpId), new Uint8Array([0x05]), u32(this.counter));
    const cd = this.clientData("webauthn.get", options.challenge, opts.origin);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.keys.privateKey, cat(authData, await sha256(cd))));
    return { id: b64url(this.credId), rawId: b64url(this.credId), type: "public-key", clientExtensionResults: {},
      response: { clientDataJSON: b64url(cd), authenticatorData: b64url(authData), signature: b64url(p1363ToDer(sig)) } };
  }
}

// ------------------------------------------------------------------ an HTTP client that keeps the session cookie
const BASE = "https://bus.example.test/functions/v1/combus";
const ORIGIN = "https://bus.example.test";

class Browser {
  cookie = "";
  csrf = "";
  constructor(private h: (r: Request) => Promise<Response>) {}
  async call(path: string, body?: unknown, extra: Record<string, string> = {}) {
    const headers: Record<string, string> = { origin: ORIGIN, ...extra };
    if (this.cookie) headers.cookie = this.cookie;
    if (body !== undefined) { headers["content-type"] = "application/json"; if (this.csrf && !("x-combus-csrf" in extra)) headers["x-combus-csrf"] = this.csrf; }
    const res = await this.h(new Request(BASE + path, { method: body === undefined ? "GET" : "POST", headers, body: body === undefined ? undefined : JSON.stringify(body) }));
    const sc = res.headers.get("set-cookie");
    if (sc) {
      assert(sc.startsWith("__Host-combus_owner=") && sc.includes("Secure") && sc.includes("HttpOnly") && sc.includes("SameSite=Strict") && sc.includes("Path=/"));
      this.cookie = sc.split(";")[0];
    }
    const j = await res.json().catch(() => ({}));
    if (j.csrf) this.csrf = j.csrf;
    return { status: res.status, body: j };
  }
}

function setup(db: TestDb) {
  const webhooks = new Webhooks(db.app, db.cipher, { resolve: () => Promise.resolve(["93.184.216.34"]), transport: () => Promise.resolve({ status: 204 }) });
  const consoleRoutes = createConsole({ cfg: db.cfg, sql: db.app, oauth: db.oauth, hasher: db.hasher, webhooks });
  return createHandler({ cfg: db.cfg, sql: db.app, bus: db.bus, oauth: db.oauth, hasher: db.hasher, console: consoleRoutes });
}

async function enrollOwner(db: TestDb, h: (r: Request) => Promise<Response>) {
  const auth = await SoftAuthenticator.create("bus.example.test", ORIGIN);
  const browser = new Browser(h);
  const code = await createBootstrapCode(db.app, db.hasher);
  const opts = await browser.call("/owner/register/options", { bootstrap: code });
  assertEquals(opts.status, 200);
  assertEquals(opts.body.options.rp.id, "bus.example.test");
  assertEquals(opts.body.options.authenticatorSelection.userVerification, "required");
  const reg = await browser.call("/owner/register/verify", { bootstrap: code, challengeId: opts.body.challengeId, response: await auth.register(opts.body.options), nickname: "phone" });
  assertEquals(reg.status, 200);
  return { auth, browser, code };
}

async function login(h: (r: Request) => Promise<Response>, auth: SoftAuthenticator, b = new Browser(h)) {
  const o = await b.call("/owner/login/options", {});
  const v = await b.call("/owner/login/verify", { challengeId: o.body.challengeId, response: await auth.assert(o.body.options) });
  return { b, v, o };
}

Deno.test("console: bootstrap code enrolls the first passkey exactly once", async () => {
  const db = await freshDb("con_boot");
  try {
    const h = setup(db);
    const anon = new Browser(h);
    assertEquals((await anon.call("/owner/register/options", {})).status, 401);
    assertEquals((await anon.call("/owner/register/options", { bootstrap: "cbbs_wrong" })).status, 403);
    const { browser, code } = await enrollOwner(db, h);
    assertEquals((await browser.call("/owner/state")).status, 200);
    // the code is spent
    const again = new Browser(h);
    assertEquals((await again.call("/owner/register/options", { bootstrap: code })).status, 403);
    // expired codes are refused
    const old = await createBootstrapCode(db.app, db.hasher);
    await db.admin.unsafe("update combus.owner_bootstrap set expires_at = now() - interval '1 second' where used_at is null");
    assertEquals((await again.call("/owner/register/options", { bootstrap: old })).status, 403);
    const [{ n }] = await db.admin.unsafe("select count(*)::int as n from combus.owner_credentials");
    assertEquals(n, 1);
    // nothing secret is stored in clear
    const [row] = await db.admin.unsafe("select encode(code_hash, 'hex') as h from combus.owner_bootstrap limit 1");
    assert(!String(row.h).includes("cbbs"));
  } finally {
    await db.close();
  }
});

Deno.test("console: passkey sign-in checks challenge, origin and counter", async () => {
  const db = await freshDb("con_login");
  try {
    const h = setup(db);
    const { auth } = await enrollOwner(db, h);
    const { v, b } = await login(h, auth);
    assertEquals(v.status, 200);
    assertEquals((await b.call("/owner/state")).status, 200);
    // replaying the same challenge fails (single use)
    const o = await b.call("/owner/login/options", {});
    const resp = await auth.assert(o.body.options);
    assertEquals((await b.call("/owner/login/verify", { challengeId: o.body.challengeId, response: resp })).status, 200);
    assertEquals((await b.call("/owner/login/verify", { challengeId: o.body.challengeId, response: resp })).status, 400);
    // phishing origin in client data
    const o2 = await b.call("/owner/login/options", {});
    assertEquals((await b.call("/owner/login/verify", { challengeId: o2.body.challengeId, response: await auth.assert(o2.body.options, { origin: "https://evil.example.test" }) })).status, 401);
    // cloned authenticator: counter goes backwards
    const o3 = await b.call("/owner/login/options", {});
    assertEquals((await b.call("/owner/login/verify", { challengeId: o3.body.challengeId, response: await auth.assert(o3.body.options, { counter: 1 }) })).status, 401);
    // a different authenticator is unknown
    const stranger = await SoftAuthenticator.create("bus.example.test", ORIGIN);
    const o4 = await b.call("/owner/login/options", {});
    assertEquals((await b.call("/owner/login/verify", { challengeId: o4.body.challengeId, response: await stranger.assert(o4.body.options) })).status, 401);
    const [{ n }] = await db.admin.unsafe("select count(*)::int as n from combus.audit_events where action = 'owner.login_failed'");
    assertEquals(n, 3);
  } finally {
    await db.close();
  }
});

Deno.test("console: sessions enforce origin, CSRF token, step-up and idle timeout", async () => {
  const db = await freshDb("con_sess", { COMBUS_AGENT_KEYS_ENABLED: "true" });
  try {
    const h = setup(db);
    const { auth } = await enrollOwner(db, h);
    const { b } = await login(h, auth);
    assertEquals((await b.call("/owner/admin/agent.create", { name: "helper" }, { origin: "https://evil.example.test" })).status, 403);
    const noCsrf = await b.call("/owner/admin/agent.create", { name: "helper" }, { "x-combus-csrf": "" });
    assertEquals([noCsrf.status, noCsrf.body.error], [403, "csrf"]);
    assertEquals((await b.call("/owner/admin/agent.create", { name: "helper" })).status, 200);
    // sensitive actions need a passkey check within the last five minutes
    await db.admin.unsafe("update combus.owner_sessions set stepup_at = now() - interval '6 minutes'");
    const stale = await b.call("/owner/admin/key.mint", { agent: "helper", scopes: ["bus:read"], label: "x", days: 7 });
    assertEquals([stale.status, stale.body.error], [403, "stepup_required"]);
    const before = b.cookie;
    await login(h, auth, b); // step-up rotates the session
    const oldTab = new Browser(h);
    oldTab.cookie = before;
    assertEquals((await oldTab.call("/owner/state")).status, 401);
    const minted = await b.call("/owner/admin/key.mint", { agent: "helper", scopes: ["bus:read"], label: "x", days: 7 });
    assertEquals(minted.status, 200);
    assert(String(minted.body.key).startsWith("cbak_"));
    assertEquals((await b.call("/owner/admin/key.mint", { agent: "helper", scopes: ["root"], days: 7 })).status, 400);
    const [{ n }] = await db.admin.unsafe("select count(*)::int as n from combus.owner_sessions where revoked_at is null");
    assertEquals(n, 2); // the enrollment session plus the rotated sign-in session
    await db.admin.unsafe("update combus.owner_sessions set last_seen_at = now() - interval '31 minutes'");
    assertEquals((await b.call("/owner/state")).status, 401);
    // logout revokes
    const { b: b2 } = await login(h, auth);
    assertEquals((await b2.call("/owner/logout", {})).status, 200);
    assertEquals((await b2.call("/owner/state")).status, 401);
  } finally {
    await db.close();
  }
});

Deno.test("console: owner consent over HTTP connects a new client end to end", async () => {
  const db = await freshDb("con_consent");
  try {
    const h = setup(db);
    const { auth } = await enrollOwner(db, h);
    const { b } = await login(h, auth);
    const REDIRECT = "https://client.example.test/cb";
    const reg = await (await h(new Request(BASE + "/oauth/register", { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ client_name: "Phone app", redirect_uris: [REDIRECT] }) }))).json();
    const verifier = b64url(randomBytes(32));
    const q = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: REDIRECT, state: "xyz",
      code_challenge: b64url(await sha256(verifier)), code_challenge_method: "S256", resource: BASE + "/mcp" });
    const az = await h(new Request(BASE + "/oauth/authorize?" + q));
    const requestId = new URL(az.headers.get("location")!).searchParams.get("request")!;
    // the anonymous visitor cannot see or approve it
    assertEquals((await new Browser(h).call("/owner/consent?request=" + requestId)).status, 401);
    const view = await b.call("/owner/consent?request=" + requestId);
    assertEquals([view.body.request.client_name, view.body.request.client_status, view.body.request.redirect_host], ["Phone app", "pending", "client.example.test"]);
    const ok = await b.call("/owner/consent", { request: requestId, decision: "approve", agent: "phone", createAgent: true, scopes: ["bus:read", "bus:write"] });
    assertEquals(ok.status, 200);
    const back = new URL(ok.body.redirect);
    assertEquals([back.origin + back.pathname, back.searchParams.get("state"), back.searchParams.get("iss")], [REDIRECT, "xyz", BASE]);
    const tok = await (await h(new Request(BASE + "/oauth/token", { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ grant_type: "authorization_code", code: back.searchParams.get("code")!, code_verifier: verifier, redirect_uri: REDIRECT, client_id: reg.client_id }) }))).json();
    assertEquals(tok.scope, "bus:read bus:write");
    const who = await db.oauth.authenticate(tok.access_token);
    assertEquals(who?.actor.kind === "agent" && who.actor.name, "phone");
    // approving twice is impossible
    assertEquals((await b.call("/owner/consent", { request: requestId, decision: "approve", agent: "phone", scopes: ["bus:read"] })).status, 400);
  } finally {
    await db.close();
  }
});

Deno.test("console: HTML page carries a nonce CSP, and is refused on the default platform domain", async () => {
  const db = await freshDb("con_html");
  try {
    const h = setup(db);
    const res = await h(new Request(BASE + "/console"));
    assertEquals(res.status, 200);
    const csp = res.headers.get("content-security-policy")!;
    const nonce = /'nonce-([^']+)'/.exec(csp)![1];
    const html = await res.text();
    assert(html.includes("nonce='" + nonce + "'") && !csp.includes("unsafe-inline"));
    assertEquals(res.headers.get("x-frame-options"), "DENY");
  } finally {
    await db.close();
  }
  const db2 = await freshDb("con_html2", { COMBUS_PUBLIC_URL: "https://abcdefgh.supabase.co/functions/v1/combus" });
  try {
    const h = setup(db2);
    assertEquals((await h(new Request("https://abcdefgh.supabase.co/functions/v1/combus/console"))).status, 501);
  } finally {
    await db2.close();
  }
});

Deno.test("console: owner registers and deletes webhooks with step-up", async () => {
  const db = await freshDb("con_hooks");
  try {
    const h = setup(db);
    const { auth } = await enrollOwner(db, h);
    const { b } = await login(h, auth);
    assertEquals((await b.call("/owner/admin/agent.create", { name: "helper" })).status, 200);
    assertEquals((await b.call("/owner/admin/webhook.create", { agent: "helper", url: "https://10.0.0.1/x" })).status, 400);
    const made = await b.call("/owner/admin/webhook.create", { agent: "helper", url: "https://hooks.example.com/wake" });
    assertEquals(made.status, 200);
    assert(String(made.body.secret).startsWith("whsec_"));
    const state = await b.call("/owner/state");
    assertEquals(state.body.webhooks.length, 1);
    assert(!JSON.stringify(state.body).includes(made.body.secret)); // never shown again
    assertEquals((await b.call("/owner/admin/webhook.delete", { id: made.body.id })).status, 200);
    assertEquals((await b.call("/owner/admin/webhook.delete", { id: made.body.id })).status, 404);
  } finally {
    await db.close();
  }
});
