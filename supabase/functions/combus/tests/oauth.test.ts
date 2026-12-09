import { assert, assertEquals, assertRejects } from "@std/assert";
import { b64url, randomBytes, sha256 } from "../src/crypto.ts";
import { OAuth, OAuthError } from "../src/oauth.ts";
import { freshDb, type TestDb } from "./helpers.ts";

const REDIRECT = "https://client.example.test/callback";

async function pkce() {
  const verifier = b64url(randomBytes(32));
  return { verifier, challenge: b64url(await sha256(verifier)) };
}

async function err(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof OAuthError) return e.error;
    throw e;
  }
  return "ok";
}

async function authorize(db: TestDb, clientId: string, challenge: string, extra: Record<string, string> = {}) {
  const q = new URLSearchParams({
    response_type: "code", client_id: clientId, redirect_uri: REDIRECT, code_challenge: challenge,
    code_challenge_method: "S256", state: "xyz", resource: db.cfg.mcpResource, scope: "bus:read bus:write", ...extra,
  });
  return await db.oauth.startAuthorization(q);
}

async function fullFlow(db: TestDb, agent = "helper") {
  const reg = await db.oauth.registerClient({ client_name: "Test App", redirect_uris: [REDIRECT] }, null);
  const { verifier, challenge } = await pkce();
  const start = await authorize(db, reg.client_id, challenge);
  assert("requestId" in start);
  const { redirect } = await db.oauth.approve(start.requestId, { agent, createAgent: true, scopes: ["bus:read", "bus:write"] });
  const u = new URL(redirect);
  assertEquals(u.searchParams.get("state"), "xyz");
  assertEquals(u.searchParams.get("iss"), db.cfg.issuer);
  const code = u.searchParams.get("code")!;
  return { reg, verifier, code };
}

Deno.test("oauth: full authorization code + PKCE flow yields an audience-bound actor", async () => {
  const db = await freshDb("oauth_flow");
  try {
    const { reg, verifier, code } = await fullFlow(db);
    const tok = await db.oauth.exchangeCode({ client_id: reg.client_id }, { code, code_verifier: verifier, redirect_uri: REDIRECT, resource: db.cfg.mcpResource });
    assert(tok.access_token.startsWith("cbat_") && tok.refresh_token.startsWith("cbrt_"));
    assertEquals(tok.expires_in, 900);
    assertEquals(tok.scope, "bus:read bus:write");
    const who = await db.oauth.authenticate(tok.access_token);
    assert(who && who.actor.kind === "agent");
    assertEquals(who.actor.kind === "agent" && who.actor.name, "helper");
    // nothing secret is stored in plaintext
    const rows = await db.admin.unsafe("select token_hash from combus.oauth_tokens");
    for (const r of rows) assert(!new TextDecoder().decode(r.token_hash).includes("cbat_"));
    const auditText = JSON.stringify(await db.admin.unsafe("select * from combus.audit_events"));
    assert(!auditText.includes(tok.access_token) && !auditText.includes(code));
    // tokens bound to another resource are refused by this resource server
    await db.admin.unsafe("update combus.oauth_grants set resource = 'https://evil.example.test/mcp'");
    assertEquals(await db.oauth.authenticate(tok.access_token), null);
  } finally {
    await db.close();
  }
});

Deno.test("oauth: PKCE, redirect, resource and code replay are enforced", async () => {
  const db = await freshDb("oauth_checks");
  try {
    const { reg, verifier, code } = await fullFlow(db);
    assertEquals(await err(db.oauth.exchangeCode({ client_id: reg.client_id }, { code, code_verifier: b64url(randomBytes(32)), redirect_uri: REDIRECT })), "invalid_grant");
    // the code is now spent; replaying it revokes the grant
    assertEquals(await err(db.oauth.exchangeCode({ client_id: reg.client_id }, { code, code_verifier: verifier, redirect_uri: REDIRECT })), "invalid_grant");
    const [g] = await db.admin.unsafe("select revoked_reason from combus.oauth_grants");
    assertEquals(g.revoked_reason, "authorization code replay");

    const second = await fullFlow(db, "helper2");
    assertEquals(await err(db.oauth.exchangeCode({ client_id: second.reg.client_id }, { code: second.code, code_verifier: second.verifier, redirect_uri: REDIRECT + "x" })), "invalid_grant");

    // authorize-time validation
    const { challenge } = await pkce();
    const bad = await authorize(db, reg.client_id, challenge, { resource: "https://elsewhere.example.test/mcp" });
    assert("redirect" in bad && new URL(bad.redirect).searchParams.get("error") === "invalid_target");
    const plain = await authorize(db, reg.client_id, challenge, { code_challenge_method: "plain" });
    assert("redirect" in plain && new URL(plain.redirect).searchParams.get("error") === "invalid_request");
    await assertRejects(() => authorize(db, reg.client_id, challenge, { redirect_uri: "https://attacker.example.test/cb" }), OAuthError);
    const scope = await authorize(db, reg.client_id, challenge, { scope: "bus:read admin:all" });
    assert("redirect" in scope && new URL(scope.redirect).searchParams.get("error") === "invalid_scope");
  } finally {
    await db.close();
  }
});

Deno.test("oauth: refresh tokens rotate and reuse revokes the whole grant", async () => {
  const db = await freshDb("oauth_refresh");
  try {
    const { reg, verifier, code } = await fullFlow(db);
    const t1 = await db.oauth.exchangeCode({ client_id: reg.client_id }, { code, code_verifier: verifier, redirect_uri: REDIRECT });
    const t2 = await db.oauth.refresh({ client_id: reg.client_id }, { refresh_token: t1.refresh_token });
    assert(t2.refresh_token !== t1.refresh_token);
    assert(await db.oauth.authenticate(t2.access_token));
    assertEquals(await err(db.oauth.refresh({ client_id: reg.client_id }, { refresh_token: t1.refresh_token })), "invalid_grant");
    // the stolen-token scenario: everything from that grant is dead now
    assertEquals(await db.oauth.authenticate(t2.access_token), null);
    assertEquals(await err(db.oauth.refresh({ client_id: reg.client_id }, { refresh_token: t2.refresh_token })), "invalid_grant");
    const [a] = await db.admin.unsafe("select count(*)::int as n from combus.audit_events where action = 'grant.revoke'");
    assertEquals(a.n, 1);
  } finally {
    await db.close();
  }
});

Deno.test("oauth: scope widening, other clients' tokens and revocation", async () => {
  const db = await freshDb("oauth_misc");
  try {
    const { reg, verifier, code } = await fullFlow(db);
    const t1 = await db.oauth.exchangeCode({ client_id: reg.client_id }, { code, code_verifier: verifier, redirect_uri: REDIRECT });
    assertEquals(await err(db.oauth.refresh({ client_id: reg.client_id }, { refresh_token: t1.refresh_token, scope: "spaces:manage" })), "invalid_scope");
    const other = await fullFlow(db, "other");
    // client B presenting client A's refresh token fails (and does not rotate A's token)
    assertEquals(await err(db.oauth.refresh({ client_id: other.reg.client_id }, { refresh_token: t1.refresh_token })), "invalid_grant");
    await db.oauth.revokeAgent("helper");
    assertEquals(await db.oauth.authenticate(t1.access_token), null);
  } finally {
    await db.close();
  }
});

Deno.test("dcr: clients start pending, are capped, and confidential secrets are checked", async () => {
  const db = await freshDb("oauth_dcr", { COMBUS_MAX_PENDING_CLIENTS: "2" });
  try {
    assertEquals(await err(db.oauth.registerClient({ client_name: "x", redirect_uris: ["http://evil.example.test/cb"] }, null)), "invalid_redirect_uri");
    assertEquals(await err(db.oauth.registerClient({ client_name: "x", redirect_uris: [REDIRECT], grant_types: ["client_credentials"] }, null)), "invalid_client_metadata");
    const c1 = await db.oauth.registerClient({ client_name: "One", redirect_uris: ["http://127.0.0.1:3333/cb"], token_endpoint_auth_method: "client_secret_basic" }, null);
    await db.oauth.registerClient({ client_name: "Two", redirect_uris: [REDIRECT] }, null);
    assertEquals(await err(db.oauth.registerClient({ client_name: "Three", redirect_uris: [REDIRECT] }, null)), "temporarily_unavailable");
    // a pending client cannot use the token endpoint
    assertEquals(await err(db.oauth.refresh({ client_id: c1.client_id, client_secret: c1.client_secret }, { refresh_token: "cbrt_x" })), "unauthorized_client");
    assertEquals(await err(db.oauth.refresh({ client_id: c1.client_id, client_secret: "wrong" }, { refresh_token: "cbrt_x" })), "invalid_client");
    const off = await freshDb("oauth_dcr_off", { COMBUS_DCR_ENABLED: "false" });
    try {
      assertEquals(await err(off.oauth.registerClient({ client_name: "x", redirect_uris: [REDIRECT] }, null)), "access_denied");
    } finally {
      await off.close();
    }
  } finally {
    await db.close();
  }
});

Deno.test("agent keys: scoped, hashed, expiring and revocable", async () => {
  const db = await freshDb("agent_keys", { COMBUS_AGENT_KEYS_ENABLED: "true" });
  try {
    await db.admin.unsafe("insert into combus.agents (name) values ('static-bot')");
    const { id, key } = await db.oauth.mintAgentKey("static-bot", ["bus:read"], "phone app", 30);
    const who = await db.oauth.authenticate(key);
    assert(who && who.actor.kind === "agent");
    assertEquals(who.actor.kind === "agent" && who.actor.scopes, ["bus:read"]);
    const stored = JSON.stringify(await db.admin.unsafe("select display_hint from combus.agent_keys"));
    assert(!stored.includes(key));
    await db.oauth.revokeAgentKey(id);
    assertEquals(await db.oauth.authenticate(key), null);
    assertEquals(await db.oauth.authenticate("cbak_" + b64url(randomBytes(32))), null);
    assertEquals(await db.oauth.authenticate("not-a-token"), null);
  } finally {
    await db.close();
  }
});

Deno.test("agent keys: off by default, capped at 30 days when on, and switching off disables existing keys", async () => {
  const off = await freshDb("agent_keys_off");
  try {
    assertEquals(off.cfg.agentKeysEnabled, false);
    await off.admin.unsafe("insert into combus.agents (name) values ('k-bot') on conflict do nothing");
    const e = await off.oauth.mintAgentKey("k-bot", ["bus:read"], "x", 7).then(() => null, (x) => x);
    assertEquals(e?.error, "access_denied");
  } finally {
    await off.close();
  }
  const on = await freshDb("agent_keys_on", { COMBUS_AGENT_KEYS_ENABLED: "true" });
  try {
    assertEquals(on.cfg.agentKeyMaxDays, 30);
    await on.admin.unsafe("insert into combus.agents (name) values ('k-bot')");
    const long = await on.oauth.mintAgentKey("k-bot", ["bus:read"], "x", 31).then(() => null, (x) => x);
    assertEquals(long?.error, "invalid_request");
    const { key } = await on.oauth.mintAgentKey("k-bot", ["bus:read"], "x", 30);
    assert(await on.oauth.authenticate(key));
    // Same database, keys switched off: the existing key stops working.
    const offAgain = new OAuth(on.app, on.hasher, { ...on.cfg, agentKeysEnabled: false });
    assertEquals(await offAgain.authenticate(key), null);
  } finally {
    await on.close();
  }
});
