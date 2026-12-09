// OAuth 2.1 authorization server for the MCP endpoint, plus owner-minted agent keys.
// Profile: authorization code + PKCE (S256) only, RFC 8707 resource indicators bound into
// every grant, opaque tokens stored as keyed hashes, short-lived access tokens, rotating
// refresh tokens with reuse detection, gated dynamic client registration.
import { audit } from "./audit.ts";
import type { Config } from "./config.ts";
import { b64url, constantTimeEqual, newToken, SecretHasher, sha256 } from "./crypto.ts";
import type { Sql } from "./db.ts";
import { type Actor, type Scope, SCOPES } from "./service.ts";

export class OAuthError extends Error {
  constructor(public error: string, public description: string, public status = 400) {
    super(description);
  }
}

export const DEFAULT_SCOPES: Scope[] = ["bus:read", "bus:write", "tasks:write"];
const CODE_TTL_S = 60;
const REQUEST_TTL_S = 600;
const PENDING_CLIENT_TTL_S = 86400;
const NAME_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;

export interface ClientAuth {
  client_id: string;
  client_secret?: string;
}

export function parseScopes(scope: string | null | undefined, fallback: Scope[]): Scope[] {
  if (!scope) return [...fallback];
  const parts = [...new Set(scope.split(/\s+/).filter(Boolean))];
  for (const p of parts) if (!(SCOPES as readonly string[]).includes(p)) throw new OAuthError("invalid_scope", "unknown scope " + p);
  return parts as Scope[];
}

export function validRedirectUri(u: string): boolean {
  let url: URL;
  try {
    url = new URL(u);
  } catch {
    return false;
  }
  if (url.hash) return false;
  if (url.protocol === "https:") return true;
  // native apps: http only on loopback (RFC 8252)
  return url.protocol === "http:" && ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname);
}

export class OAuth {
  constructor(private sql: Sql, private hasher: SecretHasher, private cfg: Config) {}

  // ------------------------------------------------------------------ clients
  /** RFC 7591 registration. Every registered client starts pending until the owner approves it. */
  async registerClient(meta: Record<string, unknown>, ipHash: Uint8Array | null) {
    if (!this.cfg.dcrEnabled) throw new OAuthError("access_denied", "dynamic client registration is disabled", 403);
    const redirectUris = meta.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length < 1 || redirectUris.length > 5 ||
        !redirectUris.every((u) => typeof u === "string" && u.length <= 500 && validRedirectUri(u))) {
      throw new OAuthError("invalid_redirect_uri", "give 1-5 https (or loopback http) redirect URIs without fragments");
    }
    const name = typeof meta.client_name === "string" ? meta.client_name.trim().slice(0, 100) : "";
    if (!name) throw new OAuthError("invalid_client_metadata", "client_name is required");
    const method = (meta.token_endpoint_auth_method as string | undefined) ?? "none";
    if (!["none", "client_secret_basic", "client_secret_post"].includes(method)) {
      throw new OAuthError("invalid_client_metadata", "unsupported token_endpoint_auth_method");
    }
    const grantTypes = (meta.grant_types as string[] | undefined) ?? ["authorization_code", "refresh_token"];
    if (!Array.isArray(grantTypes) || grantTypes.some((g) => !["authorization_code", "refresh_token"].includes(g))) {
      throw new OAuthError("invalid_client_metadata", "only authorization_code and refresh_token grants are supported");
    }
    const responseTypes = (meta.response_types as string[] | undefined) ?? ["code"];
    if (!Array.isArray(responseTypes) || responseTypes.some((r) => r !== "code")) {
      throw new OAuthError("invalid_client_metadata", "only the code response type is supported");
    }
    const [{ n }] = await this.sql`select count(*)::int as n from combus.oauth_clients where status = 'pending' and pending_expires_at > now()`;
    if (n >= this.cfg.maxPendingClients) throw new OAuthError("temporarily_unavailable", "too many clients are waiting for approval", 429);
    await this.sql`delete from combus.oauth_clients where status = 'pending' and pending_expires_at < now()`;

    const clientId = "cbc_" + b64url(crypto.getRandomValues(new Uint8Array(16)));
    const secret = method === "none" ? null : newToken("cbcd");
    const secretHash = secret ? await this.hasher.hash(secret) : null;
    const clientUri = typeof meta.client_uri === "string" && meta.client_uri.startsWith("https://") ? meta.client_uri.slice(0, 300) : null;
    await this.sql`insert into combus.oauth_clients (id, name, redirect_uris, token_endpoint_auth_method, secret_hash, registration, status, metadata, pending_expires_at)
      values (${clientId}, ${name}, ${redirectUris}, ${method}, ${secretHash}, 'dcr', 'pending', ${this.sql.json({ client_uri: clientUri })},
              now() + make_interval(secs => ${PENDING_CLIENT_TTL_S}))`;
    await audit(this.sql, "anonymous", "client.register", clientId, { name, redirect_hosts: redirectUris.map((u) => new URL(u).host) }, ipHash);
    return {
      client_id: clientId, ...(secret ? { client_secret: secret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: Math.floor(Date.now() / 1000), client_name: name, redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"], response_types: ["code"], token_endpoint_auth_method: method,
    };
  }

  /** Owner-side manual registration (always approved). */
  async createManualClient(name: string, redirectUris: string[], confidential: boolean) {
    if (!redirectUris.length || !redirectUris.every(validRedirectUri)) throw new OAuthError("invalid_redirect_uri", "bad redirect URI");
    const clientId = "cbc_" + b64url(crypto.getRandomValues(new Uint8Array(16)));
    const secret = confidential ? newToken("cbcd") : null;
    await this.sql`insert into combus.oauth_clients (id, name, redirect_uris, token_endpoint_auth_method, secret_hash, registration, status, approved_at)
      values (${clientId}, ${name}, ${redirectUris}, ${confidential ? "client_secret_basic" : "none"}, ${secret ? await this.hasher.hash(secret) : null},
              'manual', 'approved', now())`;
    await audit(this.sql, "owner", "client.create", clientId, { name });
    return { client_id: clientId, client_secret: secret };
  }

  private async loadClient(clientId: string) {
    if (typeof clientId !== "string" || clientId.length > 100) return null;
    const [c] = await this.sql`select * from combus.oauth_clients where id = ${clientId}`;
    if (!c || c.status === "revoked") return null;
    if (c.status === "pending" && new Date(c.pending_expires_at) < new Date()) return null;
    return c;
  }

  private async authenticateClient(auth: ClientAuth) {
    const c = await this.loadClient(auth.client_id);
    if (!c) throw new OAuthError("invalid_client", "unknown client", 401);
    if (c.token_endpoint_auth_method === "none") {
      if (auth.client_secret) throw new OAuthError("invalid_client", "public clients do not send a secret", 401);
    } else {
      if (!auth.client_secret || !c.secret_hash) throw new OAuthError("invalid_client", "client authentication failed", 401);
      const h = await this.hasher.hash(auth.client_secret);
      if (!constantTimeEqual(h, new Uint8Array(c.secret_hash))) throw new OAuthError("invalid_client", "client authentication failed", 401);
    }
    if (c.status !== "approved") throw new OAuthError("unauthorized_client", "client is not approved", 401);
    return c;
  }

  // ------------------------------------------------------------------ authorization endpoint
  /** Validates an authorization request. Errors that must not redirect (bad client or redirect URI)
   *  throw OAuthError; errors that may redirect are returned as a redirect URL. */
  async startAuthorization(q: URLSearchParams): Promise<{ requestId: string } | { redirect: string }> {
    const clientId = q.get("client_id") ?? "";
    const redirectUri = q.get("redirect_uri") ?? "";
    const c = await this.loadClient(clientId);
    if (!c) throw new OAuthError("invalid_client", "unknown client");
    if (!(c.redirect_uris as string[]).includes(redirectUri)) throw new OAuthError("invalid_request", "redirect_uri is not registered for this client");
    const state = q.get("state");
    const fail = (error: string, description: string) => ({ redirect: this.redirectWith(redirectUri, { error, error_description: description, state }) });
    if (state && state.length > 1000) return fail("invalid_request", "state too long");
    if (q.get("response_type") !== "code") return fail("unsupported_response_type", "only response_type=code is supported");
    const challenge = q.get("code_challenge") ?? "";
    if (q.get("code_challenge_method") !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(challenge)) {
      return fail("invalid_request", "PKCE with code_challenge_method=S256 is required");
    }
    const resource = (q.get("resource") ?? "").replace(/\/+$/, "");
    if (resource !== this.cfg.mcpResource) return fail("invalid_target", "resource must be " + this.cfg.mcpResource);
    let scopes: Scope[];
    try {
      scopes = parseScopes(q.get("scope"), DEFAULT_SCOPES);
    } catch (e) {
      return fail("invalid_scope", (e as Error).message);
    }
    const [r] = await this.sql`insert into combus.oauth_requests (client_id, redirect_uri, state, code_challenge, scopes, resource, expires_at)
      values (${c.id}, ${redirectUri}, ${state}, ${challenge}, ${scopes}, ${resource}, now() + make_interval(secs => ${REQUEST_TTL_S})) returning id`;
    return { requestId: r.id };
  }

  async describeRequest(requestId: string) {
    if (!/^[0-9a-f-]{36}$/.test(requestId)) return null;
    const [r] = await this.sql`select r.*, c.name as client_name, c.status as client_status, c.registration
      from combus.oauth_requests r join combus.oauth_clients c on c.id = r.client_id
      where r.id = ${requestId} and r.used_at is null and r.expires_at > now()`;
    if (!r) return null;
    const agents = await this.sql`select name from combus.agents where status = 'active' order by name`;
    return { id: r.id as string, client_id: r.client_id as string, client_name: r.client_name as string, client_status: r.client_status as string,
      registration: r.registration as string, redirect_host: new URL(r.redirect_uri).host, scopes: r.scopes as Scope[],
      agents: agents.map((a) => a.name as string) };
  }

  private redirectWith(redirectUri: string, params: Record<string, string | null | undefined>): string {
    const u = new URL(redirectUri);
    for (const [k, v] of Object.entries(params)) if (v != null) u.searchParams.set(k, v);
    u.searchParams.set("iss", this.cfg.issuer);
    return u.toString();
  }

  /** Called only from an authenticated, step-up-verified owner session. */
  async approve(requestId: string, decision: { agent: string; createAgent?: boolean; scopes: Scope[] }) {
    const r = await this.sql.begin(async (tx) => {
      const [r] = await tx`update combus.oauth_requests set used_at = now()
        where id = ${requestId} and used_at is null and expires_at > now() returning *`;
      if (!r) throw new OAuthError("invalid_request", "authorization request expired or already used");
      const scopes = decision.scopes.filter((s) => (r.scopes as string[]).includes(s));
      if (!scopes.length) throw new OAuthError("invalid_scope", "grant at least one requested scope");
      if (!NAME_RE.test(decision.agent)) throw new OAuthError("invalid_request", "invalid agent name");
      let [agent] = await tx`select id from combus.agents where name = ${decision.agent} and status = 'active'`;
      if (!agent && decision.createAgent) {
        [agent] = await tx`insert into combus.agents (name) values (${decision.agent}) on conflict (name) do nothing returning id`;
      }
      if (!agent) throw new OAuthError("invalid_request", "no such agent");
      await tx`update combus.oauth_clients set status = 'approved', approved_at = coalesce(approved_at, now()), pending_expires_at = null
        where id = ${r.client_id} and status in ('pending', 'approved')`;
      const [g] = await tx`insert into combus.oauth_grants (client_id, agent_id, scopes, resource, expires_at)
        values (${r.client_id}, ${agent.id}, ${scopes}, ${r.resource}, now() + make_interval(secs => ${this.cfg.grantMaxSeconds})) returning id`;
      const code = newToken("cboc");
      await tx`insert into combus.oauth_codes (code_hash, grant_id, redirect_uri, code_challenge, expires_at)
        values (${await this.hasher.hash(code)}, ${g.id}, ${r.redirect_uri}, ${r.code_challenge}, now() + make_interval(secs => ${CODE_TTL_S}))`;
      await audit(tx, "owner", "grant.approve", r.client_id, { grant: g.id, agent: decision.agent, scopes });
      return { redirect: this.redirectWith(r.redirect_uri, { code, state: r.state }) };
    });
    return r;
  }

  async deny(requestId: string) {
    const [r] = await this.sql`update combus.oauth_requests set used_at = now()
      where id = ${requestId} and used_at is null returning redirect_uri, state, client_id`;
    if (!r) throw new OAuthError("invalid_request", "authorization request expired or already used");
    await audit(this.sql, "owner", "grant.deny", r.client_id);
    return { redirect: this.redirectWith(r.redirect_uri, { error: "access_denied", error_description: "the owner denied access", state: r.state }) };
  }

  // ------------------------------------------------------------------ token endpoint
  private async issueTokens(grantId: string, scopes: string[]) {
    const access = newToken("cbat");
    const refresh = newToken("cbrt");
    await this.sql`insert into combus.oauth_tokens (token_hash, kind, grant_id, expires_at) values
      (${await this.hasher.hash(access)}, 'access', ${grantId}, now() + make_interval(secs => ${this.cfg.accessTtlSeconds})),
      (${await this.hasher.hash(refresh)}, 'refresh', ${grantId}, now() + make_interval(secs => ${this.cfg.refreshIdleSeconds}))`;
    return { access_token: access, token_type: "Bearer", expires_in: this.cfg.accessTtlSeconds, refresh_token: refresh, scope: scopes.join(" ") };
  }

  async revokeGrant(grantId: string, reason: string, actor = "owner") {
    const rows = await this.sql`update combus.oauth_grants set revoked_at = now(), revoked_reason = ${reason} where id = ${grantId} and revoked_at is null returning id`;
    await this.sql`update combus.oauth_tokens set revoked_at = now() where grant_id = ${grantId} and revoked_at is null`;
    if (rows.length) await audit(this.sql, actor, "grant.revoke", grantId, { reason });
  }

  async exchangeCode(auth: ClientAuth, p: { code: string; code_verifier: string; redirect_uri: string; resource?: string | null }) {
    const c = await this.authenticateClient(auth);
    if (!p.code || !p.code_verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(p.code_verifier)) {
      throw new OAuthError("invalid_grant", "code and a valid code_verifier are required");
    }
    const codeHash = await this.hasher.hash(p.code);
    const [row] = await this.sql`select oc.*, g.client_id, g.scopes, g.resource, g.revoked_at as grant_revoked
      from combus.oauth_codes oc join combus.oauth_grants g on g.id = oc.grant_id where oc.code_hash = ${codeHash}`;
    if (!row) throw new OAuthError("invalid_grant", "invalid authorization code");
    const [used] = await this.sql`update combus.oauth_codes set used_at = now() where code_hash = ${codeHash} and used_at is null returning grant_id`;
    if (!used) {
      // A replayed code: revoke everything issued from it (OAuth 2.1 §4.1.3).
      await this.revokeGrant(row.grant_id, "authorization code replay", "system");
      throw new OAuthError("invalid_grant", "invalid authorization code");
    }
    if (new Date(row.expires_at) < new Date() || row.grant_revoked) throw new OAuthError("invalid_grant", "authorization code expired");
    if (row.client_id !== c.id) throw new OAuthError("invalid_grant", "code was issued to another client");
    if (row.redirect_uri !== p.redirect_uri) throw new OAuthError("invalid_grant", "redirect_uri mismatch");
    const challenge = b64url(await sha256(p.code_verifier));
    if (!constantTimeEqual(new TextEncoder().encode(challenge), new TextEncoder().encode(row.code_challenge))) {
      throw new OAuthError("invalid_grant", "PKCE verification failed");
    }
    if (p.resource && p.resource.replace(/\/+$/, "") !== row.resource) throw new OAuthError("invalid_target", "resource mismatch");
    await audit(this.sql, "client:" + c.id, "token.issue", row.grant_id);
    return await this.issueTokens(row.grant_id, row.scopes);
  }

  async refresh(auth: ClientAuth, p: { refresh_token: string; resource?: string | null; scope?: string | null }) {
    const c = await this.authenticateClient(auth);
    if (!p.refresh_token) throw new OAuthError("invalid_grant", "refresh_token is required");
    const h = await this.hasher.hash(p.refresh_token);
    const [t] = await this.sql`select t.*, g.client_id, g.scopes, g.resource, g.revoked_at as grant_revoked, g.expires_at as grant_expires,
        a.status as agent_status
      from combus.oauth_tokens t join combus.oauth_grants g on g.id = t.grant_id join combus.agents a on a.id = g.agent_id
      where t.token_hash = ${h} and t.kind = 'refresh'`;
    if (!t) throw new OAuthError("invalid_grant", "invalid refresh token");
    if (t.client_id !== c.id) throw new OAuthError("invalid_grant", "invalid refresh token");
    const [rot] = await this.sql`update combus.oauth_tokens set rotated_at = now()
      where token_hash = ${h} and rotated_at is null and revoked_at is null returning grant_id`;
    if (!rot) {
      // Reuse of a rotated (or revoked) refresh token: assume theft and kill the whole grant.
      await this.revokeGrant(t.grant_id, "refresh token reuse", "system");
      throw new OAuthError("invalid_grant", "invalid refresh token");
    }
    if (t.grant_revoked || new Date(t.grant_expires) < new Date() || new Date(t.expires_at) < new Date() || t.agent_status !== "active") {
      throw new OAuthError("invalid_grant", "grant expired or revoked");
    }
    if (p.resource && p.resource.replace(/\/+$/, "") !== t.resource) throw new OAuthError("invalid_target", "resource mismatch");
    if (p.scope) {
      const asked = parseScopes(p.scope, []);
      if (asked.some((s) => !(t.scopes as string[]).includes(s))) throw new OAuthError("invalid_scope", "cannot widen scopes on refresh");
    }
    return await this.issueTokens(t.grant_id, t.scopes);
  }

  /** RFC 7009. Always succeeds from the caller's point of view. */
  async revokeToken(auth: ClientAuth, token: string) {
    const c = await this.authenticateClient(auth);
    const h = await this.hasher.hash(token);
    const [t] = await this.sql`select t.kind, t.grant_id, g.client_id from combus.oauth_tokens t join combus.oauth_grants g on g.id = t.grant_id
      where t.token_hash = ${h}`;
    if (!t || t.client_id !== c.id) return;
    if (t.kind === "refresh") await this.revokeGrant(t.grant_id, "revoked by client", "client:" + c.id);
    else await this.sql`update combus.oauth_tokens set revoked_at = now() where token_hash = ${h}`;
  }

  // ------------------------------------------------------------------ resource server
  /** Resolves a bearer credential to an Actor, or null. Accepts our access tokens and agent keys only. */
  async authenticate(token: string): Promise<{ actor: Actor; expiresAt: number } | null> {
    if (typeof token !== "string" || token.length > 200) return null;
    if (token.startsWith("cbat_")) {
      const [t] = await this.sql`select t.expires_at, g.id as grant_id, g.scopes, g.resource, a.id as agent_id, a.name
        from combus.oauth_tokens t join combus.oauth_grants g on g.id = t.grant_id
        join combus.agents a on a.id = g.agent_id join combus.oauth_clients c on c.id = g.client_id
        where t.token_hash = ${await this.hasher.hash(token)} and t.kind = 'access' and t.revoked_at is null and t.expires_at > now()
          and g.revoked_at is null and g.expires_at > now() and a.status = 'active' and c.status = 'approved'`;
      if (!t || t.resource !== this.cfg.mcpResource) return null; // audience check
      return { actor: { kind: "agent", agentId: t.agent_id, name: t.name, scopes: t.scopes, credentialRef: "grant:" + t.grant_id },
        expiresAt: Math.floor(new Date(t.expires_at).getTime() / 1000) };
    }
    if (token.startsWith("cbak_")) {
      // Turning agent keys off disables every existing key at once, without touching the rows.
      if (!this.cfg.agentKeysEnabled) return null;
      const [k] = await this.sql`select k.id, k.scopes, k.expires_at, k.last_used_at, a.id as agent_id, a.name
        from combus.agent_keys k join combus.agents a on a.id = k.agent_id
        where k.key_hash = ${await this.hasher.hash(token)} and k.revoked_at is null and k.expires_at > now() and a.status = 'active'`;
      if (!k) return null;
      // A write per call would churn the row; a minute of precision is enough for "last used".
      if (!k.last_used_at || Date.now() - new Date(k.last_used_at).getTime() > 60_000) {
        await this.sql`update combus.agent_keys set last_used_at = now() where id = ${k.id}`;
      }
      return { actor: { kind: "agent", agentId: k.agent_id, name: k.name, scopes: k.scopes, credentialRef: "key:" + k.id },
        expiresAt: Math.floor(new Date(k.expires_at).getTime() / 1000) };
    }
    return null;
  }

  // ------------------------------------------------------------------ owner administration
  async mintAgentKey(agentName: string, scopes: Scope[], label: string, days: number) {
    if (!this.cfg.agentKeysEnabled) throw new OAuthError("access_denied", "agent keys are disabled on this deployment (COMBUS_AGENT_KEYS_ENABLED); use OAuth", 403);
    const max = this.cfg.agentKeyMaxDays;
    if (!Number.isInteger(days) || days < 1 || days > max) throw new OAuthError("invalid_request", "keys last 1-" + max + " days");
    if (!scopes.length || scopes.some((s) => !(SCOPES as readonly string[]).includes(s))) throw new OAuthError("invalid_scope", "bad scopes");
    const [a] = await this.sql`select id from combus.agents where name = ${agentName} and status = 'active'`;
    if (!a) throw new OAuthError("invalid_request", "no such agent");
    const key = newToken("cbak");
    const [k] = await this.sql`insert into combus.agent_keys (agent_id, key_hash, display_hint, label, scopes, expires_at)
      values (${a.id}, ${await this.hasher.hash(key)}, ${key.slice(0, 9) + "…"}, ${label.slice(0, 60)}, ${scopes},
              now() + make_interval(days => ${days})) returning id`;
    await audit(this.sql, "owner", "agent_key.mint", k.id, { agent: agentName, scopes, days });
    return { id: k.id as string, key };
  }

  async revokeAgentKey(id: string) {
    await this.sql`update combus.agent_keys set revoked_at = now() where id = ${id} and revoked_at is null`;
    await audit(this.sql, "owner", "agent_key.revoke", id);
  }

  async revokeClient(clientId: string) {
    await this.sql`update combus.oauth_clients set status = 'revoked', revoked_at = now() where id = ${clientId}`;
    const grants = await this.sql`select id from combus.oauth_grants where client_id = ${clientId} and revoked_at is null`;
    for (const g of grants) await this.revokeGrant(g.id, "client revoked");
    await audit(this.sql, "owner", "client.revoke", clientId);
  }

  async revokeAgent(agentName: string) {
    const [a] = await this.sql`update combus.agents set status = 'revoked', revoked_at = now() where name = ${agentName} returning id`;
    if (!a) throw new OAuthError("invalid_request", "no such agent");
    const grants = await this.sql`select id from combus.oauth_grants where agent_id = ${a.id} and revoked_at is null`;
    for (const g of grants) await this.revokeGrant(g.id, "agent revoked");
    await this.sql`update combus.agent_keys set revoked_at = now() where agent_id = ${a.id} and revoked_at is null`;
    await this.sql`update combus.webhooks set active = false, disabled_at = now() where agent_id = ${a.id} and active`;
    await audit(this.sql, "owner", "agent.revoke", agentName);
  }
}
