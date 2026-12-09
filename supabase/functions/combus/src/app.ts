// HTTP surface: discovery documents, OAuth endpoints, the MCP endpoint and health.
// The owner console (passkeys, consent, administration) is mounted from console.ts.
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import type { Config } from "./config.ts";
import { constantTimeEqual, SecretHasher } from "./crypto.ts";
import type { Sql } from "./db.ts";
import { buildMcpServer } from "./mcp.ts";
import { DEFAULT_SCOPES, OAuth, OAuthError } from "./oauth.ts";
import { purgeExpired } from "./maintenance.ts";
import { rateLimit } from "./ratelimit.ts";
import { type Bus, SCOPES } from "./service.ts";

export interface Deps {
  cfg: Config;
  sql: Sql;
  bus: Bus;
  oauth: OAuth;
  hasher: SecretHasher;
  console?: (req: Request, path: string, ip: string) => Promise<Response | null>;
  /** Runs due webhook deliveries; called in the background after /mcp and /health requests. */
  dispatch?: () => Promise<unknown>;
  /** Keeps background work alive after the response (EdgeRuntime.waitUntil on Supabase). */
  background?: (p: Promise<unknown>) => void;
}

export const SECURITY_HEADERS: Record<string, string> = {
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
  "cross-origin-resource-policy": "same-origin",
  "cache-control": "no-store",
};

export function withHeaders(res: Response, extra: Record<string, string> = {}): Response {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries({ ...SECURITY_HEADERS, ...extra })) if (!h.has(k) || k in extra) h.set(k, v);
  h.delete("access-control-allow-origin"); // never CORS
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

export function json(body: unknown, status = 200, extra: Record<string, string> = {}): Response {
  return withHeaders(new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } }), extra);
}

function oauthError(e: OAuthError): Response {
  const extra: Record<string, string> = e.status === 401 ? { "www-authenticate": 'Basic realm="combus"' } : {};
  return json({ error: e.error, error_description: e.description }, e.status, extra);
}

/** Header the Worker front uses to prove a request came through it (see worker/). */
export const PROXY_SECRET_HEADER = "x-combus-proxy-secret";

/** True when no front is configured, or the request carries the front's secret. Constant time. */
export function fromTrustedFront(req: Request, cfg: Config): boolean {
  if (!cfg.proxySecret) return true;
  const enc = new TextEncoder();
  return constantTimeEqual(enc.encode(req.headers.get(PROXY_SECRET_HEADER) ?? ""), enc.encode(cfg.proxySecret));
}

export function clientIp(req: Request, cfg: Config): string {
  if (!cfg.clientIpHeader) return "unknown";
  const v = req.headers.get(cfg.clientIpHeader) ?? "";
  return (v.split(",")[0] ?? "").trim().slice(0, 64) || "unknown";
}

/** Path relative to the public base, whether the platform kept the base path or stripped it. */
export function relativePath(url: URL, cfg: Config): string {
  let p = url.pathname;
  // Behind a front the public base has no path, but the function still sees its platform path.
  for (const prefix of [cfg.basePath, "/functions/v1/" + cfg.functionName, "/" + cfg.functionName]) {
    if (prefix && (p === prefix || p.startsWith(prefix + "/"))) {
      p = p.slice(prefix.length);
      break;
    }
  }
  return p || "/";
}

const MCP_MAX_BODY = 64 * 1024;

/** Reads at most max bytes of the body; null when it is larger. */
export async function readCapped(req: Request, max: number): Promise<Uint8Array<ArrayBuffer> | null> {
  if (Number(req.headers.get("content-length") ?? "0") > max) return null;
  if (!req.body) return new Uint8Array();
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.length;
    if (n > max) {
      await reader.cancel().catch(() => {});
      return null;
    }
    chunks.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) {
    out.set(c, o);
    o += c.length;
  }
  return out;
}

async function readForm(req: Request): Promise<URLSearchParams> {
  const ct = req.headers.get("content-type") ?? "";
  if (!ct.startsWith("application/x-www-form-urlencoded")) throw new OAuthError("invalid_request", "use application/x-www-form-urlencoded");
  const text = await req.text();
  if (text.length > 8192) throw new OAuthError("invalid_request", "request too large");
  return new URLSearchParams(text);
}

function clientAuth(req: Request, form: URLSearchParams) {
  const h = req.headers.get("authorization");
  if (h?.startsWith("Basic ")) {
    let decoded = "";
    try {
      decoded = atob(h.slice(6));
    } catch {
      throw new OAuthError("invalid_client", "malformed Basic credentials", 401);
    }
    const i = decoded.indexOf(":");
    if (i < 0) throw new OAuthError("invalid_client", "malformed Basic credentials", 401);
    return { client_id: decodeURIComponent(decoded.slice(0, i)), client_secret: decodeURIComponent(decoded.slice(i + 1)) };
  }
  return { client_id: form.get("client_id") ?? "", client_secret: form.get("client_secret") ?? undefined };
}

export function protectedResourceMetadata(cfg: Config) {
  return {
    resource: cfg.mcpResource,
    authorization_servers: [cfg.issuer],
    scopes_supported: DEFAULT_SCOPES,
    bearer_methods_supported: ["header"],
    resource_name: "Combus",
  };
}

export function authServerMetadata(cfg: Config) {
  return {
    issuer: cfg.issuer,
    authorization_endpoint: cfg.issuer + "/oauth/authorize",
    token_endpoint: cfg.issuer + "/oauth/token",
    revocation_endpoint: cfg.issuer + "/oauth/revoke",
    ...(cfg.dcrEnabled ? { registration_endpoint: cfg.issuer + "/oauth/register" } : {}),
    response_types_supported: ["code"],
    response_modes_supported: ["query"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    revocation_endpoint_auth_methods_supported: ["none", "client_secret_basic", "client_secret_post"],
    scopes_supported: [...SCOPES],
    authorization_response_iss_parameter_supported: true,
  };
}

export function createHandler(deps: Deps): (req: Request) => Promise<Response> {
  const { cfg, sql, bus, oauth, hasher } = deps;
  const kick = () => {
    if (!deps.dispatch) return;
    const p = deps.dispatch().catch((e) => console.error("webhook dispatch failed", e instanceof Error ? e.name : "unknown"));
    (deps.background ?? (() => {}))(p);
  };
  const prmUrl = cfg.publicUrl + "/.well-known/oauth-protected-resource/mcp";

  const unauthorized = (error?: string) => {
    const parts = ['Bearer resource_metadata="' + prmUrl + '"', 'scope="' + DEFAULT_SCOPES.join(" ") + '"'];
    if (error) parts.push('error="' + error + '"');
    return json({ error: error ?? "unauthorized", error_description: "a valid bearer token is required" }, 401, { "www-authenticate": parts.join(", ") });
  };

  const limited = async (key: string, limit: number, windowS: number) => {
    const h = await hasher.hash("rl:" + key);
    return !(await rateLimit(sql, Array.from(h.slice(0, 12), (b) => b.toString(16).padStart(2, "0")).join(""), limit, windowS));
  };

  return async (incoming: Request): Promise<Response> => {
    let req = incoming;
    // Behind the Worker, the function URL is not a public entry point: anything that
    // skipped the front looks like a missing route.
    if (!fromTrustedFront(req, cfg)) return json({ error: "not_found" }, 404);
    const url = new URL(req.url);
    const path = relativePath(url, cfg);
    const ip = clientIp(req, cfg);
    try {
      // ---------------------------------------------------------------- discovery
      if (req.method === "GET" && (path === "/.well-known/oauth-protected-resource" || path === "/.well-known/oauth-protected-resource/mcp")) {
        return json(protectedResourceMetadata(cfg), 200, { "cache-control": "public, max-age=300" });
      }
      if (req.method === "GET" && (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/openid-configuration")) {
        return json(authServerMetadata(cfg), 200, { "cache-control": "public, max-age=300" });
      }
      if (req.method === "GET" && path === "/health") {
        // Unauthenticated keep-alive: answers only {"ok":true}, never versions, counts or errors.
        // A small write, so keep-alive pings count as real database activity; also rate limited.
        if (await limited("health:" + ip, 30, 60)) return json({ error: "slow_down" }, 429);
        kick();
        // At most about once an hour, clear expired short-lived rows.
        if (!(await limited("maintenance", 1, 3600))) {
          const p = purgeExpired(sql).catch((e) => console.error("maintenance failed", e instanceof Error ? e.name : "unknown"));
          (deps.background ?? (() => {}))(p);
        }
        return json({ ok: true });
      }

      // ---------------------------------------------------------------- OAuth
      if (path === "/oauth/register" && req.method === "POST") {
        if (await limited("register:" + ip, 10, 3600)) return json({ error: "slow_down" }, 429);
        if (!(req.headers.get("content-type") ?? "").startsWith("application/json")) throw new OAuthError("invalid_client_metadata", "use application/json");
        const text = await req.text();
        if (text.length > 8192) throw new OAuthError("invalid_client_metadata", "metadata too large");
        let meta: Record<string, unknown>;
        try {
          meta = JSON.parse(text);
        } catch {
          throw new OAuthError("invalid_client_metadata", "invalid JSON");
        }
        const ipHash = ip === "unknown" ? null : await hasher.hash("ip:" + ip);
        return json(await oauth.registerClient(meta, ipHash), 201);
      }
      if (path === "/oauth/authorize" && req.method === "GET") {
        if (await limited("authorize:" + ip, 30, 600)) return json({ error: "slow_down" }, 429);
        const r = await oauth.startAuthorization(url.searchParams);
        if ("redirect" in r) return withHeaders(Response.redirect(r.redirect, 302));
        if (!cfg.htmlAllowed) {
          return withHeaders(new Response(
            "This deployment cannot show the approval page: the platform's default domain does not serve HTML. " +
            "Serve Combus from a custom domain or front proxy (see docs/ARCHITECTURE.md).", { status: 501, headers: { "content-type": "text/plain" } }));
        }
        return withHeaders(Response.redirect(cfg.publicUrl + "/console/consent?request=" + r.requestId, 302));
      }
      if (path === "/oauth/token" && req.method === "POST") {
        if (await limited("token:" + ip, 60, 60)) return json({ error: "slow_down" }, 429);
        const form = await readForm(req);
        const auth = clientAuth(req, form);
        const grant = form.get("grant_type");
        if (grant === "authorization_code") {
          return json(await oauth.exchangeCode(auth, { code: form.get("code") ?? "", code_verifier: form.get("code_verifier") ?? "",
            redirect_uri: form.get("redirect_uri") ?? "", resource: form.get("resource") }), 200, { pragma: "no-cache" });
        }
        if (grant === "refresh_token") {
          return json(await oauth.refresh(auth, { refresh_token: form.get("refresh_token") ?? "", resource: form.get("resource"),
            scope: form.get("scope") }), 200, { pragma: "no-cache" });
        }
        throw new OAuthError("unsupported_grant_type", "only authorization_code and refresh_token are supported");
      }
      if (path === "/oauth/revoke" && req.method === "POST") {
        if (await limited("revoke:" + ip, 60, 60)) return json({ error: "slow_down" }, 429);
        const form = await readForm(req);
        await oauth.revokeToken(clientAuth(req, form), form.get("token") ?? "");
        return json({}, 200);
      }

      // ---------------------------------------------------------------- MCP
      if (path === "/mcp") {
        const origin = req.headers.get("origin");
        if (origin && !cfg.allowedMcpOrigins.includes(origin)) return json({ error: "forbidden_origin" }, 403);
        if (req.method !== "POST") return json({ error: "method_not_allowed" }, 405, { allow: "POST" });
        const h = req.headers.get("authorization") ?? "";
        if (!h.startsWith("Bearer ")) return unauthorized();
        const token = h.slice(7).trim();
        const who = await oauth.authenticate(token);
        if (!who) return unauthorized("invalid_token");
        const actorKey = who.actor.kind === "agent" ? who.actor.agentId : "owner";
        if (await limited("mcp:" + actorKey, 120, 60)) return json({ error: "rate_limited" }, 429, { "retry-after": "60" });
        // Cap the body by what is actually read, not by Content-Length (absent with chunked encoding).
        const body = await readCapped(req, MCP_MAX_BODY);
        if (body === null) return json({ error: "payload_too_large" }, 413);
        req = new Request(req.url, { method: req.method, headers: req.headers, body });
        await bus.touch(who.actor);
        const server = buildMcpServer(bus, who.actor);
        const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
        await server.connect(transport);
        const scopes = who.actor.kind === "agent" ? who.actor.scopes : [...SCOPES];
        const res = await transport.handleRequest(req, {
          authInfo: { token, clientId: who.actor.credentialRef, scopes, expiresAt: who.expiresAt, resource: new URL(cfg.mcpResource) },
        });
        kick();
        return withHeaders(res);
      }

      // ---------------------------------------------------------------- owner console
      if (deps.console && (path.startsWith("/console") || path.startsWith("/owner"))) {
        const r = await deps.console(req, path, ip);
        if (r) return r;
      }
      return json({ error: "not_found" }, 404);
    } catch (e) {
      if (e instanceof OAuthError) return oauthError(e);
      console.error("request failed", e instanceof Error ? e.name : "unknown");
      return json({ error: "server_error" }, 500);
    }
  };
}
