// Combus front: a Cloudflare Worker that is the single public origin for OAuth,
// WebAuthn and MCP. It serves the two static console pages itself (the platform's
// default domain rewrites HTML to text/plain), proxies an explicit allow list of
// routes to the Supabase Edge Function, and calls /health on a Cron Trigger so the
// free database is not paused. Everything else is refused here, before it costs a
// function invocation.
//
// Settings (wrangler.toml [vars] or --var, secret via "wrangler secret put"):
//   PUBLIC_URL    https://<name>.<subdomain>.workers.dev (no path). Must equal the
//                 function's COMBUS_PUBLIC_URL: it is the OAuth issuer and RP ID.
//   ORIGIN_URL    https://<project-ref>.supabase.co/functions/v1/combus
//   PROXY_SECRET  (secret) same value as the function's COMBUS_PROXY_SECRET.
// The logic lives here; src/index.ts only exports the handler, because the Workers
// runtime treats every named export of the entry module as an entrypoint.
import { CONSENT_TITLE, CONSOLE_TITLE, renderPage } from "../../supabase/functions/combus/src/page.ts";

export interface Env {
  PUBLIC_URL?: string;
  ORIGIN_URL?: string;
  PROXY_SECRET?: string;
}

/** The parts of the Workers runtime context we use (no dependency on workers-types). */
export interface Ctx {
  waitUntil(p: Promise<unknown>): void;
}

type Fetch = (input: Request | string, init?: RequestInit) => Promise<Response>;

/** Header names shared with the function (src/app.ts PROXY_SECRET_HEADER, COMBUS_CLIENT_IP_HEADER). */
export const PROXY_SECRET_HEADER = "x-combus-proxy-secret";
export const CLIENT_IP_HEADER = "x-combus-client-ip";

const MAX_BODY = 256 * 1024; // the function caps MCP at 64 KiB and console JSON at 32 KiB
const MAX_URL = 4096;
const UPSTREAM_TIMEOUT_MS = 25_000;

export const SECURITY_HEADERS: Record<string, string> = {
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY",
  "cross-origin-resource-policy": "same-origin",
  "cross-origin-opener-policy": "same-origin",
  "permissions-policy": "publickey-credentials-get=(self), publickey-credentials-create=(self), camera=(), microphone=(), geolocation=(), payment=(), usb=()",
};
const API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";

type Kind = "public" | "oauth-client" | "mcp" | "owner";
interface Route {
  methods: string[];
  kind: Kind;
  query: boolean;
}

/** Exact paths proxied to the function. Anything not here (or under /owner/) is a local 404. */
export const ROUTES: Record<string, Route> = {
  "/.well-known/oauth-protected-resource": { methods: ["GET"], kind: "public", query: false },
  "/.well-known/oauth-protected-resource/mcp": { methods: ["GET"], kind: "public", query: false },
  "/.well-known/oauth-authorization-server": { methods: ["GET"], kind: "public", query: false },
  "/.well-known/openid-configuration": { methods: ["GET"], kind: "public", query: false },
  "/health": { methods: ["GET"], kind: "public", query: false },
  "/oauth/authorize": { methods: ["GET"], kind: "public", query: true },
  "/oauth/register": { methods: ["POST"], kind: "public", query: false },
  "/oauth/token": { methods: ["POST"], kind: "oauth-client", query: false },
  "/oauth/revoke": { methods: ["POST"], kind: "oauth-client", query: false },
  "/mcp": { methods: ["POST"], kind: "mcp", query: false },
};
const OWNER_PATH = /^\/owner\/[a-z0-9][a-z0-9._/-]{0,63}$/;
const OWNER_ROUTE: Route = { methods: ["GET", "POST"], kind: "owner", query: true };
const PAGES: Record<string, string> = { "/console": CONSOLE_TITLE, "/console/consent": CONSENT_TITLE };

/** Request headers forwarded per route kind; everything else (cf-*, x-forwarded-*, forged client IPs...) is dropped. */
const FORWARD: Record<Kind, string[]> = {
  public: ["accept", "content-type", "origin", "user-agent"],
  "oauth-client": ["accept", "content-type", "origin", "user-agent", "authorization"],
  mcp: ["accept", "content-type", "origin", "user-agent", "authorization", "mcp-protocol-version", "mcp-session-id", "last-event-id"],
  owner: ["accept", "content-type", "origin", "user-agent", "x-combus-csrf"],
};
/** Response headers passed back; the platform's own headers are not. */
const RETURN = ["content-type", "cache-control", "pragma", "www-authenticate", "location", "retry-after", "allow", "mcp-session-id", "mcp-protocol-version"];
const SESSION_COOKIE = "__Host-combus_owner";
const SESSION_COOKIE_RE = /^__Host-combus_owner=[A-Za-z0-9_-]{0,100}; Path=\/; Secure; HttpOnly; SameSite=Strict; Max-Age=\d{1,6}$/;

export interface Settings {
  publicUrl: string;
  host: string;
  origin: string;
  secret: string;
}

/** Validates the Worker's settings; null means misconfigured (never say which value, never echo it). */
export function settings(env: Env): Settings | null {
  try {
    const pub = new URL(env.PUBLIC_URL ?? "");
    const up = new URL(env.ORIGIN_URL ?? "");
    if (pub.protocol !== "https:" || (pub.pathname !== "/" && pub.pathname !== "") || pub.search || pub.hash) return null;
    if (up.protocol !== "https:" || up.search || up.hash || up.host === pub.host) return null;
    if (!env.PROXY_SECRET || env.PROXY_SECRET.length < 32) return null;
    return { publicUrl: pub.origin, host: pub.host, origin: up.origin + up.pathname.replace(/\/+$/, ""), secret: env.PROXY_SECRET };
  } catch {
    return null;
  }
}

function withSecurity(res: Response, csp = API_CSP, extra: Record<string, string> = {}): Response {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) h.set(k, v);
  h.set("content-security-policy", csp);
  if (!h.has("cache-control")) h.set("cache-control", "no-store");
  for (const [k, v] of Object.entries(extra)) h.set(k, v);
  h.delete("access-control-allow-origin");
  return new Response(res.body, { status: res.status, headers: h });
}

function jsonError(status: number, error: string, extra: Record<string, string> = {}): Response {
  return withSecurity(new Response(JSON.stringify({ error }), { status, headers: { "content-type": "application/json" } }), API_CSP, extra);
}

async function sha256b64(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return btoa(String.fromCharCode(...d));
}

const pageCache = new Map<string, { html: string; csp: string }>();

/** The static console shell with a hash-based CSP: no inline code runs unless it is exactly this page's. */
export async function page(title: string, publicUrl: string): Promise<{ html: string; csp: string }> {
  const key = title + "\n" + publicUrl;
  const hit = pageCache.get(key);
  if (hit) return hit;
  const p = renderPage(title, publicUrl);
  const csp = "default-src 'none'; script-src 'sha256-" + (await sha256b64(p.script)) + "'; style-src 'sha256-" + (await sha256b64(p.style)) + "'; " +
    "connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'; trusted-types 'none'";
  const out = { html: p.html, csp };
  pageCache.set(key, out);
  return out;
}

/** Forwards only our own session cookie, and only to the owner API. */
function sessionCookieOnly(cookie: string | null): string | null {
  for (const part of (cookie ?? "").split(";")) {
    const t = part.trim();
    if (t.startsWith(SESSION_COOKIE + "=") && t.length <= SESSION_COOKIE.length + 101) return t;
  }
  return null;
}

/** The address Cloudflare saw. CF-Connecting-IP is set by the edge and cannot be supplied by the client. */
function edgeClientIp(req: Request): string | null {
  const v = (req.headers.get("cf-connecting-ip") ?? "").trim();
  return /^[0-9a-fA-F.:]{2,45}$/.test(v) ? v : null;
}

export function createWorker(fetcher: Fetch = (i, init) => fetch(i, init)) {
  async function handle(req: Request, env: Env): Promise<Response> {
    const s = settings(env);
    if (!s) {
      console.error("combus front: misconfigured (check PUBLIC_URL, ORIGIN_URL, PROXY_SECRET)");
      return jsonError(503, "front_misconfigured");
    }
    if (req.url.length > MAX_URL) return jsonError(414, "uri_too_long");
    const url = new URL(req.url);
    // One origin only: preview URLs, other routes and Host tricks are refused.
    if (url.host !== s.host) return jsonError(421, "misdirected_request");
    if (url.protocol !== "https:") {
      if (req.method === "GET") return withSecurity(Response.redirect(s.publicUrl + url.pathname + url.search, 308));
      return jsonError(403, "https_required");
    }
    const path = url.pathname;

    if (path in PAGES) {
      if (req.method !== "GET") return jsonError(405, "method_not_allowed", { allow: "GET" });
      const p = await page(PAGES[path], s.publicUrl);
      return withSecurity(new Response(p.html, { headers: { "content-type": "text/html; charset=utf-8" } }), p.csp);
    }

    const route = ROUTES[path] ?? (OWNER_PATH.test(path) && !path.includes("..") && !path.includes("//") ? OWNER_ROUTE : undefined);
    if (!route) return jsonError(404, "not_found");
    if (!route.methods.includes(req.method)) return jsonError(405, "method_not_allowed", { allow: route.methods.join(", ") });

    const headers = new Headers();
    for (const name of FORWARD[route.kind]) {
      const v = req.headers.get(name);
      if (v !== null) headers.set(name, name === "user-agent" ? v.slice(0, 200) : v);
    }
    if (route.kind === "owner") {
      const c = sessionCookieOnly(req.headers.get("cookie"));
      if (c) headers.set("cookie", c);
    }
    const ip = edgeClientIp(req);
    if (ip) headers.set(CLIENT_IP_HEADER, ip);
    headers.set(PROXY_SECRET_HEADER, s.secret);

    let body: BodyInit | null = null;
    if (req.method === "POST") {
      const len = Number(req.headers.get("content-length") ?? "0");
      if (!Number.isFinite(len) || len > MAX_BODY) return jsonError(413, "payload_too_large");
      // Buffered with a cap, so a chunked body cannot stream past the limit either.
      const buf = await readCapped(req, MAX_BODY);
      if (buf === null) return jsonError(413, "payload_too_large");
      body = buf;
    }

    let upstream: Response;
    try {
      upstream = await fetcher(s.origin + path + (route.query ? url.search : ""), {
        method: req.method, headers, body, redirect: "manual", signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
      });
    } catch (e) {
      console.error("combus front: upstream failed", e instanceof Error ? e.name : "unknown");
      return jsonError(502, "upstream_unavailable");
    }

    const out = new Headers();
    for (const name of RETURN) {
      const v = upstream.headers.get(name);
      if (v !== null) out.set(name, v);
    }
    // The platform must never be able to serve HTML (or anything executable) on our origin.
    const ct = (out.get("content-type") ?? "").toLowerCase();
    if (ct && !ct.startsWith("application/json") && !ct.startsWith("text/plain") && !ct.startsWith("text/event-stream")) {
      out.set("content-type", "text/plain; charset=utf-8");
    }
    for (const c of upstream.headers.getSetCookie?.() ?? []) {
      if (route.kind === "owner" && SESSION_COOKIE_RE.test(c)) out.append("set-cookie", c);
    }
    return withSecurity(new Response(upstream.body, { status: upstream.status, headers: out }));
  }

  /** Cron Trigger keep-alive: one GET /health through the gate, retried once; never throws. */
  async function keepAlive(env: Env): Promise<{ ok: boolean; status: number | null }> {
    const s = settings(env);
    if (!s) {
      console.error("combus keep-alive: misconfigured");
      return { ok: false, status: null };
    }
    let status: number | null = null;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const r = await fetcher(s.origin + "/health", {
          headers: { [PROXY_SECRET_HEADER]: s.secret, [CLIENT_IP_HEADER]: "keepalive-cron", accept: "application/json" },
          signal: AbortSignal.timeout(15_000),
        });
        status = r.status;
        await r.body?.cancel();
        if (r.ok) {
          console.log("combus keep-alive: ok", status, "attempt", attempt);
          return { ok: true, status };
        }
      } catch (e) {
        console.warn("combus keep-alive: attempt", attempt, "failed", e instanceof Error ? e.name : "unknown");
      }
      if (attempt === 1) await new Promise((r) => setTimeout(r, 2000));
    }
    console.warn("combus keep-alive: giving up, status", status);
    return { ok: false, status };
  }

  return {
    fetch: (req: Request, env: Env, _ctx?: Ctx) =>
      handle(req, env).catch((e) => {
        console.error("combus front: error", e instanceof Error ? e.name : "unknown");
        return jsonError(500, "front_error");
      }),
    scheduled: (_controller: unknown, env: Env, ctx: Ctx) => {
      ctx.waitUntil(keepAlive(env));
    },
    keepAlive,
  };
}

async function readCapped(req: Request, max: number): Promise<Uint8Array<ArrayBuffer> | null> {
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

