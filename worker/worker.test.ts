// Worker front tests: run with "deno test" in worker/ (no network; the upstream is a stub).
import { assert, assertEquals, assertMatch } from "@std/assert";
import entry from "./src/index.ts";
import { CLIENT_IP_HEADER, createWorker, type Env, PROXY_SECRET_HEADER, settings } from "./src/front.ts";

const PUB = "https://combus.example.workers.dev";
const ORIGIN = "https://ref.supabase.co/functions/v1/combus";
const SECRET = "s".repeat(24) + crypto.randomUUID();
const ENV: Env = { PUBLIC_URL: PUB, ORIGIN_URL: ORIGIN, PROXY_SECRET: SECRET };

interface Call { url: string; init: RequestInit; headers: Headers; body: string }
function stub(respond: (c: Call) => Response | Promise<Response> = () => json({ ok: true })) {
  const calls: Call[] = [];
  const w = createWorker(async (input, init = {}) => {
    const c = { url: String(input), init, headers: new Headers(init.headers), body: init.body ? new TextDecoder().decode(init.body as Uint8Array) : "" };
    calls.push(c);
    return await respond(c);
  });
  return { w, calls, go: (path: string, init: RequestInit = {}, env: Env = ENV) => w.fetch(new Request(PUB + path, init), env) };
}
function json(v: unknown, init: ResponseInit = {}) {
  return new Response(JSON.stringify(v), { ...init, headers: { "content-type": "application/json", ...(init.headers as Record<string, string> ?? {}) } });
}
async function sha(s: string) {
  return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)))));
}

Deno.test("settings: placeholders, http, paths and short secrets are refused without echoing values", async () => {
  assert(settings(ENV));
  for (const bad of [
    { ...ENV, PUBLIC_URL: "https://combus.<your-subdomain>.workers.dev" },
    { ...ENV, PUBLIC_URL: "http://combus.example.workers.dev" },
    { ...ENV, PUBLIC_URL: PUB + "/x" },
    { ...ENV, ORIGIN_URL: "http://ref.supabase.co/functions/v1/combus" },
    { ...ENV, ORIGIN_URL: PUB + "/loop" },
    { ...ENV, PROXY_SECRET: "short" },
    { ...ENV, PROXY_SECRET: undefined },
  ]) assertEquals(settings(bad), null, JSON.stringify({ ...bad, PROXY_SECRET: "-" }));
  const { go, calls } = stub();
  const r = await go("/health", {}, { ...ENV, PROXY_SECRET: "short" });
  assertEquals(r.status, 503);
  const t = await r.text();
  assert(!t.includes("short") && !t.includes("supabase"));
  assertEquals(calls.length, 0);
});

Deno.test("pages: served locally as HTML with a hash CSP that matches exactly the inline script and style", async () => {
  const { go, calls } = stub();
  for (const p of ["/console", "/console/consent?request=abc"]) {
    const r = await go(p);
    assertEquals(r.status, 200);
    assertEquals(r.headers.get("content-type"), "text/html; charset=utf-8");
    const html = await r.text();
    const csp = r.headers.get("content-security-policy")!;
    const script = html.match(/<script>([\s\S]*)<\/script>/)![1];
    const style = html.match(/<style>([\s\S]*?)<\/style>/)![1];
    assert(csp.includes("script-src 'sha256-" + await sha(script) + "'"), csp);
    assert(csp.includes("style-src 'sha256-" + await sha(style) + "'"), csp);
    for (const d of ["default-src 'none'", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'", "connect-src 'self'", "require-trusted-types-for 'script'"]) assert(csp.includes(d), d);
    assert(!csp.includes("unsafe-inline") && !csp.includes("unsafe-eval") && !csp.includes("nonce-"));
    assert(script.startsWith("const BASE=" + JSON.stringify(PUB) + ";"));
    assertEquals(r.headers.get("strict-transport-security"), "max-age=63072000; includeSubDomains");
    assertEquals(r.headers.get("x-frame-options"), "DENY");
    assertEquals(r.headers.get("cache-control"), "no-store");
    assertEquals(r.headers.get("cross-origin-opener-policy"), "same-origin");
    assertMatch(r.headers.get("permissions-policy")!, /publickey-credentials-get=\(self\)/);
  }
  assertEquals((await go("/console", { method: "POST" })).status, 405);
  assertEquals(calls.length, 0);
});

Deno.test("route allow list: unknown paths and methods never reach the function", async () => {
  const { go, calls } = stub();
  for (const p of ["/", "/console/x", "/admin", "/functions/v1/combus/mcp", "/combus/health", "/owner", "/owner/", "/owner/a%2f..%2fmcp", "/owner/a//b",
    "/owner/UPPER", "/.well-known/security.txt", "/oauth/authorize/x", "/health/", "/mcp/"]) {
    const r = await go(p);
    assertEquals(r.status, 404, p);
    assertEquals(await r.json(), { error: "not_found" });
  }
  // Dot segments are resolved by the URL parser before routing: this is GET /mcp.
  assertEquals((await go("/owner/a/../../mcp")).status, 405);
  const g = await go("/mcp");
  assertEquals([g.status, g.headers.get("allow")], [405, "POST"]);
  assertEquals((await go("/health", { method: "POST", body: "x" })).status, 405);
  assertEquals((await go("/oauth/token")).status, 405);
  assertEquals((await go("/mcp", { method: "DELETE" })).status, 405);
  assertEquals(calls.length, 0);
  // Other hosts (preview URLs, custom routes not configured) are refused.
  const other = await stub().w.fetch(new Request("https://abc123-combus.example.workers.dev/health"), ENV);
  assertEquals(other.status, 421);
});

Deno.test("request headers: allow list per route, edge client IP, proxy secret, forged values dropped", async () => {
  const { go, calls } = stub();
  const forged = { "cf-connecting-ip": "203.0.113.9", [CLIENT_IP_HEADER]: "10.0.0.1", "x-forwarded-for": "10.0.0.2", "x-real-ip": "10.0.0.3",
    [PROXY_SECRET_HEADER]: "guess", authorization: "Bearer cbat_x", cookie: "__Host-combus_owner=cbsn_abc; other=1", "x-combus-csrf": "t",
    host: "evil.test", "x-forwarded-host": "evil.test", apikey: "k", "user-agent": "u".repeat(500) };
  await go("/health?leak=1", { headers: forged });
  let h = calls[0].headers;
  assertEquals(calls[0].url, ORIGIN + "/health");
  assertEquals(h.get(CLIENT_IP_HEADER), "203.0.113.9");
  assertEquals(h.get(PROXY_SECRET_HEADER), SECRET);
  for (const n of ["authorization", "cookie", "x-combus-csrf", "x-forwarded-for", "x-real-ip", "x-forwarded-host", "apikey", "cf-connecting-ip"]) assertEquals(h.get(n), null, n);
  assertEquals(h.get("user-agent")!.length, 200);

  await go("/mcp", { method: "POST", headers: { ...forged, "content-type": "application/json", "mcp-protocol-version": "2025-11-25" }, body: "{}" });
  h = calls[1].headers;
  assertEquals([h.get("authorization"), h.get("mcp-protocol-version"), h.get("cookie"), h.get(PROXY_SECRET_HEADER)], ["Bearer cbat_x", "2025-11-25", null, SECRET]);
  assertEquals(calls[1].body, "{}");

  await go("/owner/state", { headers: forged });
  h = calls[2].headers;
  assertEquals([h.get("cookie"), h.get("x-combus-csrf"), h.get("authorization")], ["__Host-combus_owner=cbsn_abc", "t", null]);

  await go("/oauth/authorize?response_type=code&state=x");
  assertEquals(calls[3].url, ORIGIN + "/oauth/authorize?response_type=code&state=x");
  assertEquals(calls[3].init.redirect, "manual");

  // Without CF-Connecting-IP (or with junk in it) no IP is claimed at all.
  await go("/health", { headers: { [CLIENT_IP_HEADER]: "1.2.3.4" } });
  await go("/health", { headers: { "cf-connecting-ip": "1.2.3.4<script>" } });
  assertEquals([calls[4].headers.get(CLIENT_IP_HEADER), calls[5].headers.get(CLIENT_IP_HEADER)], [null, null]);
});

Deno.test("bodies: capped by bytes actually read, also for chunked uploads", async () => {
  const { go, calls } = stub();
  assertEquals((await go("/mcp", { method: "POST", headers: { "content-length": String(300 * 1024) }, body: "x" })).status, 413);
  const big = new ReadableStream({ start(c) { for (let i = 0; i < 40; i++) c.enqueue(new Uint8Array(8 * 1024)); c.close(); } });
  assertEquals((await go("/mcp", { method: "POST", body: big })).status, 413);
  assertEquals(calls.length, 0);
});

Deno.test("responses: platform headers dropped, HTML neutralised, only our session cookie, security headers set", async () => {
  const up = new Headers({ "content-type": "text/html", "x-sb-edge": "1", server: "x", "access-control-allow-origin": "*", "content-security-policy": "default-src *",
    location: "https://client.example.test/cb?code=1", "cache-control": "public, max-age=300" });
  up.append("set-cookie", "__Host-combus_owner=cbsn_new; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=28800");
  up.append("set-cookie", "tracking=1; Path=/");
  up.append("set-cookie", "__Host-combus_owner=x; Path=/; SameSite=None; Secure");
  const { go } = stub(() => new Response("<script>alert(1)<\/script>", { status: 302, headers: up }));
  for (const [p, cookies] of [["/owner/login/verify", 1], ["/oauth/authorize?x=1", 0]] as const) {
    const r = await go(p, p.startsWith("/owner") ? { method: "POST", body: "{}" } : {});
    assertEquals(r.status, 302);
    assertEquals(r.headers.get("content-type"), "text/plain; charset=utf-8");
    assertEquals(r.headers.get("location"), "https://client.example.test/cb?code=1");
    assertEquals(r.headers.get("cache-control"), "public, max-age=300");
    for (const n of ["x-sb-edge", "server", "access-control-allow-origin"]) assertEquals(r.headers.get(n), null, n);
    assertEquals(r.headers.get("content-security-policy"), "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
    assertEquals(r.headers.getSetCookie().length, cookies, p);
    if (cookies) assert(r.headers.getSetCookie()[0].startsWith("__Host-combus_owner=cbsn_new;"));
  }
});

Deno.test("upstream failure: 502 without details", async () => {
  const { go } = stub(() => { throw new TypeError("connect refused to secret-host"); });
  const r = await go("/health");
  assertEquals(r.status, 502);
  assertEquals(await r.json(), { error: "upstream_unavailable" });
});

Deno.test("cron keep-alive: hits /health through the gate, retries once, never throws", async () => {
  let n = 0;
  const ok = stub(() => json({ ok: true }));
  assertEquals(await ok.w.keepAlive(ENV), { ok: true, status: 200 });
  assertEquals(ok.calls[0].url, ORIGIN + "/health");
  assertEquals(ok.calls[0].headers.get(PROXY_SECRET_HEADER), SECRET);
  const flaky = stub(() => (++n === 1 ? json({ error: "x" }, { status: 503 }) : json({ ok: true })));
  assertEquals(await flaky.w.keepAlive(ENV), { ok: true, status: 200 });
  assertEquals(flaky.calls.length, 2);
  const down = stub(() => { throw new TypeError("down"); });
  assertEquals(await down.w.keepAlive(ENV), { ok: false, status: null });
  assertEquals(await down.w.keepAlive({}), { ok: false, status: null });
  const waits: Promise<unknown>[] = [];
  ok.w.scheduled({}, ENV, { waitUntil: (p) => waits.push(p) });
  assertEquals(waits.length, 1);
  await Promise.all(waits);
});

Deno.test("entry module exports only the handler (the Workers runtime rejects other named exports)", async () => {
  const mod = await import("./src/index.ts");
  assertEquals(Object.keys(mod), ["default"]);
  assertEquals(typeof entry.fetch, "function");
  assertEquals(typeof entry.scheduled, "function");
});
