// The function side of the Worker front: shared-secret gate, trusted client IP, unauthenticated /health,
// and the shared console page used by both runtimes.
import { assert, assertEquals, assertThrows } from "@std/assert";
import { clientIp, createHandler, PROXY_SECRET_HEADER } from "../src/app.ts";
import { b64url, randomBytes } from "../src/crypto.ts";
import { CONSOLE_TITLE, renderPage } from "../src/page.ts";
import { freshDb, testConfig } from "./helpers.ts";

const BASE = "https://bus.example.test/functions/v1/combus";

Deno.test("config: an IP header needs a proxy secret, and the secret must be long", () => {
  assertThrows(() => testConfig({ COMBUS_CLIENT_IP_HEADER: "x-combus-client-ip" }), Error, "COMBUS_PROXY_SECRET");
  assertThrows(() => testConfig({ COMBUS_PROXY_SECRET: "short" }), Error, "too short");
  const cfg = testConfig({ COMBUS_CLIENT_IP_HEADER: "X-Combus-Client-IP", COMBUS_PROXY_SECRET: b64url(randomBytes(32)) });
  assertEquals(cfg.clientIpHeader, "x-combus-client-ip");
  assertEquals(clientIp(new Request(BASE, { headers: { "x-combus-client-ip": "203.0.113.7, 10.0.0.1" } }), cfg), "203.0.113.7");
  assertEquals(clientIp(new Request(BASE), cfg), "unknown");
  assertEquals(testConfig().proxySecret, null);
});

Deno.test("front gate: requests without the proxy secret look like a missing route; /health is public and says nothing", async () => {
  const secret = b64url(randomBytes(32));
  const db = await freshDb("front", { COMBUS_PROXY_SECRET: secret, COMBUS_CLIENT_IP_HEADER: "x-combus-client-ip", COMBUS_PUBLIC_URL: "https://combus.example.workers.dev" });
  try {
    const h = createHandler({ cfg: db.cfg, sql: db.app, bus: db.bus, oauth: db.oauth, hasher: db.hasher });
    const U = "https://ref.supabase.co/functions/v1/combus";
    for (const p of ["/health", "/.well-known/oauth-authorization-server", "/mcp"]) {
      const r = await h(new Request(U + p));
      assertEquals(r.status, 404, p);
      assertEquals(await r.json(), { error: "not_found" });
    }
    assertEquals((await h(new Request(U + "/health", { headers: { [PROXY_SECRET_HEADER]: secret + "x" } }))).status, 404);
    const ok = await h(new Request(U + "/health", { headers: { [PROXY_SECRET_HEADER]: secret, "x-combus-client-ip": "198.51.100.1" } }));
    assertEquals(ok.status, 200);
    assertEquals(await ok.text(), JSON.stringify({ ok: true }));
    assertEquals(ok.headers.get("cache-control"), "no-store");
    // Per-IP limit: 30 a minute from one address, other addresses unaffected.
    let last = 200;
    for (let i = 0; i < 31; i++) last = (await h(new Request(U + "/health", { headers: { [PROXY_SECRET_HEADER]: secret, "x-combus-client-ip": "198.51.100.2" } }))).status;
    assertEquals(last, 429);
    assertEquals((await h(new Request(U + "/health", { headers: { [PROXY_SECRET_HEADER]: secret, "x-combus-client-ip": "198.51.100.3" } }))).status, 200);
    // Discovery uses the public (Worker) origin, never the function host.
    const meta = await (await h(new Request(U + "/.well-known/oauth-authorization-server", { headers: { [PROXY_SECRET_HEADER]: secret } }))).json();
    assertEquals(meta.issuer, "https://combus.example.workers.dev");
    assertEquals(db.cfg.rpId, "combus.example.workers.dev");
    assert(db.cfg.htmlAllowed);
  } finally {
    await db.close();
  }
});

Deno.test("console page: one script and one style, no way for the base URL to close the script element", () => {
  const p = renderPage(CONSOLE_TITLE, "https://combus.example.workers.dev");
  assertEquals(p.html.split("<script").length, 2);
  assertEquals(p.html.split("<style").length, 2);
  assert(!p.script.toLowerCase().includes("</script"));
  assert(!p.style.toLowerCase().includes("</style"));
  assert(p.html.includes("<script>" + p.script + "</script>"));
  assert(!p.html.includes("nonce="));
  const evil = renderPage("x", "https://a.test/</script><script>alert(1)//");
  assert(!evil.script.includes("</script"));
  assert(renderPage("x", "https://a.test", "abc").html.includes("<script nonce='abc'>"));
});
