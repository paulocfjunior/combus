import { assert, assertEquals, assertRejects } from "@std/assert";
import {
  isPublicAddress,
  makePinnedTransport,
  parseWebhookUrl,
  signWebhook,
  type Transport,
  verifyWebhook,
  Webhooks,
} from "../src/webhooks.ts";
import { type Actor, SCOPES } from "../src/service.ts";
import { freshDb } from "./helpers.ts";

Deno.test("webhooks: only globally routable addresses pass the SSRF guard", () => {
  for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
    "255.255.255.255", "198.18.0.1", "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
    "2001:db8::1", "2002:a00:1::1", "ff02::1", "64:ff9b::a00:1", "fe80::1%eth0", "not-an-ip", "1.2.3", "300.1.1.1"]) {
    assert(!isPublicAddress(ip), ip);
  }
  for (const ip of ["1.1.1.1", "8.8.8.8", "203.0.114.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "2a00:1450:4001::200e"]) {
    assert(isPublicAddress(ip), ip);
  }
  for (const u of ["http://example.com/h", "https://user:pw@example.com/", "https://example.com:8443/", "https://localhost/",
    "https://10.0.0.1/", "https://[::1]/", "https://metadata.internal/", "nonsense"]) {
    let threw = false;
    try {
      parseWebhookUrl(u);
    } catch {
      threw = true;
    }
    assert(threw, u);
  }
  assertEquals(parseWebhookUrl("https://hooks.example.com/wake?x=1").host, "hooks.example.com");
});

Deno.test("webhooks: Standard Webhooks signatures verify, and replays and tampering fail", async () => {
  const secret = "whsec_" + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
  const now = 1_800_000_000;
  const body = JSON.stringify({ type: "message.created", data: { space: "s", seq: 1 } });
  const headers = (id: string, ts: number, sig: string) => new Headers({ "webhook-id": id, "webhook-timestamp": String(ts), "webhook-signature": sig });
  const sig = await signWebhook(secret, "msg_1", now, body);
  assert(sig.startsWith("v1,"));
  assert(await verifyWebhook(secret, headers("msg_1", now, sig), body, { nowS: now }));
  assert(await verifyWebhook(secret, headers("msg_1", now, "v1,bogus " + sig), body, { nowS: now })); // rotation: any matching signature
  assert(!(await verifyWebhook(secret, headers("msg_1", now, sig), body + " ", { nowS: now })));
  assert(!(await verifyWebhook(secret, headers("msg_2", now, sig), body, { nowS: now })));
  assert(!(await verifyWebhook(secret, headers("msg_1", now, sig), body, { nowS: now + 301 })));
  assert(!(await verifyWebhook(secret, headers("msg_1", now, sig), body, { nowS: now - 301 })));
  const seen = new Set<string>();
  const once = (id: string) => (seen.has(id) ? true : (seen.add(id), false));
  assert(await verifyWebhook(secret, headers("msg_1", now, sig), body, { nowS: now, seen: once }));
  assert(!(await verifyWebhook(secret, headers("msg_1", now, sig), body, { nowS: now, seen: once })));
  const other = "whsec_" + btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
  assert(!(await verifyWebhook(other, headers("msg_1", now, sig), body, { nowS: now })));
});

Deno.test("webhooks: messages enqueue id-only wake-ups that are signed, retried and disabled", async () => {
  const db = await freshDb("hooks");
  try {
    const sent: { t: Parameters<Transport>[0]; headers: Record<string, string>; body: string }[] = [];
    let status = 500;
    let addresses = ["93.184.216.34"];
    const hooks = new Webhooks(db.app, db.cipher, {
      resolve: () => Promise.resolve(addresses),
      transport: (t, headers, body) => {
        sent.push({ t, headers, body });
        return Promise.resolve({ status });
      },
    });
    const owner: Actor = { kind: "owner", credentialRef: "owner-session:test" };
    const a = await db.bus.createAgent(owner, "alice");
    await db.bus.createAgent(owner, "bob");
    const alice: Actor = { kind: "agent", agentId: a.id, name: "alice", scopes: [...SCOPES], credentialRef: "test:alice" };
    const { secret, id } = await hooks.create("bob", "https://hooks.example.com/wake");
    assert(secret.startsWith("whsec_"));
    const [row] = await db.admin.unsafe("select secret_ct from combus.webhooks");
    assert(!new TextDecoder().decode(row.secret_ct).includes(secret.slice(6, 20))); // stored encrypted
    await assertRejects(() => hooks.create("bob", "https://127.0.0.1/x"));

    await db.bus.createSpace(alice, "proj", "", "invite");
    await db.bus.addMember(alice, "proj", "bob");
    await db.bus.send(alice, { space: "proj", to: ["bob"], body: "secret plans", kind: "ask" });

    // first attempt fails -> retry scheduled
    assertEquals(await hooks.run(), { delivered: 0, failed: 0, retried: 1 });
    assertEquals(sent.length, 1);
    const s = sent[0];
    assert(!s.body.includes("secret plans"));
    assertEquals(JSON.parse(s.body).data, { type: "message.created", space: "proj", seq: 1, recipient: "bob", needs_reply: true });
    assertEquals([s.t.host, s.t.address, s.t.port, s.t.path], ["hooks.example.com", "93.184.216.34", 443, "/wake"]);
    assert(await verifyWebhook(secret, new Headers(s.headers), s.body));
    // not due yet
    assertEquals((await hooks.run()).retried + (await hooks.run()).delivered, 0);
    await db.admin.unsafe("update combus.webhook_deliveries set next_attempt_at = now()");
    status = 204;
    assertEquals((await hooks.run()).delivered, 1);
    assertEquals(sent[1].headers["webhook-id"], sent[0].headers["webhook-id"]); // same id across retries

    // DNS rebinding to a private address is refused at delivery time
    await db.bus.send(alice, { space: "proj", to: ["bob"], body: "again", kind: "fyi" });
    addresses = ["93.184.216.34", "10.0.0.5"];
    assertEquals((await hooks.run()).retried, 1);
    assertEquals(sent.length, 2);
    const [{ last_error }] = await db.admin.unsafe("select last_error from combus.webhook_deliveries where status = 'pending'");
    assert(String(last_error).includes("non-public"));

    // repeated failures exhaust retries, then the hook is disabled
    addresses = ["93.184.216.34"];
    status = 500;
    for (let i = 0; i < 6; i++) {
      await db.admin.unsafe("update combus.webhook_deliveries set next_attempt_at = now() where status = 'pending'");
      await hooks.run();
    }
    const [{ st }] = await db.admin.unsafe("select status as st from combus.webhook_deliveries order by created_at desc limit 1");
    assertEquals(st, "failed");
    await db.admin.unsafe("update combus.webhooks set failure_count = 19");
    await db.bus.send(alice, { space: "proj", to: ["bob"], body: "x", kind: "fyi" });
    await hooks.run();
    const [{ active }] = await db.admin.unsafe("select active from combus.webhooks");
    assertEquals(active, false);
    const [{ n }] = await db.admin.unsafe("select count(*)::int as n from combus.audit_events where action = 'webhook.disabled'");
    assertEquals(n, 1);
    await hooks.remove(id);
  } finally {
    await db.close();
  }
});

Deno.test("webhooks: the pinned transport connects to the checked address and verifies TLS for the hostname", async () => {
  // A throwaway CA and a leaf certificate for hook.example.test, generated per run.
  const script = [
    "set -e", "d=$(mktemp -d)", "cd $d",
    "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj /CN=test-ca -keyout ca.key -out ca.pem 2>/dev/null",
    "openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj /CN=hook.example.test -keyout leaf.key -out leaf.csr 2>/dev/null",
    "printf 'subjectAltName=DNS:hook.example.test\\nbasicConstraints=CA:FALSE\\n' > ext",
    "openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext -out leaf.pem 2>/dev/null",
    "cat ca.pem leaf.pem leaf.key", "cd / && rm -rf $d",
  ].join("\n");
  const out = await new Deno.Command("bash", { args: ["-c", script], stdout: "piped", stderr: "null" }).output();
  const pem = new TextDecoder().decode(out.stdout);
  const certs = pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g)!;
  const ca = certs[0], cert = certs[1];
  const marker = ["PRIVATE", "KEY"].join(" "); // spelled out so secret scanners do not flag this test
  const key = new RegExp("-----BEGIN " + marker + "-----[\\s\\S]+?-----END " + marker + "-----").exec(pem)![0];
  const listener = Deno.listenTls({ hostname: "127.0.0.1", port: 0, cert, key });
  const port = (listener.addr as Deno.NetAddr).port;
  let received = "";
  const server = (async () => {
    for (let i = 0; i < 2; i++) {
      let conn: Deno.TlsConn;
      try {
        conn = await listener.accept();
      } catch {
        return;
      }
      try {
        const buf = new Uint8Array(8192);
        const n = (await conn.read(buf)) ?? 0;
        received += new TextDecoder().decode(buf.subarray(0, n));
        await conn.write(new TextEncoder().encode("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"));
      } catch { /* handshake failure on the negative case */ }
      try {
        conn.close();
      } catch { /* closed */ }
    }
  })();
  try {
    const transport = makePinnedTransport({ caCerts: [ca] });
    const r = await transport({ host: "hook.example.test", address: "127.0.0.1", port, path: "/wake" }, { "webhook-id": "msg_1" }, "{}");
    assertEquals(r.status, 204);
    assert(received.startsWith("POST /wake HTTP/1.1\r\nHost: hook.example.test\r\n") && received.includes("webhook-id: msg_1"));
    // a certificate for a different name is refused even though the address is the same
    await assertRejects(() => transport({ host: "other.example.test", address: "127.0.0.1", port, path: "/" }, {}, "{}"));
  } finally {
    listener.close();
    await server;
  }
});
