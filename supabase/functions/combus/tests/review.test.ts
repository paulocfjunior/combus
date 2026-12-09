import { assert, assertEquals } from "@std/assert";
import { createHandler } from "../src/app.ts";
import { BusError } from "../src/errors.ts";
import { type Actor, SCOPES } from "../src/service.ts";
import { freshDb } from "./helpers.ts";

// Regression tests for the review fixes: idempotent sends, open-ask tracking, inbox
// mark_read, task ordering, notes and row locking, and the MCP body cap.
const owner: Actor = { kind: "owner", credentialRef: "owner-session:test" };

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BusError) return e.code;
    throw e;
  }
  return "ok";
}

async function setup(label: string, cfg: Record<string, string> = {}) {
  const db = await freshDb(label, cfg);
  const mk = async (name: string): Promise<Actor> => {
    const a = await db.bus.createAgent(owner, name);
    return { kind: "agent", agentId: a.id, name, scopes: [...SCOPES], credentialRef: "test:" + name };
  };
  const alice = await mk("alice"), bob = await mk("bob");
  await db.bus.createSpace(alice, "proj");
  await db.bus.addMember(alice, "proj", "bob");
  return { db, alice, bob };
}

Deno.test("review: a retried send with the same idempotency key posts once and keeps the chain intact", async () => {
  const { db, alice, bob } = await setup("rv_idem");
  try {
    const a = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "once", idempotency_key: "retry-key-0001" });
    const b = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "once", idempotency_key: "retry-key-0001" });
    assertEquals(b.duplicate, true);
    assertEquals(b.seq, a.seq);
    // the same key from another author is independent
    const c = await db.bus.send(bob, { space: "proj", to: ["alice"], body: "mine", idempotency_key: "retry-key-0001" });
    assertEquals(c.duplicate, false);
    const d = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "next" });
    assertEquals(d.seq, c.seq + 1);
    assertEquals((await db.bus.verifyMessage(bob, "proj", d.seq)).valid, true);
    assertEquals((await db.bus.checkInbox(bob)).messages.length, 2);
    assertEquals(await code(db.bus.send(alice, { space: "proj", to: ["bob"], body: "x", idempotency_key: "bad key" })), "invalid");
    // concurrent retries still post once
    const both = await Promise.all([1, 2, 3].map(() =>
      db.bus.send(alice, { space: "proj", to: ["bob"], body: "race", idempotency_key: "race-key-0001" })));
    assertEquals(new Set(both.map((x) => x.seq)).size, 1);
    assertEquals(both.filter((x) => !x.duplicate).length, 1);
  } finally {
    await db.close();
  }
});

Deno.test("review: pending asks clear on reply or ack, and inbox can mark read in one call", async () => {
  const { db, alice, bob } = await setup("rv_asks");
  try {
    const q1 = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "q1?", kind: "ask" });
    const q2 = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "q2?", kind: "ask" });
    await db.bus.send(alice, { space: "proj", to: ["bob"], body: "fyi" });
    assertEquals((await db.bus.pendingAsks(bob)).asks.map((m) => m.seq), [q1.seq, q2.seq]);
    await db.bus.send(bob, { space: "proj", to: ["alice"], body: "a1", kind: "answer", reply_to: q1.seq });
    await db.bus.ack(bob, "proj", q2.seq);
    assertEquals((await db.bus.pendingAsks(bob)).asks.length, 0);
    const first = await db.bus.checkInbox(alice, { mark_read: true });
    assertEquals(first.messages.length, 2);
    assertEquals((await db.bus.checkInbox(alice)).messages.length, 0);
    const r = await db.bus.receipts(alice, "proj", first.messages[0].seq);
    assert(r.recipients[0].read_at && r.recipients[0].delivered_at);
  } finally {
    await db.close();
  }
});

Deno.test("review: task_list shows recent activity first with paging, notes land in history", async () => {
  const { db, alice, bob } = await setup("rv_tasks");
  try {
    const ids: string[] = [];
    for (let i = 0; i < 4; i++) ids.push((await db.bus.createTask(alice, "proj", { title: "t" + i })).id);
    await db.bus.claimTask(bob, "proj", ids[0]);
    const page = await db.bus.listTasks(bob, "proj", { limit: 2 });
    assertEquals(page.tasks[0].id, ids[0]);
    assertEquals(page.tasks.length, 2);
    assertEquals(page.more, true);
    await db.bus.noteTask(alice, "proj", ids[0], "found the cause");
    const t = await db.bus.getTask(bob, "proj", ids[0]);
    assertEquals(t.history.at(-1)!.action, "note");
    assertEquals(await code(db.bus.noteTask(alice, "proj", ids[0], "")), "invalid");
  } finally {
    await db.close();
  }
});

Deno.test("review: a task write re-checks ownership under a row lock", async () => {
  const { db, alice, bob } = await setup("rv_race");
  try {
    const carolId = (await db.bus.createAgent(owner, "carol")).id;
    await db.bus.addMember(alice, "proj", "carol");
    const { id } = await db.bus.createTask(alice, "proj", { title: "contested", assignee: "bob" });
    // Another writer holds the row and moves ownership to carol while bob tries to release it.
    const other = await db.admin.reserve();
    try {
      await other`begin`;
      await other`select 1 from combus.tasks where id = ${id} for update`;
      const release = code(db.bus.releaseTask(bob, "proj", id));
      await new Promise((r) => setTimeout(r, 200));
      await other`update combus.tasks set owner_agent_id = ${carolId}, version = version + 1 where id = ${id}`;
      await other`commit`;
      // Without the lock bob would have passed the ownership check on stale data and released carol's task.
      assertEquals(await release, "forbidden");
    } finally {
      other.release();
    }
    const t = await db.bus.getTask(alice, "proj", id);
    assertEquals(t.owner, "carol");
  } finally {
    await db.close();
  }
});

Deno.test("review: MCP body cap holds without Content-Length (chunked)", async () => {
  const { db } = await setup("rv_body", { COMBUS_AGENT_KEYS_ENABLED: "true" });
  try {
    const h = createHandler({ cfg: db.cfg, sql: db.app, bus: db.bus, oauth: db.oauth, hasher: db.hasher });
    const { key } = await db.oauth.mintAgentKey("alice", ["bus:read"], "test", 1);
    const big = new TextEncoder().encode(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { pad: "x".repeat(70_000) } }));
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        for (let i = 0; i < big.length; i += 8192) c.enqueue(big.slice(i, i + 8192));
        c.close();
      },
    });
    const res = await h(new Request("https://bus.example.test/functions/v1/combus/mcp", {
      method: "POST", body: stream,
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream", authorization: "Bearer " + key },
    }));
    assertEquals(res.status, 413);
    await res.body?.cancel();
  } finally {
    await db.close();
  }
});

Deno.test("review: a burst of messages queues one wake-up per webhook until it is attempted", async () => {
  const { db, alice, bob } = await setup("rv_coalesce");
  try {
    const bobId = bob.kind === "agent" ? bob.agentId : "";
    await db.admin`insert into combus.webhooks (agent_id, url, secret_ct, secret_key_id) values (${bobId}, 'https://hooks.example.test/w', '\\x00'::bytea, 'k1')`;
    const sends = [];
    for (let i = 0; i < 5; i++) sends.push(await db.bus.send(alice, { space: "proj", to: ["bob"], body: "m" + i }));
    assertEquals(sends.map((x) => x.webhooks), [1, 0, 0, 0, 0]);
    // once the queued wake-up has been attempted, the next message queues a fresh one
    await db.admin`update combus.webhook_deliveries set attempts = 1`;
    assertEquals((await db.bus.send(alice, { space: "proj", to: ["bob"], body: "later" })).webhooks, 1);
    const [{ n }] = await db.admin`select count(*)::int as n from combus.webhook_deliveries`;
    assertEquals(n, 2);
  } finally {
    await db.close();
  }
});
