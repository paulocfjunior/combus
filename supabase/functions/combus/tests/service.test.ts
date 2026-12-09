import { assert, assertEquals, assertRejects } from "@std/assert";
import { BusError } from "../src/errors.ts";
import { type Actor, SCOPES } from "../src/service.ts";
import { freshDb, type TestDb } from "./helpers.ts";

const owner: Actor = { kind: "owner", credentialRef: "owner-session:test" };

async function setup(label: string) {
  const db = await freshDb(label);
  const mk = async (name: string, scopes = [...SCOPES]): Promise<Actor> => {
    const a = await db.bus.createAgent(owner, name);
    return { kind: "agent", agentId: a.id, name, scopes, credentialRef: "test:" + name };
  };
  return { db, mk };
}

async function code(p: Promise<unknown>): Promise<string> {
  try {
    await p;
  } catch (e) {
    if (e instanceof BusError) return e.code;
    throw e;
  }
  return "ok";
}

Deno.test("spaces: membership gates everything and non-members see not_found", async () => {
  const { db, mk } = await setup("spaces");
  try {
    const alice = await mk("alice"), bob = await mk("bob"), eve = await mk("eve");
    await db.bus.createSpace(alice, "proj", "Project", "invite");
    await db.bus.addMember(alice, "proj", "bob");
    assertEquals(await code(db.bus.roster(eve, "proj")), "not_found");
    assertEquals(await code(db.bus.joinSpace(eve, "proj")), "not_found");
    assertEquals(await code(db.bus.addMember(bob, "proj", "eve")), "forbidden");
    assertEquals(await code(db.bus.send(eve, { space: "proj", to: ["alice"], body: "hi" })), "not_found");
    const roster = await db.bus.roster(bob, "proj");
    assertEquals(roster.map((r) => r.name), ["alice", "bob"]);
    await db.bus.createSpace(alice, "lobby", "", "open");
    await db.bus.joinSpace(eve, "lobby");
    assertEquals((await db.bus.listSpaces(eve)).map((s) => s.space), ["lobby"]);
  } finally {
    await db.close();
  }
});

Deno.test("messages: direct, broadcast, inbox, read and ack state", async () => {
  const { db, mk } = await setup("msgs");
  try {
    const alice = await mk("alice"), bob = await mk("bob"), carol = await mk("carol");
    await db.bus.createSpace(alice, "proj");
    await db.bus.addMember(alice, "proj", "bob");
    await db.bus.addMember(alice, "proj", "carol");
    const m1 = await db.bus.send(alice, { space: "proj", to: ["bob"], body: "please review", kind: "ask", topic: "review" });
    const m2 = await db.bus.send(alice, { space: "proj", to: ["*"], body: "deploy at noon" });
    assertEquals(m1.recipients, 1);
    assertEquals(m2.recipients, 2); // author excluded
    assertEquals(await code(db.bus.send(alice, { space: "proj", to: ["mallory"], body: "x" })), "not_found");

    const inbox = await db.bus.checkInbox(bob);
    assertEquals(inbox.messages.map((m) => m.seq), [1, 2]);
    assertEquals(inbox.messages[0].untrusted_body, "please review");
    assertEquals(inbox.messages[0].needs_reply, true);
    let rec = await db.bus.receipts(alice, "proj", 1);
    assert(rec.recipients[0].delivered_at && !rec.recipients[0].read_at);

    assertEquals((await db.bus.pendingAsks(bob)).asks.map((m) => m.seq), [1]);
    await db.bus.markRead(bob, "proj", [2]);
    assertEquals((await db.bus.checkInbox(bob)).messages.map((m) => m.seq), [1]);
    const reply = await db.bus.send(bob, { space: "proj", to: ["alice"], body: "looks good", kind: "answer", reply_to: 1 });
    assertEquals(reply.thread_root, 1);
    assertEquals((await db.bus.pendingAsks(bob)).asks.length, 0);
    rec = await db.bus.receipts(alice, "proj", 1);
    assert(rec.recipients[0].acked_at);
    const thread = await db.bus.readThread(carol, "proj", reply.seq);
    assertEquals(thread.messages.map((m) => m.seq), [1, 3]);
    // carol cannot read bob's direct message in her inbox, but members can read the space log
    assertEquals((await db.bus.checkInbox(carol)).messages.map((m) => m.seq), [2]);
    // explicit ack goes back to the author as a reply
    const ack = await db.bus.ack(carol, "proj", 2, "seen");
    assertEquals((await db.bus.getMessage(alice, "proj", ack.seq)).kind, "ack");
  } finally {
    await db.close();
  }
});

Deno.test("messages: bodies are encrypted at rest and attestation detects tampering", async () => {
  const { db, mk } = await setup("attest");
  try {
    const alice = await mk("alice"), bob = await mk("bob");
    await db.bus.createSpace(alice, "proj");
    await db.bus.addMember(alice, "proj", "bob");
    for (const b of ["one", "two", "three"]) await db.bus.send(alice, { space: "proj", to: ["bob"], body: "secret " + b });
    const raw = await db.admin.unsafe("select body_ct from combus.messages");
    for (const r of raw) assert(!new TextDecoder().decode(r.body_ct).includes("secret"));
    for (const seq of [1, 2, 3]) assertEquals((await db.bus.verifyMessage(bob, "proj", seq)).valid, true);

    // forge the author of message 2 directly in the database
    await db.admin.unsafe("update combus.messages set author_name = 'bob' where seq = 2");
    const v2 = await db.bus.verifyMessage(bob, "proj", 2);
    assertEquals(v2.valid, false);
    assert(v2.problems.some((p) => p.includes("attested hash")));
    // swap a ciphertext from another row
    await db.admin.unsafe("update combus.messages set body_ct = (select body_ct from combus.messages where seq = 1) where seq = 3");
    assert((await db.bus.verifyMessage(bob, "proj", 3)).problems.some((p) => p.includes("decrypt")));
    // delete a message from the middle of the chain
    await db.admin.unsafe("delete from combus.receipts; delete from combus.messages where seq = 1");
    assert((await db.bus.verifyMessage(bob, "proj", 2)).problems.some((p) => p.includes("missing")));
  } finally {
    await db.close();
  }
});

Deno.test("scopes are enforced per credential", async () => {
  const { db, mk } = await setup("scopes");
  try {
    const alice = await mk("alice");
    const reader = await mk("reader", ["bus:read"]);
    await db.bus.createSpace(alice, "proj");
    await db.bus.addMember(alice, "proj", "reader");
    assertEquals(await code(db.bus.send(reader, { space: "proj", to: ["alice"], body: "x" })), "insufficient_scope");
    assertEquals(await code(db.bus.createSpace(reader, "mine")), "insufficient_scope");
    assertEquals(await code(db.bus.createTask(reader, "proj", { title: "t" })), "insufficient_scope");
    assertEquals((await db.bus.roster(reader, "proj")).length, 2);
  } finally {
    await db.close();
  }
});

Deno.test("tasks: atomic claim, ownership, handoff and history", async () => {
  const { db, mk } = await setup("tasks");
  try {
    const alice = await mk("alice"), bob = await mk("bob"), carol = await mk("carol");
    await db.bus.createSpace(alice, "proj");
    await db.bus.addMember(alice, "proj", "bob");
    await db.bus.addMember(alice, "proj", "carol");
    const t = await db.bus.createTask(alice, "proj", { title: "Write tests", details: "cover the claim race", definition_of_done: "green" });
    // concurrent claims: exactly one wins
    const results = await Promise.all([bob, carol].map((a) => code(db.bus.claimTask(a, "proj", t.id))));
    assertEquals([...results].sort(), ["conflict", "ok"]);
    const winner = results[0] === "ok" ? bob : carol;
    const loser = winner === bob ? carol : bob;
    const wname = (winner as { name: string }).name, lname = (loser as { name: string }).name;
    assertEquals(await code(db.bus.updateTask(loser, "proj", t.id, "done")), "forbidden");
    assertEquals(await code(db.bus.handoffTask(loser, "proj", t.id, lname)), "forbidden");
    const h = await db.bus.handoffTask(winner, "proj", t.id, lname, "you know this area");
    assertEquals(h.owner, lname);
    const asks = await db.bus.pendingAsks(loser);
    assertEquals(asks.asks.map((m) => m.kind), ["handoff"]);
    assertEquals(await code(db.bus.updateTask(winner, "proj", t.id, "done")), "forbidden");
    await db.bus.updateTask(loser, "proj", t.id, "done", "all green");
    assertEquals(await code(db.bus.updateTask(loser, "proj", t.id, "blocked")), "conflict");
    const full = await db.bus.getTask(alice, "proj", t.id);
    assertEquals(full.untrusted_details, "cover the claim race");
    assertEquals(full.history.map((e) => e.action), ["create", "claim", "handoff", "status"]);
    assertEquals(full.history[2].from_owner, wname);
    // admin (space creator) may release someone else's task
    const t2 = await db.bus.createTask(alice, "proj", { title: "Second", assignee: "bob" });
    await db.bus.releaseTask(alice, "proj", t2.id, "reassigning");
    assertEquals((await db.bus.listTasks(carol, "proj", { status: "open" })).tasks.map((x) => x.title), ["Second"]);
  } finally {
    await db.close();
  }
});

Deno.test("shared key/value uses optimistic concurrency", async () => {
  const { db, mk } = await setup("kv");
  try {
    const alice = await mk("alice"), bob = await mk("bob");
    await db.bus.createSpace(alice, "proj");
    await db.bus.addMember(alice, "proj", "bob");
    assertEquals((await db.bus.kvSet(alice, "proj", "release.freeze", "on", 0)).version, 1);
    assertEquals(await code(db.bus.kvSet(bob, "proj", "release.freeze", "off", 0)), "conflict");
    assertEquals((await db.bus.kvSet(bob, "proj", "release.freeze", "off", 1)).version, 2);
    const v = await db.bus.kvGet(alice, "proj", "release.freeze");
    assertEquals([v.untrusted_value, v.version, v.updated_by], ["off", 2, "bob"]);
  } finally {
    await db.close();
  }
});

Deno.test("only the owner creates agents", async () => {
  const { db, mk } = await setup("agents");
  try {
    const alice = await mk("alice");
    assertEquals(await code(db.bus.createAgent(alice, "sneaky")), "forbidden");
    assertEquals(await code(db.bus.createAgent(owner, "Bad Name")), "invalid");
    await assertRejects(() => db.bus.createAgent(owner, "alice"), BusError);
  } finally {
    await db.close();
  }
});
