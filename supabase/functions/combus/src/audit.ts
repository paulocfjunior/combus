import { canonicalJson, sha256 } from "./crypto.ts";
import type { Sql, Tx } from "./db.ts";

/** Append a hash-chained audit event. Never pass secrets or message bodies in detail. */
export async function audit(
  sql: Sql | Tx,
  actor: string,
  action: string,
  target: string | null,
  detail: Record<string, unknown> = {},
  ipHash: Uint8Array | null = null,
): Promise<void> {
  const run = async (tx: Tx) => {
    // Serialise appends so the chain has one head.
    await tx`select pg_advisory_xact_lock(7001)`;
    const [last] = await tx`select hash from combus.audit_events order by id desc limit 1`;
    const prev: Uint8Array | null = last ? new Uint8Array(last.hash) : null;
    const at = new Date().toISOString();
    const body = canonicalJson({ at, actor, action, target, detail, prev: prev ? Array.from(prev) : null });
    const hash = await sha256(body);
    await tx`insert into combus.audit_events (at, actor, action, target, ip_hash, detail, prev_hash, hash)
             values (${at}, ${actor}, ${action}, ${target}, ${ipHash}, ${tx.json(detail as never)}, ${prev}, ${hash})`;
  };
  if ("savepoint" in sql) await run(sql as Tx);
  else await (sql as Sql).begin(run);
}
