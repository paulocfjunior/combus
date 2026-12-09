import type { Sql } from "./db.ts";

/** Deletes expired short-lived rows so the free database tier does not fill with dead data.
 *  Append-only history (messages, task events, audit) is never touched here. */
export async function purgeExpired(sql: Sql): Promise<Record<string, number>> {
  const out: Record<string, number> = {};
  const run = async (name: string, q: PromiseLike<{ length: number }>) => {
    out[name] = (await q).length;
  };
  await run("webauthn_challenges", sql`delete from combus.webauthn_challenges where expires_at < now() - interval '1 hour' returning 1`);
  await run("owner_bootstrap", sql`delete from combus.owner_bootstrap where expires_at < now() - interval '1 day' returning 1`);
  await run("owner_sessions", sql`delete from combus.owner_sessions where expires_at < now() - interval '1 day' or revoked_at < now() - interval '1 day' returning 1`);
  await run("oauth_codes", sql`delete from combus.oauth_codes where expires_at < now() - interval '1 day' returning 1`);
  await run("oauth_tokens", sql`delete from combus.oauth_tokens where expires_at < now() - interval '1 day' returning 1`);
  await run("oauth_requests", sql`delete from combus.oauth_requests where expires_at < now() - interval '1 day' returning 1`);
  await run("pending_clients", sql`delete from combus.oauth_clients c where c.status = 'pending' and c.pending_expires_at < now()
    and not exists (select 1 from combus.oauth_requests r where r.client_id = c.id)
    and not exists (select 1 from combus.oauth_grants g where g.client_id = c.id) returning 1`);
  await run("webhook_deliveries", sql`delete from combus.webhook_deliveries where status <> 'pending' and created_at < now() - interval '14 days' returning 1`);
  await run("rate_limits", sql`delete from combus.rate_limits where window_start < now() - interval '1 day' returning 1`);
  return out;
}
