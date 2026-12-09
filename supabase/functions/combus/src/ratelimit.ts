import type { Sql } from "./db.ts";

/** Fixed-window counter in Postgres, so limits hold across stateless function instances.
 *  Returns true when the call is allowed. */
export async function rateLimit(sql: Sql, key: string, limit: number, windowSeconds: number): Promise<boolean> {
  const now = Date.now();
  const windowStart = new Date(Math.floor(now / (windowSeconds * 1000)) * windowSeconds * 1000).toISOString();
  const [r] = await sql`insert into combus.rate_limits (key, window_start, count) values (${key}, ${windowStart}, 1)
    on conflict (key, window_start) do update set count = combus.rate_limits.count + 1 returning count`;
  if (Math.random() < 0.01) {
    await sql`delete from combus.rate_limits where window_start < now() - interval '1 day'`;
  }
  return Number(r.count) <= limit;
}
