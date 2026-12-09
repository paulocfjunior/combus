import postgres from "postgres";

export type Sql = postgres.Sql;
export type Tx = postgres.TransactionSql;

/** Connect as the least-privileged application role. prepare:false keeps us compatible
 *  with transaction-mode connection poolers.
 *
 *  max_pipeline: 1 sends at most one query at a time on each connection. postgres.js
 *  otherwise pipelines concurrent queries (Promise.all, overlapping requests) onto one
 *  connection, and Supavisor in transaction mode (the Supabase pooler on port 6543) can
 *  lose the replies to pipelined queries, so they never resolve and the request hangs
 *  until the platform kills it (porsager/postgres#970, #1297, supabase/supavisor#1239). */
export function connect(url: string | postgres.Options<Record<string, never>>, max = 3): Sql {
  const opts: postgres.Options<Record<string, never>> = {
    prepare: false,
    max,
    max_pipeline: 1,
    idle_timeout: 20,
    connect_timeout: 10,
    onnotice: () => {},
  };
  return typeof url === "string" ? postgres(url, opts) : postgres({ ...opts, ...url });
}
