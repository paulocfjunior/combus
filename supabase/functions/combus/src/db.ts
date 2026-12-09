import postgres from "postgres";

export type Sql = postgres.Sql;
export type Tx = postgres.TransactionSql;

/** Connect as the least-privileged application role. prepare:false keeps us compatible
 *  with transaction-mode connection poolers. */
export function connect(url: string | postgres.Options<Record<string, never>>, max = 3): Sql {
  const opts: postgres.Options<Record<string, never>> = {
    prepare: false,
    max,
    idle_timeout: 20,
    connect_timeout: 10,
    onnotice: () => {},
  };
  return typeof url === "string" ? postgres(url, opts) : postgres({ ...opts, ...url });
}
