// Test harness: a throwaway database on a LOCAL Postgres, migrated with the real
// migration files, and a connection as the least-privileged combus_app role.
// Needs COMBUS_TEST_PGHOST (a unix socket directory or host) and optionally
// COMBUS_TEST_PGPORT / COMBUS_TEST_PGUSER. Never point this at production.
import postgres from "postgres";
import { Attestor, b64url, DataCipher, randomBytes, toB64 } from "../src/crypto.ts";
import { connect, type Sql } from "../src/db.ts";
import { Bus } from "../src/service.ts";

const host = Deno.env.get("COMBUS_TEST_PGHOST");
if (!host) throw new Error("set COMBUS_TEST_PGHOST to a local test Postgres");
const port = Number(Deno.env.get("COMBUS_TEST_PGPORT") ?? 5432);
const user = Deno.env.get("COMBUS_TEST_PGUSER") ?? "postgres";
const migrationsDir = new URL("../../../migrations/", import.meta.url);

export interface TestDb {
  admin: Sql;
  app: Sql;
  bus: Bus;
  cipher: DataCipher;
  attestor: Attestor;
  dbName: string;
  appPassword: string;
  close(): Promise<void>;
}

async function psql(db: string, file: string) {
  const out = await new Deno.Command("psql", {
    args: ["-h", host!, "-p", String(port), "-U", user, "-d", db, "-qAt", "-v", "ON_ERROR_STOP=1", "-f", file],
    stdout: "piped", stderr: "piped",
  }).output();
  if (!out.success) throw new Error("migration failed: " + new TextDecoder().decode(out.stderr));
}

export async function freshDb(label: string): Promise<TestDb> {
  const dbName = "combus_t_" + label.replace(/[^a-z0-9_]/g, "_") + "_" + b64url(randomBytes(4)).toLowerCase().replace(/[^a-z0-9]/g, "x");
  const root = postgres({ host, port, user, database: "postgres", onnotice: () => {} });
  await root.unsafe("create database " + dbName);
  await root.end();
  const admin = postgres({ host, port, user, database: dbName, onnotice: () => {}, max: 2 });
  await admin.unsafe("do $$ begin if not exists (select 1 from pg_roles where rolname='anon') then create role anon nologin; end if; " +
    "if not exists (select 1 from pg_roles where rolname='authenticated') then create role authenticated nologin; end if; end $$;");
  const files = [...Deno.readDirSync(migrationsDir)].map((e) => e.name).filter((n) => n.endsWith(".sql")).sort();
  for (const f of files) await psql(dbName, new URL(f, migrationsDir).pathname);
  // A random per-run password for the local app role; never a fixed value.
  const appPassword = b64url(randomBytes(18));
  await admin.unsafe("alter role combus_app with login password '" + appPassword + "'");
  const app = connect({ host, port, user: "combus_app", pass: appPassword, database: dbName }, 4);
  const cipher = await DataCipher.fromSpec("k1:" + toB64(randomBytes(32)) + ",k0:" + toB64(randomBytes(32)));
  const attestor = await Attestor.fromPkcs8(await Attestor.generatePkcs8());
  const bus = new Bus(app, cipher, attestor);
  return {
    admin, app, bus, cipher, attestor, dbName, appPassword,
    async close() {
      await app.end();
      await admin.end();
      const r = postgres({ host, port, user, database: "postgres", onnotice: () => {} });
      await r.unsafe("drop database if exists " + dbName + " with (force)");
      await r.end();
    },
  };
}
