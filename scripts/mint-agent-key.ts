// Operator path for deployments without the owner console (for example while running on
// the platform's default domain, which cannot serve HTML): create an agent if needed and
// mint a scoped, expiring agent key. Agent keys are off unless COMBUS_AGENT_KEYS_ENABLED=true;
// OAuth is the default. Lifetime is capped by COMBUS_AGENT_KEY_MAX_DAYS (default 30). Run from a trusted machine with the function's
// environment. The key is printed once; store it in the client's connector settings.
//   deno run --allow-env --allow-net --config supabase/functions/combus/deno.json \
//     scripts/mint-agent-key.ts <agent-name> [days=30] [scopes=bus:read,bus:write,tasks:write]
import { audit } from "../supabase/functions/combus/src/audit.ts";
import { loadConfig } from "../supabase/functions/combus/src/config.ts";
import { SecretHasher } from "../supabase/functions/combus/src/crypto.ts";
import { connect } from "../supabase/functions/combus/src/db.ts";
import { OAuth } from "../supabase/functions/combus/src/oauth.ts";
import type { Scope } from "../supabase/functions/combus/src/service.ts";

const [name, daysArg, scopesArg] = Deno.args;
if (!name || !/^[a-z0-9][a-z0-9_-]{1,31}$/.test(name)) {
  console.error("usage: mint-agent-key.ts <agent-name> [days] [scopes]");
  Deno.exit(2);
}
const cfg = loadConfig((k) => Deno.env.get(k));
const sql = connect(cfg.dbUrl, 1);
try {
  const created = await sql`insert into combus.agents (name) values (${name}) on conflict (name) do nothing returning id`;
  if (created.length) await audit(sql, "operator", "agent.create", name);
  const oauth = new OAuth(sql, await SecretHasher.create(cfg.tokenPepper), cfg);
  const scopes = (scopesArg ?? "bus:read,bus:write,tasks:write").split(",") as Scope[];
  const { key } = await oauth.mintAgentKey(name, scopes, "operator", Number(daysArg ?? 30));
  console.log("MCP URL: " + cfg.mcpResource);
  console.log("Header:  Authorization: Bearer <key below>");
  console.log(key);
} finally {
  await sql.end();
}
