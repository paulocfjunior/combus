// Supabase Edge Function entry point (Deno). Configuration: see docs/ARCHITECTURE.md.
// The platform's JWT check must be disabled for this function (supabase/config.toml),
// because MCP clients present Combus tokens, not Supabase JWTs.
import { createHandler, json } from "./src/app.ts";
import { loadConfig } from "./src/config.ts";
import { createConsole } from "./src/console.ts";
import { Attestor, DataCipher, SecretHasher } from "./src/crypto.ts";
import { connect } from "./src/db.ts";
import { OAuth } from "./src/oauth.ts";
import { Bus } from "./src/service.ts";
import { Webhooks } from "./src/webhooks.ts";

declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void } | undefined;

let handler: ((req: Request) => Promise<Response>) | null = null;

async function init() {
  const cfg = loadConfig((k) => Deno.env.get(k));
  const sql = connect(cfg.dbUrl, 2);
  const hasher = await SecretHasher.create(cfg.tokenPepper);
  const cipher = await DataCipher.fromSpec(cfg.dataKeys);
  const attestor = await Attestor.fromPkcs8(cfg.attestationKey);
  const bus = new Bus(sql, cipher, attestor);
  const oauth = new OAuth(sql, hasher, cfg);
  const webhooks = new Webhooks(sql, cipher);
  const consoleRoutes = createConsole({ cfg, sql, oauth, hasher, webhooks });
  const background = (p: Promise<unknown>) => {
    if (typeof EdgeRuntime !== "undefined" && EdgeRuntime) EdgeRuntime.waitUntil(p);
  };
  return createHandler({ cfg, sql, bus, oauth, hasher, console: consoleRoutes, dispatch: () => webhooks.run(10), background });
}

Deno.serve(async (req) => {
  try {
    handler ??= await init();
  } catch (e) {
    // Never echo configuration problems (they may name secrets) to the caller.
    console.error("startup failed:", e instanceof Error ? e.message.replace(/[A-Za-z0-9+/=_-]{24,}/g, "[redacted]") : "unknown");
    return json({ error: "server_misconfigured" }, 503);
  }
  return await handler(req);
});
