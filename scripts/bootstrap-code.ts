// Prints a one-time code (valid 15 minutes) that enrolls the owner's first passkey.
// Run with the same environment as the function, from a trusted machine:
//   deno run --allow-env --allow-net --config supabase/functions/combus/deno.json scripts/bootstrap-code.ts
// Anyone who can run this already holds the database credentials and token pepper.
// It is also the recovery path if every passkey is lost.
import { loadConfig } from "../supabase/functions/combus/src/config.ts";
import { createBootstrapCode } from "../supabase/functions/combus/src/console.ts";
import { SecretHasher } from "../supabase/functions/combus/src/crypto.ts";
import { connect } from "../supabase/functions/combus/src/db.ts";

const cfg = loadConfig((k) => Deno.env.get(k));
const sql = connect(cfg.dbUrl, 1);
try {
  const code = await createBootstrapCode(sql, await SecretHasher.create(cfg.tokenPepper));
  console.log("Open " + cfg.publicUrl + "/console and paste this code within 15 minutes:");
  console.log(code);
} finally {
  await sql.end();
}
