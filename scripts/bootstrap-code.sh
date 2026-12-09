#!/bin/sh
# npm run bootstrap-code: create the one-time code that enrolls the owner's first passkey.
# Loads ENV_FILE into the environment and runs scripts/bootstrap-code.ts.
# It prints the code to this terminal: use it within 15 minutes and do not share the screen.
# Needs a direct Postgres connection (COMBUS_DB_URL); networks that block outbound
# Postgres cannot run it.
set -eu
. "$(dirname -- "$0")/common.sh"
require_env_file
need_bin deno
cd "$ROOT"
set -a
. "$ENV_FILE"
set +a
exec "$BIN/deno" run --allow-env --allow-net --config supabase/functions/combus/deno.json scripts/bootstrap-code.ts
