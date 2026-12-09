#!/bin/sh
# npm run login: sign in to the Supabase and Cloudflare CLIs (interactive, opens a browser),
# then link this checkout to the Supabase project.
set -eu
. "$(dirname -- "$0")/common.sh"
need_bin supabase
need_bin wrangler
cd "$ROOT"
"$BIN/supabase" login
WRANGLER_SEND_METRICS=false "$BIN/wrangler" login
"$BIN/supabase" link --project-ref "$PROJECT_REF"
