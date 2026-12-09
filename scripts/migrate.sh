#!/bin/sh
# npm run migrate: apply supabase/migrations/ to the project (supabase db push).
set -eu
. "$(dirname -- "$0")/common.sh"
need_bin supabase
cd "$ROOT"
"$BIN/supabase" db push --remote="$PROJECT_REF"
