#!/bin/sh
# npm run test: function tests and Worker tests.
# The function tests need a LOCAL throwaway Postgres: set COMBUS_TEST_PGHOST to its unix
# socket directory (or host), and optionally COMBUS_TEST_PGPORT / COMBUS_TEST_PGUSER.
# They are skipped with a clear message when it is not set. Worker tests always run.
set -eu
. "$(dirname -- "$0")/common.sh"
need_bin deno
rc=0
if [ -n "${COMBUS_TEST_PGHOST:-}" ]; then
  echo "== function tests"
  ( cd "$ROOT/supabase/functions/combus" && "$BIN/deno" test --allow-env --allow-net --allow-read --allow-run --allow-write="$COMBUS_TEST_PGHOST" tests/ ) || rc=1
else
  echo "== function tests SKIPPED: set COMBUS_TEST_PGHOST to a local Postgres socket directory"
fi
echo "== worker tests"
( cd "$ROOT/worker" && "$BIN/deno" test --allow-read worker.test.ts ) || rc=1
exit $rc
