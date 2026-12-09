#!/bin/sh
# npm run worker:secret: set the Worker's PROXY_SECRET to COMBUS_PROXY_SECRET from ENV_FILE.
# The value is piped on stdin and never echoed.
set -eu
. "$(dirname -- "$0")/common.sh"
require_env_file
need_bin wrangler

v=$(env_value COMBUS_PROXY_SECRET)
[ -n "$v" ] || die "COMBUS_PROXY_SECRET is missing or empty in $ENV_FILE"
[ "${#v}" -ge 32 ] || die "COMBUS_PROXY_SECRET is shorter than 32 characters"

cd "$ROOT/worker"
printf '%s' "$v" | WRANGLER_SEND_METRICS=false "$BIN/wrangler" secret put PROXY_SECRET
