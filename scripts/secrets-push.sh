#!/bin/sh
# npm run secrets:push: push only the function-secret keys from ENV_FILE to the Supabase project.
# Prints key names only, never values. SECRETS_PUSH_DRY_RUN=1 shows the key list and stops.
set -eu
. "$(dirname -- "$0")/common.sh"
require_env_file

umask 077
tmp=$(mktemp "${TMPDIR:-/tmp}/combus-secrets.XXXXXX")
trap 'rm -f "$tmp"' EXIT INT TERM

names=""
for k in $FUNCTION_SECRET_KEYS; do
  v=$(env_value "$k")
  if [ -n "$v" ]; then
    printf '%s=%s\n' "$k" "$v" >> "$tmp"
    names="$names $k"
  else
    echo "warning: $k is missing or empty in $ENV_FILE" >&2
  fi
done
[ -n "$names" ] || die "no function secrets found in $ENV_FILE"

echo "function secrets to push:$names"
echo "excluded: COMBUS_APP_DB_PASSWORD and any other key in the env file"

if [ "${SECRETS_PUSH_DRY_RUN:-0}" = "1" ]; then
  echo "dry run: nothing was sent"
  exit 0
fi

need_bin supabase
"$BIN/supabase" secrets set --env-file "$tmp" --remote="$PROJECT_REF" --yes
