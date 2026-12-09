#!/bin/sh
# npm run deploy:worker: deploy the Worker front, always with both PUBLIC_URL and ORIGIN_URL,
# so the placeholder values in worker/wrangler.toml can never be deployed.
set -eu
. "$(dirname -- "$0")/common.sh"
need_bin wrangler

case "$PUBLIC_URL" in
  *\<*|*your-subdomain*) die "PUBLIC_URL looks like a placeholder: $PUBLIC_URL" ;;
  https://?*) ;;
  *) die "PUBLIC_URL must start with https:// (got: $PUBLIC_URL)" ;;
esac
case "$ORIGIN_URL" in
  *\<*|*project-ref*) die "ORIGIN_URL looks like a placeholder: $ORIGIN_URL" ;;
  https://?*) ;;
  *) die "ORIGIN_URL must start with https:// (got: $ORIGIN_URL)" ;;
esac
[ "$PUBLIC_URL" != "$ORIGIN_URL" ] || die "PUBLIC_URL and ORIGIN_URL must differ"

echo "deploying worker combus: PUBLIC_URL=$PUBLIC_URL ORIGIN_URL=$ORIGIN_URL"
cd "$ROOT/worker"
WRANGLER_SEND_METRICS=false "$BIN/wrangler" deploy \
  --var "PUBLIC_URL:$PUBLIC_URL" \
  --var "ORIGIN_URL:$ORIGIN_URL"
