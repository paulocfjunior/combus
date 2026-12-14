#!/bin/sh
# npm run health: smoke checks from docs/DEPLOY.md step 7, against PUBLIC_URL. No credentials needed.
set -eu
. "$(dirname -- "$0")/common.sh"
W="${PUBLIC_URL%/}"
FN="https://$PROJECT_REF.supabase.co/functions/v1/combus"
fail=0
ok()  { echo "ok    $*"; }
bad() { echo "FAIL  $*"; fail=1; }

body=$(curl -s -m 30 "$W/health" || true)
[ "$body" = '{"ok":true}' ] && ok "/health returns {\"ok\":true}" || bad "/health returned: $body"

code=$(curl -s -m 30 -o /dev/null -w '%{http_code}' "$FN/health" || true)
[ "$code" = "404" ] && ok "direct function URL is refused (404)" || bad "direct function URL returned $code, expected 404"

issuer=$(curl -s -m 30 "$W/.well-known/oauth-authorization-server" | grep -o '"issuer":"[^"]*"' || true)
[ "$issuer" = "\"issuer\":\"$W\"" ] && ok "issuer is $W" || bad "issuer is ${issuer:-missing}, expected \"issuer\":\"$W\""

hdrs=$(curl -s -m 30 -D - -o /dev/null "$W/console" || true)
echo "$hdrs" | grep -qi '^content-type: *text/html' && ok "/console is text/html" || bad "/console content-type is not text/html"
echo "$hdrs" | grep -i '^content-security-policy:' | grep -q "script-src 'sha256-" && ok "/console has a sha256 CSP" || bad "/console CSP has no sha256 script hash"

tmp=$(mktemp "${TMPDIR:-/tmp}/combus-health.XXXXXX")
trap 'rm -f "$tmp"' EXIT INT TERM
code=$(curl -s -m 30 -D "$tmp" -o /dev/null -w '%{http_code}' -X POST "$W/mcp" || true)
[ "$code" = "401" ] && ok "POST /mcp without a token is 401" || bad "POST /mcp returned $code, expected 401"
grep -i '^www-authenticate:' "$tmp" | grep -q "resource_metadata=\"$W/.well-known/oauth-protected-resource/mcp\"" \
  && ok "WWW-Authenticate points at the resource metadata" || bad "WWW-Authenticate missing or wrong"

[ "$fail" = 0 ] && echo "all smoke checks passed" || { echo "some smoke checks failed"; exit 1; }
