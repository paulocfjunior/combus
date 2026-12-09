#!/bin/sh
# Offline tests for combus-keepalive.sh: a fake curl on PATH, a temporary log.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat > "$tmp/bin/curl" <<'EOF'
#!/bin/sh
echo "$*" > "$FAKE_ARGS"
printf '%s' "$FAKE_CODE"
[ "$FAKE_CODE" != "000" ]
EOF
chmod +x "$tmp/bin/curl"
export PATH="$tmp/bin:$PATH" FAKE_ARGS="$tmp/args" COMBUS_KEEPALIVE_LOG="$tmp/logs/k.log"
s="$here/combus-keepalive.sh"
fail() { echo "FAIL: $1" >&2; exit 1; }

FAKE_CODE=200 sh "$s" https://bus.example.test/ || fail "200 should exit 0"
grep -q ' ok 200$' "$tmp/logs/k.log" || fail "ok line"
grep -q 'https://bus.example.test/health$' "$tmp/args" || fail "url built from argument"
grep -q -- "--proto =https" "$tmp/args" || fail "https only"
grep -q -- "--max-time 20" "$tmp/args" || fail "timeout"
grep -q -- "--retry 3" "$tmp/args" || fail "retries"

if FAKE_CODE=503 COMBUS_PUBLIC_URL=https://env.example.test sh "$s"; then fail "503 should exit 1"; fi
grep -q ' fail 503$' "$tmp/logs/k.log" || fail "fail line"
grep -q 'https://env.example.test/health$' "$tmp/args" || fail "url from env"
if FAKE_CODE=000 sh "$s" https://bus.example.test; then fail "no answer should exit 1"; fi
tail -1 "$tmp/logs/k.log" | grep -q ' fail 000$' || fail "no-answer line"
! grep -q example "$tmp/logs/k.log" || fail "log must not contain the URL"

set +e
sh "$s" http://bus.example.test >/dev/null 2>&1; [ $? -eq 2 ] || fail "http refused"
env -u COMBUS_PUBLIC_URL sh "$s" >/dev/null 2>&1; [ $? -eq 2 ] || fail "missing url"
set -e

head -c 102500 /dev/zero | tr '\0' 'x' > "$tmp/logs/k.log"
FAKE_CODE=200 sh "$s" https://bus.example.test
[ -f "$tmp/logs/k.log.1" ] || fail "rotation"
[ "$(wc -l < "$tmp/logs/k.log")" -eq 1 ] || fail "fresh log after rotation"

plutil_lint() { if command -v plutil >/dev/null; then plutil -lint "$1"; elif command -v xmllint >/dev/null; then xmllint --noout "$1"; fi; }
plutil_lint "$here/io.combus.keepalive.plist" >/dev/null || fail "plist is not well-formed"
grep -q '<integer>43200</integer>' "$here/io.combus.keepalive.plist" || fail "12 hour interval"
echo "keepalive tests: ok"
