#!/bin/sh
# Combus keep-alive (backup to the Worker's Cron Trigger): one GET <base>/health.
# Usage: combus-keepalive.sh [PUBLIC_BASE_URL]   (or set COMBUS_PUBLIC_URL)
# Appends one line per run to the log and rotates it at about 100 KB (one old copy).
# Exit status: 0 on HTTP 200, 1 on failure, 2 on bad usage. Never prints secrets:
# /health needs no credentials.
set -u

url="${1:-${COMBUS_PUBLIC_URL:-}}"
log="${COMBUS_KEEPALIVE_LOG:-$HOME/Library/Logs/combus-keepalive.log}"
retry_delay="${COMBUS_KEEPALIVE_RETRY_DELAY:-30}"
max_bytes=102400

case "$url" in
  https://*) ;;
  *) echo "usage: $0 https://<public-base-url>  (or set COMBUS_PUBLIC_URL)" >&2; exit 2 ;;
esac
url="${url%/}"
case "$retry_delay" in ''|*[!0-9]*) retry_delay=30 ;; esac

mkdir -p "$(dirname "$log")" || exit 1
if [ -f "$log" ] && [ "$(wc -c < "$log")" -gt "$max_bytes" ]; then
  mv -f "$log" "$log.1"
fi

# --retry covers timeouts, 429 and 5xx; --retry-all-errors also covers DNS or TLS
# hiccups after a laptop wakes up. Only https is allowed, redirects are not followed.
code=$(curl --silent --output /dev/null --write-out '%{http_code}' \
  --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 20 \
  --retry 3 --retry-delay "$retry_delay" --retry-all-errors \
  --user-agent combus-keepalive/1 "$url/health" 2>/dev/null)
[ -n "$code" ] || code=000

ts=$(date -u +%Y-%m-%dT%H:%M:%SZ)
if [ "$code" = "200" ]; then
  echo "$ts ok 200" >> "$log"
  exit 0
fi
echo "$ts fail $code" >> "$log"
exit 1
