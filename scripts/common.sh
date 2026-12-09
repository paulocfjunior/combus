# Shared helpers for the npm scripts (scripts/*.sh). POSIX sh.
# Defaults can be overridden with environment variables:
#   ENV_FILE, PROJECT_REF, PUBLIC_URL, ORIGIN_URL
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
BIN="$ROOT/node_modules/.bin"

ENV_FILE="${ENV_FILE:-$HOME/.config/combus-oss/prod.env}"
PROJECT_REF="${PROJECT_REF:-bvcbnjfapxwwgwsnaszq}"
PUBLIC_URL="${PUBLIC_URL:-https://combus.paulocfj.workers.dev}"
ORIGIN_URL="${ORIGIN_URL:-https://$PROJECT_REF.supabase.co/functions/v1/combus}"
export ENV_FILE PROJECT_REF PUBLIC_URL ORIGIN_URL

# The function secrets (names only). COMBUS_APP_DB_PASSWORD is in the env file but is
# only used to build COMBUS_DB_URL, so it is never pushed.
FUNCTION_SECRET_KEYS="COMBUS_PUBLIC_URL COMBUS_DB_URL COMBUS_TOKEN_PEPPER COMBUS_DATA_KEYS COMBUS_ATTESTATION_KEY COMBUS_PROXY_SECRET COMBUS_CLIENT_IP_HEADER"

die() { echo "error: $*" >&2; exit 1; }

need_bin() {
  [ -x "$BIN/$1" ] || die "$1 is not installed; run 'npm ci' first"
}

# Permission bits, macOS (stat -f) or Linux (stat -c).
file_mode() {
  m=$(stat -f '%Lp' "$1" 2>/dev/null) || m=""
  case "$m" in
    ''|*[!0-7]*) stat -c '%a' "$1" 2>/dev/null ;;
    *) printf '%s\n' "$m" ;;
  esac
}

require_env_file() {
  [ -e "$ENV_FILE" ] || die "env file not found: $ENV_FILE (set ENV_FILE=/path/to/prod.env)"
  [ -f "$ENV_FILE" ] || die "env file is not a regular file: $ENV_FILE"
  mode=$(file_mode "$ENV_FILE")
  [ "$mode" = "600" ] || die "env file $ENV_FILE has mode ${mode:-unknown}; it must be 600 (run: chmod 600 \"$ENV_FILE\")"
}

# Value of KEY in the env file (last occurrence wins). Prints nothing if absent.
env_value() {
  awk -v k="$1" '
    /^[[:space:]]*#/ { next }
    {
      line = $0
      sub(/^[[:space:]]*export[[:space:]]+/, "", line)
      eq = index(line, "=")
      if (eq > 1) {
        key = substr(line, 1, eq - 1)
        gsub(/[[:space:]]/, "", key)
        if (key == k) { val = substr(line, eq + 1); found = 1 }
      }
    }
    END { if (found) print val }
  ' "$ENV_FILE"
}
