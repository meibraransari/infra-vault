# shellcheck shell=bash
# Shared helpers. Used by start-lan.sh, setup-dev.sh and generate-secrets.sh; not run on its own.

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "${GREEN}[${LOG_NAME:-infra-vault}]${NC} $1"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1" >&2; }
err()  { echo -e "${RED}[error]${NC} $1" >&2; exit 1; }

detect_lan_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
  fi
  if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "$ip" ]] && command -v ipconfig.exe >/dev/null 2>&1; then
    ip="$(ipconfig.exe 2>/dev/null | tr -d '\r' | awk '/IPv4 Address/ {print $NF}' | grep -vE '^(127\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)' | head -n1 || true)"
    if [[ -z "$ip" ]]; then
      ip="$(ipconfig.exe 2>/dev/null | tr -d '\r' | awk '/IPv4 Address/ {print $NF}' | grep -vE '^(127\.|169\.254\.)' | head -n1 || true)"
    fi
  fi
  echo "$ip"
}

check_ip() {
  [[ -z "$1" || "$1" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || err "Not an IPv4 address: $1"
}

gen_hex() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$1" | tr -d '\r\n'
  else
    head -c "$1" /dev/urandom | od -An -v -tx1 | tr -d ' \n'
  fi
}

gen_b64() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$1" | tr -d '\r\n'
  else
    head -c "$1" /dev/urandom | base64 | tr -d '\n'
  fi
}

get_env_var() {
  grep "^$2=" "$1" 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '\r' || true
}

# The value goes through the environment: arguments would show it in the process list
set_env_var() {
  local file="$1" key="$2" tmp
  tmp="$(mktemp "${file}.XXXXXX")"
  NEW_VALUE="$3" awk -v k="$key" '
    index($0, k "=") == 1 { if (!done) print k "=" ENVIRON["NEW_VALUE"]; done = 1; next }
    { print }
    END { if (!done) print k "=" ENVIRON["NEW_VALUE"] }
  ' "$file" > "$tmp"
  chmod 600 "$tmp"
  mv "$tmp" "$file"
}

# ensure_secret <file> <name> <hex|b64> <bytes>: generate a value unless there already is one
ensure_secret() {
  local current
  current="$(get_env_var "$1" "$2")"
  if [[ -z "$current" || "$current" == CHANGE_ME* ]]; then
    set_env_var "$1" "$2" "$("gen_$3" "$4")"
  fi
}

ensure_env_file() {
  if [[ ! -f .env ]]; then
    log "Creating .env from .env.example..."
    cp .env.example .env
    # Only for a new installation: a new key here would make existing audit records unverifiable
    ensure_secret .env AUDIT_HMAC_SECRET hex 32
  fi
  ensure_secret .env POSTGRES_PASSWORD hex 24
  ensure_secret .env DB_MIGRATOR_PASSWORD hex 24
  ensure_secret .env DB_APP_PASSWORD hex 24
  ensure_secret .env REDIS_PASSWORD hex 24
  ensure_secret .env JWT_SECRET b64 48
  ensure_secret .env JWT_REFRESH_SECRET b64 48
  ensure_secret .env ENCRYPTION_MASTER_KEY hex 32
  chmod 600 .env
}
