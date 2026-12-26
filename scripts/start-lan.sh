#!/usr/bin/env bash
# ============================================================
# Infra Vault — Build & Launch Docker Stack with LAN IP Access
# ============================================================
# Usage: bash scripts/start-lan.sh [--ip <LAN_IP>] [--no-build]
#
# What this script does:
#   1. Detects the host's LAN IPv4 address (or uses --ip / LAN_IP)
#   2. Ensures root .env exists with strong URL-safe secrets
#   3. Configures CORS_ORIGINS, API_URL, NEXT_PUBLIC_API_URL=auto
#   4. Builds and starts all services via root docker-compose.yml
#   5. Verifies API and Frontend health
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "${GREEN}[lan-deploy]${NC} $1"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1"; }
err()  { echo -e "${RED}[error]${NC} $1"; exit 1; }

LAN_IP="${LAN_IP:-}"
NO_BUILD=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip)
      LAN_IP="${2:-}"
      shift 2
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    *)
      err "Unknown option: $1 (usage: bash scripts/start-lan.sh [--ip <LAN_IP>] [--no-build])"
      ;;
  esac
done

command -v docker >/dev/null 2>&1 || err "Docker is required but not installed."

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

gen_hex() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex "$bytes"
  elif command -v node >/dev/null 2>&1; then
    node -e "console.log(require('crypto').randomBytes($bytes).toString('hex'))"
  else
    head -c "$bytes" /dev/urandom | od -An -tx1 | tr -d ' \n'
  fi
}

gen_b64() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$bytes" | tr -d '\n'
  elif command -v node >/dev/null 2>&1; then
    node -e "console.log(require('crypto').randomBytes($bytes).toString('base64'))"
  else
    head -c "$bytes" /dev/urandom | base64 | tr -d '\n'
  fi
}

set_env_var() {
  local file="$1"
  local key="$2"
  local val="$3"
  local tmp="${file}.tmp.$$"
  if grep -q "^${key}=" "$file" 2>/dev/null; then
    awk -v k="$key" -v v="$val" 'BEGIN{FS=OFS="="} $1==k {$0=k"="v} {print}' "$file" > "$tmp"
    mv "$tmp" "$file"
  else
    printf '%s=%s\n' "$key" "$val" >> "$file"
  fi
}

get_env_var() {
  local file="$1"
  local key="$2"
  grep "^${key}=" "$file" 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '\r' || true
}

if [[ -z "$LAN_IP" ]]; then
  LAN_IP="$(detect_lan_ip)"
fi

if [[ -z "$LAN_IP" ]]; then
  warn "Could not auto-detect LAN IP. Pass --ip <LAN_IP> to bind CORS/API_URL to a specific LAN IP."
else
  log "Using LAN IP: $LAN_IP"
fi

# ─── Ensure .env exists and has strong secrets ──────────────
if [[ ! -f .env ]]; then
  log "Creating .env from .env.example..."
  cp .env.example .env
fi

PG_PASS="$(get_env_var .env POSTGRES_PASSWORD)"
if [[ -z "$PG_PASS" || "$PG_PASS" == CHANGE_ME* ]]; then
  PG_PASS="$(gen_hex 24)"
  set_env_var .env POSTGRES_PASSWORD "$PG_PASS"
fi

REDIS_PASS="$(get_env_var .env REDIS_PASSWORD)"
if [[ -z "$REDIS_PASS" || "$REDIS_PASS" == CHANGE_ME* ]]; then
  REDIS_PASS="$(gen_hex 24)"
  set_env_var .env REDIS_PASSWORD "$REDIS_PASS"
fi

JWT_SEC="$(get_env_var .env JWT_SECRET)"
if [[ -z "$JWT_SEC" || "$JWT_SEC" == CHANGE_ME* ]]; then
  JWT_SEC="$(gen_b64 48)"
  set_env_var .env JWT_SECRET "$JWT_SEC"
fi

JWT_REF="$(get_env_var .env JWT_REFRESH_SECRET)"
if [[ -z "$JWT_REF" || "$JWT_REF" == CHANGE_ME* ]]; then
  JWT_REF="$(gen_b64 48)"
  set_env_var .env JWT_REFRESH_SECRET "$JWT_REF"
fi

MASTER_KEY="$(get_env_var .env ENCRYPTION_MASTER_KEY)"
if [[ -z "$MASTER_KEY" || "$MASTER_KEY" == CHANGE_ME* ]]; then
  MASTER_KEY="$(gen_hex 32)"
  set_env_var .env ENCRYPTION_MASTER_KEY "$MASTER_KEY"
fi

PG_USER="$(get_env_var .env POSTGRES_USER)"
PG_USER="${PG_USER:-postgres}"
PG_DB="$(get_env_var .env POSTGRES_DB)"
PG_DB="${PG_DB:-infravault}"
API_PORT="$(get_env_var .env API_PORT)"
API_PORT="${API_PORT:-3000}"
FRONTEND_PORT="$(get_env_var .env FRONTEND_PORT)"
FRONTEND_PORT="${FRONTEND_PORT:-3001}"

set_env_var .env NODE_ENV "production"
set_env_var .env HOST "0.0.0.0"
set_env_var .env DATABASE_URL "postgresql://${PG_USER}:${PG_PASS}@localhost:5432/${PG_DB}"
set_env_var .env REDIS_URL "redis://:${REDIS_PASS}@localhost:6379"
set_env_var .env NEXT_PUBLIC_API_URL "auto"
set_env_var .env NEXT_PUBLIC_API_PORT "$API_PORT"

# Build deduplicated CORS_ORIGINS preserving any custom origins + localhost + LAN IP
EXISTING_CORS="$(get_env_var .env CORS_ORIGINS)"
BASE_ORIGINS="http://localhost:${API_PORT},http://localhost:${FRONTEND_PORT},http://127.0.0.1:${API_PORT},http://127.0.0.1:${FRONTEND_PORT},http://frontend:${FRONTEND_PORT}"
if [[ -n "$LAN_IP" ]]; then
  BASE_ORIGINS="${BASE_ORIGINS},http://${LAN_IP}:${API_PORT},http://${LAN_IP}:${FRONTEND_PORT}"
  set_env_var .env API_URL "http://${LAN_IP}:${API_PORT}"
else
  set_env_var .env API_URL "http://localhost:${API_PORT}"
fi

MERGED_CORS="$(printf '%s,%s\n' "$EXISTING_CORS" "$BASE_ORIGINS" | tr ',' '\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s|/*$||' | grep -v '^$' | awk '!seen[$0]++' | paste -sd ',' -)"
set_env_var .env CORS_ORIGINS "$MERGED_CORS"

log "Updated .env for LAN IP access ✓"

# ─── Build & Start Compose Stack ────────────────────────────
if [[ "$NO_BUILD" -eq 1 ]]; then
  log "Starting Docker Compose stack..."
  docker compose up -d
else
  log "Building and starting Docker Compose stack..."
  docker compose up -d --build
fi

# ─── Health Verification ────────────────────────────────────
log "Waiting for API health check on http://127.0.0.1:${API_PORT}/health ..."
API_OK=0
for i in $(seq 1 40); do
  if curl -fsS "http://127.0.0.1:${API_PORT}/health" >/dev/null 2>&1; then
    API_OK=1
    break
  fi
  sleep 2
done

if [[ "$API_OK" -ne 1 ]]; then
  docker compose ps
  docker compose logs --tail=50 api
  err "API failed to become healthy."
fi
log "API is healthy ✓"

log "Waiting for Frontend on http://127.0.0.1:${FRONTEND_PORT} ..."
FE_OK=0
for i in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${FRONTEND_PORT}" >/dev/null 2>&1; then
    FE_OK=1
    break
  fi
  sleep 2
done

if [[ "$FE_OK" -ne 1 ]]; then
  docker compose ps
  docker compose logs --tail=50 frontend
  err "Frontend failed to respond."
fi
log "Frontend is ready ✓"

echo ""
echo "-----------------------------------------------------------"
echo "Infra Vault is running!"
echo ""
echo "Local URLs:"
echo "  Frontend:        http://localhost:${FRONTEND_PORT}"
echo "  API:             http://localhost:${API_PORT}"
echo "  Swagger Docs:    http://localhost:${API_PORT}/api-docs"
echo "  Health Check:    http://localhost:${API_PORT}/health"
if [[ -n "$LAN_IP" ]]; then
  echo ""
  echo "LAN URLs (accessible from devices on your network):"
  echo "  Frontend:        http://${LAN_IP}:${FRONTEND_PORT}"
  echo "  API:             http://${LAN_IP}:${API_PORT}"
  echo "  Swagger Docs:    http://${LAN_IP}:${API_PORT}/api-docs"
  echo "  Health Check:    http://${LAN_IP}:${API_PORT}/health"
fi
echo "-----------------------------------------------------------"
