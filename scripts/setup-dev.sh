#!/usr/bin/env bash
# ============================================================
# Infra Vault — Local Development Setup (with LAN IP support)
# ============================================================
# Usage: bash scripts/setup-dev.sh [--ip <LAN_IP>]
#
# Prerequisites:
#   - Node.js >= 18
#   - Docker & Docker Compose (for PostgreSQL + Redis)
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

log()  { echo -e "${GREEN}[setup]${NC} $1"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1"; }
err()  { echo -e "${RED}[error]${NC} $1"; exit 1; }

LAN_IP="${LAN_IP:-}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip)
      LAN_IP="${2:-}"
      shift 2
      ;;
    *)
      err "Unknown option: $1 (usage: bash scripts/setup-dev.sh [--ip <LAN_IP>])"
      ;;
  esac
done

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
  else
    node -e "console.log(require('crypto').randomBytes($bytes).toString('hex'))"
  fi
}

gen_b64() {
  local bytes="$1"
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 "$bytes" | tr -d '\n'
  else
    node -e "console.log(require('crypto').randomBytes($bytes).toString('base64'))"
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

# ─── Check prerequisites ────────────────────────────────────
command -v node >/dev/null 2>&1 || err "Node.js is required but not installed."
command -v docker >/dev/null 2>&1 || warn "Docker not found — you'll need to run PostgreSQL and Redis manually."

NODE_VER=$(node -v | cut -d'v' -f2 | cut -d'.' -f1)
if [ "$NODE_VER" -lt 18 ]; then
  err "Node.js >= 18 required (found $(node -v))"
fi
log "Node.js $(node -v) ✓"

if [[ -z "$LAN_IP" ]]; then
  LAN_IP="$(detect_lan_ip)"
fi
if [[ -n "$LAN_IP" ]]; then
  log "Detected LAN IP: $LAN_IP"
else
  warn "Could not auto-detect LAN IP. Falling back to localhost only (pass --ip <LAN_IP> if needed)."
fi

# ─── Setup root .env ────────────────────────────────────────
if [ ! -f .env ]; then
  log "Creating root .env from .env.example..."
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
API_PORT="${API_PORT:-8081}"
FRONTEND_PORT="$(get_env_var .env FRONTEND_PORT)"
FRONTEND_PORT="${FRONTEND_PORT:-8082}"

set_env_var .env DATABASE_URL "postgresql://${PG_USER}:${PG_PASS}@localhost:5432/${PG_DB}"
set_env_var .env REDIS_URL "redis://:${REDIS_PASS}@localhost:6379"
set_env_var .env NEXT_PUBLIC_API_URL "auto"
set_env_var .env NEXT_PUBLIC_API_PORT "$API_PORT"

CORS_LIST="http://localhost:${API_PORT},http://localhost:${FRONTEND_PORT},http://127.0.0.1:${API_PORT},http://127.0.0.1:${FRONTEND_PORT},http://frontend:${FRONTEND_PORT}"
if [[ -n "$LAN_IP" ]]; then
  CORS_LIST="${CORS_LIST},http://${LAN_IP}:${API_PORT},http://${LAN_IP}:${FRONTEND_PORT}"
  set_env_var .env API_URL "http://${LAN_IP}:${API_PORT}"
else
  set_env_var .env API_URL "http://localhost:${API_PORT}"
fi
set_env_var .env CORS_ORIGINS "$CORS_LIST"
log "Configured root .env ✓"

# ─── Start infrastructure ───────────────────────────────────
if command -v docker >/dev/null 2>&1; then
  log "Starting PostgreSQL & Redis via Docker Compose..."
  docker compose up -d postgres redis
  log "Waiting for PostgreSQL to be ready..."
  for i in $(seq 1 30); do
    if docker compose exec -T postgres pg_isready -U "$PG_USER" -d "$PG_DB" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
fi

# ─── Install dependencies ───────────────────────────────────
log "Installing root dependencies..."
npm install

log "Installing API dependencies..."
cd "$ROOT_DIR/apps/api"
npm install

# ─── Setup apps/api/.env ────────────────────────────────────
if [ ! -f .env ]; then
  log "Creating apps/api/.env from apps/api/.env.example..."
  cp .env.example .env
fi
set_env_var .env NODE_ENV "development"
set_env_var .env HOST "0.0.0.0"
set_env_var .env PORT "$API_PORT"
set_env_var .env DATABASE_URL "postgresql://${PG_USER}:${PG_PASS}@localhost:5432/${PG_DB}"
set_env_var .env REDIS_URL "redis://:${REDIS_PASS}@localhost:6379"
set_env_var .env JWT_SECRET "$JWT_SEC"
set_env_var .env JWT_REFRESH_SECRET "$JWT_REF"
set_env_var .env ENCRYPTION_MASTER_KEY "$MASTER_KEY"
set_env_var .env CORS_ORIGINS "$CORS_LIST"
if [[ -n "$LAN_IP" ]]; then
  set_env_var .env API_URL "http://${LAN_IP}:${API_PORT}"
else
  set_env_var .env API_URL "http://localhost:${API_PORT}"
fi
log "Configured apps/api/.env ✓"

# ─── Generate Prisma Client & Sync Schema ───────────────────
log "Generating Prisma Client..."
npx prisma generate

log "Syncing schema to database..."
npx prisma db push 2>/dev/null || warn "Database sync failed. Is PostgreSQL running?"

# ─── Install & Build Frontend ───────────────────────────────
log "Installing frontend dependencies..."
cd "$ROOT_DIR/apps/frontend"
npm install

cd "$ROOT_DIR"

log ""
log "-------------------------------------------------------"
log "Setup complete."
log ""
log "Start API (dev):      cd apps/api && npm run dev"
log "Start Frontend (dev): cd apps/frontend && npm run dev -- -H 0.0.0.0 -p ${FRONTEND_PORT}"
log "Full Docker Stack:    bash scripts/start-lan.sh"
log ""
log "Local URLs:"
log "  Frontend: http://localhost:${FRONTEND_PORT}"
log "  API:      http://localhost:${API_PORT}"
log "  Swagger:  http://localhost:${API_PORT}/api-docs"
if [[ -n "$LAN_IP" ]]; then
  log ""
  log "LAN URLs:"
  log "  Frontend: http://${LAN_IP}:${FRONTEND_PORT}"
  log "  API:      http://${LAN_IP}:${API_PORT}"
  log "  Swagger:  http://${LAN_IP}:${API_PORT}/api-docs"
fi
log "-------------------------------------------------------"
