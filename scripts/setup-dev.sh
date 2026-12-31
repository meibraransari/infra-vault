#!/usr/bin/env bash
# ============================================================
# Infra Vault — Local Development Setup
# ============================================================
# Usage: bash scripts/setup-dev.sh
#
# Prerequisites:
#   - Node.js 24 LTS (see .nvmrc)
#   - Docker & Docker Compose (for PostgreSQL + Redis)
#
# Everything listens on this computer only. To use Infra Vault from other devices, start the
# complete stack behind its HTTPS gateway: bash scripts/start-lan.sh
# ============================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
LOG_NAME="setup"
source scripts/lib.sh

[[ $# -eq 0 ]] || err "Unknown option: $1 (usage: bash scripts/setup-dev.sh)"

# ─── Check prerequisites ────────────────────────────────────
command -v node >/dev/null 2>&1 || err "Node.js 24 is required but not installed."
REQUIRED_NODE="$(tr -d '\r\n' < .nvmrc)"
FOUND_NODE="$(node -p 'process.versions.node.split(".")[0]')"
[[ "$FOUND_NODE" == "$REQUIRED_NODE" ]] || err "Node.js ${REQUIRED_NODE} LTS required (found $(node -v)). With nvm: nvm install ${REQUIRED_NODE}"
command -v docker >/dev/null 2>&1 || err "Docker is required for PostgreSQL and Redis."
log "Node.js $(node -v) ✓"

# ─── Setup .env files ───────────────────────────────────────
ensure_env_file
PG_DB="$(get_env_var .env POSTGRES_DB)"; PG_DB="${PG_DB:-infravault}"
APP_USER="$(get_env_var .env DB_APP_USER)"; APP_USER="${APP_USER:-infravault_app}"
MIGRATOR_USER="$(get_env_var .env DB_MIGRATOR_USER)"; MIGRATOR_USER="${MIGRATOR_USER:-infravault_migrator}"
API_PORT=8081
FRONTEND_PORT=8082

API_ENV="apps/api/.env"
if [[ ! -f "$API_ENV" ]]; then
  log "Creating ${API_ENV}..."
  cp apps/api/.env.example "$API_ENV"
fi
set_env_var "$API_ENV" NODE_ENV "development"
set_env_var "$API_ENV" HOST "127.0.0.1"
set_env_var "$API_ENV" PORT "$API_PORT"
set_env_var "$API_ENV" API_URL "http://localhost:${API_PORT}"
set_env_var "$API_ENV" CORS_ORIGINS "http://localhost:${API_PORT},http://localhost:${FRONTEND_PORT},http://127.0.0.1:${API_PORT},http://127.0.0.1:${FRONTEND_PORT}"
set_env_var "$API_ENV" DATABASE_URL "postgresql://${APP_USER}:$(get_env_var .env DB_APP_PASSWORD)@localhost:5432/${PG_DB}"
set_env_var "$API_ENV" REDIS_URL "redis://:$(get_env_var .env REDIS_PASSWORD)@localhost:6379"
for name in JWT_SECRET JWT_REFRESH_SECRET ENCRYPTION_MASTER_KEY AUDIT_HMAC_SECRET; do
  set_env_var "$API_ENV" "$name" "$(get_env_var .env "$name")"
done
log "Configured .env and ${API_ENV} ✓"

# ─── Start infrastructure ───────────────────────────────────
COMPOSE=(docker compose -f docker-compose.yml -f docker-compose.dev.yml)
log "Starting PostgreSQL & Redis via Docker Compose..."
"${COMPOSE[@]}" up -d --wait postgres redis
"${COMPOSE[@]}" run --rm db-roles

# ─── Install dependencies ───────────────────────────────────
log "Installing the locked dependencies..."
npm ci
npm --prefix apps/api ci
npm --prefix apps/frontend ci

# ─── Database schema ────────────────────────────────────────
log "Applying database migrations..."
DATABASE_URL="postgresql://${MIGRATOR_USER}:$(get_env_var .env DB_MIGRATOR_PASSWORD)@localhost:5432/${PG_DB}" \
  npm --prefix apps/api run db:deploy

log ""
log "-------------------------------------------------------"
log "Setup complete."
log ""
log "Start API (dev):      cd apps/api && npm run dev"
log "Start Frontend (dev): cd apps/frontend && npm run dev -- -H 127.0.0.1 -p ${FRONTEND_PORT}"
log "First administrator:  cd apps/api && npm run build && npm run setup:token"
log "Full Docker Stack:    bash scripts/start-lan.sh"
log ""
log "  Frontend: http://localhost:${FRONTEND_PORT}"
log "  API:      http://localhost:${API_PORT}"
log "-------------------------------------------------------"
