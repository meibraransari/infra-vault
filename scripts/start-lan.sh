#!/usr/bin/env bash
# ============================================================
# Infra Vault — Build & Launch Docker Stack with LAN IP Access
# ============================================================
# Usage: bash scripts/start-lan.sh [--ip <LAN_IP>] [--no-build]
#
# What this script does:
#   1. Detects the host's LAN IPv4 address (or uses --ip / LAN_IP)
#   2. Ensures root .env exists with strong secrets
#   3. Sets the HTTPS addresses of the gateway (localhost and LAN IP)
#   4. Builds and starts all services via root docker-compose.yml
#   5. Saves the gateway's certificate authority and checks the API and web app over HTTPS
#
# Other devices reach Infra Vault only over HTTPS. The API, web app, database and Redis have no
# ports of their own.
# ============================================================

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"
LOG_NAME="lan-deploy"
source scripts/lib.sh

LAN_IP="${LAN_IP:-}"
NO_BUILD=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ip) LAN_IP="${2:-}"; shift 2 ;;
    --no-build) NO_BUILD=1; shift ;;
    *) err "Unknown option: $1 (usage: bash scripts/start-lan.sh [--ip <LAN_IP>] [--no-build])" ;;
  esac
done

command -v docker >/dev/null 2>&1 || err "Docker is required but not installed."

[[ -n "$LAN_IP" ]] || LAN_IP="$(detect_lan_ip)"
check_ip "$LAN_IP"
if [[ -z "$LAN_IP" ]]; then
  warn "Could not auto-detect the LAN IP. Only this computer will have access (or pass --ip <LAN_IP>)."
else
  log "Using LAN IP: $LAN_IP"
fi

ensure_env_file

HTTPS_PORT="$(get_env_var .env HTTPS_PORT)"
HTTPS_PORT="${HTTPS_PORT:-8443}"
TLS_CONFIG="$(get_env_var .env TLS_CONFIG)"
TLS_CONFIG="${TLS_CONFIG:-self-signed}"
DASHBOARD_PORT="$(get_env_var .env TRAEFIK_DASHBOARD_PORT)"
DASHBOARD_PORT="${DASHBOARD_PORT:-8088}"

ORIGINS="https://localhost:${HTTPS_PORT}"
PUBLIC_URL="$ORIGINS"
if [[ -n "$LAN_IP" ]]; then
  PUBLIC_URL="https://${LAN_IP}:${HTTPS_PORT}"
  ORIGINS="${ORIGINS},${PUBLIC_URL}"
fi

set_env_var .env NODE_ENV "production"
set_env_var .env PRINT_OTP_IN_LOG "false"
if [[ "$TLS_CONFIG" == "internal" || "$TLS_CONFIG" == "self-signed" ]]; then
  set_env_var .env PUBLIC_URL "$PUBLIC_URL"
  set_env_var .env SITE_ORIGINS "$ORIGINS"
  # The Traefik dashboard for devices in the LAN as well (private addresses only, protected by Traefik ipAllowList).
  # It shows the whole configuration, so the gateway then asks for a login and uses HTTPS.
  if [[ -n "$LAN_IP" && "$LAN_IP" != "127.0.0.1" ]]; then
    set_env_var .env TRAEFIK_DASHBOARD_BIND "0.0.0.0"
    [[ -n "$(get_env_var .env TRAEFIK_DASHBOARD_USERS)" ]] || ensure_secret .env TRAEFIK_DASHBOARD_PASSWORD hex 16
  else
    set_env_var .env TRAEFIK_DASHBOARD_BIND "127.0.0.1"
  fi
else
  # Your own certificate or domain: the addresses in .env belong to it
  PUBLIC_URL="$(get_env_var .env PUBLIC_URL)"
  [[ -n "$PUBLIC_URL" ]] || err "TLS_CONFIG is set, so PUBLIC_URL and SITE_ORIGINS must be set in .env as well."
fi
log "Updated .env for HTTPS access ✓"

# ─── Build & Start Compose Stack ────────────────────────────
if [[ "$NO_BUILD" -eq 1 ]]; then
  log "Starting Docker Compose stack..."
  STARTED=0; docker compose up -d && STARTED=1
else
  log "Building and starting Docker Compose stack..."
  STARTED=0; docker compose up -d --build && STARTED=1
fi
if [[ "$STARTED" -ne 1 ]]; then
  docker compose ps --all
  docker compose logs --tail=50 db-roles migrate api traefik
  err "The stack did not start. See the messages above."
fi

# ─── Health Verification ────────────────────────────────────
CURL_TLS=()
CA_FILE="deploy/certs/infra-vault-ca.crt"
if [[ "$TLS_CONFIG" == "internal" || "$TLS_CONFIG" == "self-signed" ]]; then
  for _ in $(seq 1 30); do
    # In one argument with cat: Git Bash on Windows would turn a path of its own into C:/...
    if docker compose exec -T traefik sh -c 'cat /tls/ca.crt' > "$CA_FILE" 2>/dev/null; then break; fi
    sleep 1
  done
  [[ -s "$CA_FILE" ]] || err "Traefik has not created its self-signed root CA. See: docker compose logs traefik"
  CURL_TLS=(--cacert "$CA_FILE")
  # curl on Windows cannot look up revocation for a private authority
  if grep -qi schannel <<< "$(curl --version 2>/dev/null)"; then CURL_TLS+=(--ssl-no-revoke); fi
fi

log "Checking ${PUBLIC_URL} ..."
for target in /health /login; do
  OK=0
  for _ in $(seq 1 30); do
    if curl -fsS "${CURL_TLS[@]+"${CURL_TLS[@]}"}" "${PUBLIC_URL}${target}" >/dev/null 2>&1; then OK=1; break; fi
    sleep 2
  done
  if [[ "$OK" -ne 1 ]]; then
    docker compose ps --all
    docker compose logs --tail=50 traefik api frontend
    err "${PUBLIC_URL}${target} does not answer."
  fi
done
log "API and web app answer over HTTPS ✓"

case "$(get_env_var .env TRAEFIK_DASHBOARD_BIND)" in
  ''|127.*|::1|localhost) DASHBOARD="http://127.0.0.1:${DASHBOARD_PORT}/dashboard/ (this computer only)" ;;
  *) DASHBOARD="https://${LAN_IP:-127.0.0.1}:${DASHBOARD_PORT}/dashboard/ (user admin, TRAEFIK_DASHBOARD_PASSWORD in .env)" ;;
esac
echo ""
echo "-----------------------------------------------------------"
echo "Infra Vault is running behind Traefik v3 HTTPS Gateway!"
echo ""
echo "  Web app:            ${PUBLIC_URL}"
echo "  API:                ${PUBLIC_URL}/api/v1"
echo "  Health check:       ${PUBLIC_URL}/health"
echo "  Traefik Dashboard:  ${DASHBOARD}"
if [[ "$TLS_CONFIG" == "internal" || "$TLS_CONFIG" == "self-signed" ]]; then
  echo ""
  echo "Traefik uses its self-signed certificate authority. Import this file as a trusted"
  echo "root certificate on every device that opens the web app. Do not click through a warning:"
  echo "  ${ROOT_DIR}/${CA_FILE}"
  echo "  Command line:  bash scripts/iv-run.sh ... --ca-file ${CA_FILE}"
fi
echo ""
echo "New installation? Create the token for registering the first administrator:"
echo "  docker compose exec api npm run setup:token"
echo "-----------------------------------------------------------"
