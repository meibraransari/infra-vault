#!/usr/bin/env bash
# Checks that the running HTTPS gateway protects itself and the services behind it.
#
#   bash scripts/check-gateway.sh
#
# Sends a few requests to this computer only and changes nothing. CI runs it after every start; run
# it after changing something in deploy/traefik/ or in the gateway settings of .env.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
LOG_NAME="gateway"
source scripts/lib.sh

PORT="$(get_env_var .env HTTPS_PORT)"
PORT="${PORT:-8443}"
FIRST_ORIGIN="$(get_env_var .env SITE_ORIGINS)"
FIRST_ORIGIN="${FIRST_ORIGIN%%,*}"
HOST="${FIRST_ORIGIN#https://}"
HOST="${HOST:-localhost:$PORT}"
DASHBOARD_PORT="$(get_env_var .env TRAEFIK_DASHBOARD_PORT)"
DASHBOARD_PORT="${DASHBOARD_PORT:-8088}"

FAILED=0
check() { # <what is expected> <pattern of the answer> <answer>
  # shellcheck disable=SC2053 # a pattern on purpose
  if [[ "$3" == $2 ]]; then log "$1 ✓"; else warn "$1: expected $2, got ${3:-nothing}"; FAILED=1; fi
}
# The certificate is not the point here, so it is not checked
ask() { curl -sk -o /dev/null -w '%{http_code}' --max-time 20 "$@" || true; }
as_traefik() { docker compose exec -T --user 1001:1001 traefik sh -c "$1" 2>/dev/null || echo refused; }

check "The app answers" 200 "$(ask -H "Host: $HOST" "https://127.0.0.1:$PORT/login")"
check "Addresses that are not in SITE_ORIGINS are refused" 404 "$(ask -H 'Host: unknown.example' "https://127.0.0.1:$PORT/")"
check "Plain HTTP is sent to HTTPS" 302 "$(ask -H "Host: $HOST" "http://127.0.0.1:$PORT/login")"
check "Nothing can be sent to the web app" 404 "$(ask -X POST -d x -H "Host: $HOST" "https://127.0.0.1:$PORT/login")"
# Through standard input, because a command line on Windows cannot be that long. Over HTTP/1.1, because
# over HTTP/2 the gateway closes the connection instead, and there is no answer to check.
check "Very long headers are refused" 431 "$(printf 'X-Fill: %040000d\n' 0 | ask --http1.1 -H "Host: $HOST" -H @- "https://127.0.0.1:$PORT/health")"

ID="chosen-by-a-client-$RANDOM"
ANSWER="$(curl -sk -D - -o /dev/null --max-time 20 -H "Host: $HOST" -H "X-Request-Id: $ID" "https://127.0.0.1:$PORT/health" | tr -d '\r' || true)"
check "Clients cannot choose the id of a request in the audit log" 'x-request-id: *' "$(grep -i '^x-request-id:' <<< "$ANSWER" | grep -v "$ID" | tr '[:upper:]' '[:lower:]' || true)"

# Text planted into a page must not run as a script
script_rule() {
  curl -sk -D - -o /dev/null --max-time 20 -H "Host: $HOST" "https://127.0.0.1:$PORT/login" \
    | tr -d '\r' | grep -i '^content-security-policy:' | grep -o 'script-src [^;]*' || true
}
RULE="$(script_rule)"
check "Pages run only their own scripts" "script-src 'self' 'nonce-*' 'strict-dynamic'" "$RULE"
if [[ -n "$RULE" && "$(script_rule)" != "$RULE" ]]; then ANSWER="different"; else ANSWER="the same again"; fi
check "The value that allows a script is new for every page view" different "$ANSWER"

# What somebody could do who takes over Traefik
check "Traefik cannot read the key of the certificate authority" refused "$(as_traefik 'cat /ca/ca.key > /dev/null && echo readable')"
check "Traefik cannot change its own rules" refused "$(as_traefik 'test -w /tmp/dynamic/routes.yml && echo writable')"

# Leftover processes count towards pids_limit until nothing can be started any more, not even the health check
LEFT="$(docker compose exec -T traefik sh -c '
  for i in 1 2 3; do wget --no-check-certificate -qO- --spider https://127.0.0.1:8443/gateway-health || exit 1; done
  sleep 1; grep -l "^State:.Z" /proc/[0-9]*/status 2>/dev/null | wc -l' 2>/dev/null | tr -d ' \r' || true)"
check "The health check leaves no processes behind" 0 "$LEFT"
check "Docker can stop the gateway without cutting off requests" yes \
  "$(docker compose exec -T traefik sh -c 'kill -0 "$(pidof traefik)" && echo yes' 2>/dev/null | tr -d '\r' || true)"

case "$(get_env_var .env TRAEFIK_DASHBOARD_BIND)" in
  ''|127.*|::1|localhost) ;;
  *) check "The dashboard is closed without a login" '4*' "$(ask -H "Host: localhost" "https://127.0.0.1:$DASHBOARD_PORT/api/rawdata")" ;;
esac

[[ "$FAILED" -eq 0 ]] || err "The gateway is not protected as it should be. See: docs/traefik-ssl.md"
log "All checks passed"
