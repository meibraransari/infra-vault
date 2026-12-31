# shellcheck shell=sh
# Used by certs.sh and start.sh. Prints the host names of SITE_ORIGINS, one per line.
# Strict host validation keeps malformed origins out of Traefik dynamic router rules.
fail() {
  echo "[traefik] $*" >&2
  exit 1
}

site_hosts() {
  port="${HTTPS_PORT:-8443}"
  found=""
  for origin in $(printf '%s' "${SITE_ORIGINS:-https://localhost:$port}" | tr ',' ' '); do
    rest="${origin#https://}"
    [ "$rest" != "$origin" ] || fail "SITE_ORIGINS: $origin does not start with https://"
    rest="${rest%/}"
    if printf '%s' "$rest" | grep -Eq '^\[[0-9a-fA-F:.]+\](:[0-9]+)?$'; then
      host="${rest%%]*}]"
    elif printf '%s' "$rest" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]+)?$'; then
      host="${rest%%:*}"
    else
      fail "SITE_ORIGINS: $origin is not a valid address"
    fi
    origin_port="${rest#"$host"}"
    origin_port="${origin_port#:}"
    [ "${origin_port:-443}" = "$port" ] || fail "SITE_ORIGINS: $origin does not use HTTPS_PORT ($port)"
    printf '%s\n' "$host"
    found=1
  done
  [ -n "$found" ] || fail "SITE_ORIGINS is empty"
}
