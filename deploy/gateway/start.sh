#!/bin/sh
# Writes the nginx configuration for the addresses in SITE_ORIGINS and starts nginx.
set -eu
. /gateway/hosts.sh

hosts="$(site_hosts)"
# The backslash makes nginx take each name literally, whatever it is
KNOWN_HOSTS="$(printf '%s\n' "$hosts" | sort -u | sed 's/.*/\\& 1;/' | tr '\n' ' ')"
HTTPS_PORT="${HTTPS_PORT:-8443}"
export KNOWN_HOSTS HTTPS_PORT
# The list keeps nginx variables such as $host as they are
envsubst '$KNOWN_HOSTS $HTTPS_PORT' < /gateway/nginx.conf.template > /tmp/nginx.conf
nginx -t -q -c /tmp/nginx.conf

# Pick up a renewed certificate without a restart. nginx keeps the old one if the new one is broken.
(
  current="$(cksum < /tls/server.crt)"
  while sleep "${CERT_CHECK_SECONDS:-300}"; do
    latest="$(cksum < /tls/server.crt)" || continue
    [ "$latest" != "$current" ] || continue
    echo "[gateway] The certificate changed, loading it"
    nginx -s reload -c /tmp/nginx.conf && current="$latest"
  done
) &

exec nginx -c /tmp/nginx.conf -g 'daemon off;'
