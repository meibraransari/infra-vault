#!/bin/sh
# Manages certificates for the Traefik HTTPS gateway:
#
#   TLS_CONFIG=self-signed (or internal)     Creates an internal root CA + SAN leaf cert, auto-renewed
#   TLS_CONFIG=custom                        Uses /certs/cert.pem + /certs/key.pem from TLS_CERT_DIR
#   TLS_CONFIG=/certs/a.pem /certs/b.pem     Uses custom certificate & key paths from TLS_CERT_DIR
#   TLS_CONFIG=letsencrypt                   Handled natively by Traefik ACME resolver (skipped here)
#
# When "certs.sh watch" runs in background, any renewed or replaced certificate updates /tls and
# touches /tmp/dynamic/tls.yml so Traefik hot-reloads with zero downtime.
#
# Runs as root. Traefik (uid 1001) can read the certificate and its key, but not the key of the
# authority: devices that trust this authority would accept every certificate made with that key.
set -eu
umask 077

. /traefik/hosts.sh

if [ "${1:-}" = watch ]; then
  trap 'exit 0' TERM INT
  pause="${CERT_RENEW_SECONDS:-43200}"
  while true; do
    sleep "$pause" &
    wait $! || exit 0
    if sh "$0" renew; then
      [ -f /tmp/dynamic/tls.yml ] && touch /tmp/dynamic/tls.yml || true
    fi
  done
fi

MODE="${1:-init}"
TRAEFIK_USER="${TRAEFIK_UID_GID:-1001:1001}"
OUT=/tls
LEAF_DAYS=397
RENEW_BEFORE_SECONDS=$((90 * 24 * 3600))

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

publish() { # <certificate chain> <key>
  [ "$(openssl x509 -in "$1" -noout -pubkey)" = "$(openssl pkey -in "$2" -pubout)" ] \
    || fail "The certificate and the private key do not belong together"
  cp "$1" "$OUT/server.crt.new"
  cp "$2" "$OUT/server.key.new"
  protect "$OUT/server.crt.new" "$OUT/server.key.new"
  mv "$OUT/server.key.new" "$OUT/server.key"
  mv "$OUT/server.crt.new" "$OUT/server.crt"
}

# Traefik may read the key, but not change it
protect() { # <certificate chain> <key>
  chown 0:0 "$1"
  chmod 444 "$1"
  chown "0:${TRAEFIK_USER#*:}" "$2"
  chmod 440 "$2"
}

config="${TLS_CONFIG:-self-signed}"

if [ "$config" = "letsencrypt" ]; then
  exit 0
fi

hosts="$(site_hosts)"

if [ "$config" != "internal" ] && [ "$config" != "self-signed" ]; then
  if [ "$config" = "custom" ]; then
    cert_path="/certs/cert.pem"
    key_path="/certs/key.pem"
  else
    # shellcheck disable=SC2086 # two space-separated paths inside /certs
    set -- $config
    [ $# -eq 2 ] || fail "TLS_CONFIG must be \"self-signed\", \"letsencrypt\", \"custom\", or \"/certs/<cert>.pem /certs/<key>.pem\""
    cert_path="$1"
    key_path="$2"
  fi
  [ -r "$cert_path" ] && [ -r "$key_path" ] || fail "TLS_CONFIG: $cert_path or $key_path is missing or unreadable in TLS_CERT_DIR (deploy/certs)"
  openssl x509 -in "$cert_path" -noout -checkend 0 >/dev/null || fail "The certificate $cert_path has expired or is invalid"
  openssl x509 -in "$cert_path" -noout -checkend $((14 * 24 * 3600)) >/dev/null \
    || echo "[traefik] WARNING: certificate $cert_path expires in less than 14 days" >&2
  rm -f "$OUT/ca.crt" "$OUT/names"
  if [ "$MODE" = "init" ] || ! cmp -s "$cert_path" "$OUT/server.crt" || ! cmp -s "$key_path" "$OUT/server.key"; then
    publish "$cert_path" "$key_path"
    echo "[traefik] Using custom/managed certificate $cert_path, valid until $(openssl x509 -in "$cert_path" -noout -enddate | cut -d= -f2)"
  fi
  exit 0
fi

if [ ! -s /ca/ca.key ] || [ ! -s /ca/ca.crt ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/ca.key"
  openssl req -x509 -new -sha256 -days 3650 -key "$work/ca.key" -out "$work/ca.crt" \
    -subj "/O=Infra Vault/CN=Infra Vault Gateway CA $(date +%Y-%m-%d)" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign'
  cp "$work/ca.key" /ca/ca.key
  cp "$work/ca.crt" /ca/ca.crt
  echo "[traefik] Created a new self-signed Root CA. Import infra-vault-ca.crt on every device."
fi

# Also for an authority from before, when its key belonged to Traefik
chown 0:0 /ca/ca.key /ca/ca.crt
chmod 400 /ca/ca.key
chmod 444 /ca/ca.crt

names=""
for host in $hosts; do
  bare="${host#[}"
  bare="${bare%]}"
  case "$bare" in
    *:*) kind=IP ;;
    *[!0-9.]*) kind=DNS ;;
    *) kind=IP ;;
  esac
  names="${names:+$names,}$kind:$bare"
done

if [ -s "$OUT/server.crt" ] && [ -s "$OUT/server.key" ] && [ "$(cat "$OUT/names" 2>/dev/null)" = "$names" ] \
  && openssl x509 -in "$OUT/server.crt" -noout -checkend "$RENEW_BEFORE_SECONDS" >/dev/null \
  && openssl verify -CAfile /ca/ca.crt "$OUT/server.crt" >/dev/null 2>&1; then
  protect "$OUT/server.crt" "$OUT/server.key"
  [ "$MODE" = "init" ] && echo "[traefik] Keeping active self-signed SAN certificate for $names"
else
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/server.key"
  openssl req -new -sha256 -key "$work/server.key" -subj "/O=Infra Vault/CN=Infra Vault Traefik Gateway" -out "$work/server.csr"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
    "subjectAltName=$names" > "$work/ext"
  openssl x509 -req -sha256 -days "$LEAF_DAYS" -in "$work/server.csr" -CA /ca/ca.crt -CAkey /ca/ca.key \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/ext" -out "$work/server.crt" 2>/dev/null \
    || fail "The self-signed certificate could not be created for $names"
  publish "$work/server.crt" "$work/server.key"
  echo "[traefik] Issued self-signed SAN certificate for $names"
fi

cp /ca/ca.crt "$OUT/ca.crt"
chmod 444 "$OUT/ca.crt"
printf '%s' "$names" > "$OUT/names"
chmod 644 "$OUT/names"
chown 0:0 "$OUT/ca.crt" "$OUT/names"
