#!/bin/sh
# Provides the certificate of the HTTPS gateway and renews it in time.
#
#   TLS_CONFIG=internal                        own certificate authority, created on first use
#   TLS_CONFIG=/certs/cert.pem /certs/key.pem  your certificate from TLS_CERT_DIR (deploy/certs)
#
# The private key of the certificate authority stays in /ca, which the gateway cannot see.
# "certs.sh watch" repeats the check twice a day, so neither a renewal by us nor new files in
# deploy/certs need a restart. The container is healthy while the last check succeeded.
set -eu
umask 077

if [ "${1:-}" = watch ]; then
  trap 'exit 0' TERM INT
  while true; do
    if sh "$0"; then
      touch /tmp/ready
      pause="${CERT_RENEW_SECONDS:-43200}"
    else
      rm -f /tmp/ready
      pause=60
    fi
    sleep "$pause" &
    wait $!
  done
fi

. /gateway/hosts.sh

NGINX_USER=101:101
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
  chmod 444 "$OUT/server.crt.new"
  chmod 400 "$OUT/server.key.new"
  chown "$NGINX_USER" "$OUT/server.key.new"
  mv "$OUT/server.key.new" "$OUT/server.key"
  mv "$OUT/server.crt.new" "$OUT/server.crt"
}

chmod 755 "$OUT"
hosts="$(site_hosts)"
config="${TLS_CONFIG:-internal}"

if [ "$config" != internal ]; then
  # shellcheck disable=SC2086 # two paths, separated by a space
  set -- $config
  [ $# -eq 2 ] || fail "TLS_CONFIG must be \"internal\" or \"/certs/<certificate>.pem /certs/<key>.pem\""
  [ -r "$1" ] && [ -r "$2" ] || fail "TLS_CONFIG: $1 or $2 is missing in TLS_CERT_DIR (deploy/certs)"
  openssl x509 -in "$1" -noout -checkend 0 >/dev/null || fail "The certificate $1 has expired or is not a certificate"
  openssl x509 -in "$1" -noout -checkend $((14 * 24 * 3600)) >/dev/null \
    || echo "[gateway] WARNING: the certificate $1 expires in less than 14 days" >&2
  rm -f "$OUT/ca.crt" "$OUT/names"
  publish "$1" "$2"
  echo "[gateway] Using your certificate $1, valid until $(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)"
  exit 0
fi

if [ ! -s /ca/ca.key ] || [ ! -s /ca/ca.crt ]; then
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/ca.key"
  openssl req -x509 -new -sha256 -days 3650 -key "$work/ca.key" -out "$work/ca.crt" \
    -subj "/O=Infra Vault/CN=Infra Vault Gateway CA $(date +%Y-%m-%d)" \
    -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' -addext 'keyUsage=critical,keyCertSign,cRLSign'
  cp "$work/ca.key" /ca/ca.key
  cp "$work/ca.crt" /ca/ca.crt
  echo "[gateway] Created a new certificate authority. Import its root certificate on every device."
fi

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
  echo "[gateway] Keeping the certificate for $names"
else
  openssl ecparam -name prime256v1 -genkey -noout -out "$work/server.key"
  openssl req -new -sha256 -key "$work/server.key" -subj "/O=Infra Vault/CN=Infra Vault Gateway" -out "$work/server.csr"
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
    "subjectAltName=$names" > "$work/ext"
  openssl x509 -req -sha256 -days "$LEAF_DAYS" -in "$work/server.csr" -CA /ca/ca.crt -CAkey /ca/ca.key \
    -set_serial "0x$(openssl rand -hex 16)" -extfile "$work/ext" -out "$work/server.crt" 2>/dev/null \
    || fail "The certificate could not be created for $names"
  publish "$work/server.crt" "$work/server.key"
  echo "[gateway] Created a certificate for $names"
fi
cp /ca/ca.crt "$OUT/ca.crt"
chmod 444 "$OUT/ca.crt"
printf '%s' "$names" > "$OUT/names"
