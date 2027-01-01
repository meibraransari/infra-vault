#!/bin/sh
# Generates Traefik static + dynamic configuration from environment variables and runs Traefik
# as an unprivileged user (uid 1001) on a read-only root filesystem.
#
# What Traefik only has to read belongs to root: the process that talks to the internet can change
# neither its own rules nor its certificate, and cannot read the key of the certificate authority.
set -eu

. /traefik/hosts.sh

TRAEFIK_UID_GID="${TRAEFIK_UID_GID:-1001:1001}"
TLS_MODE="${TLS_CONFIG:-self-signed}"
DASHBOARD_PORT="${TRAEFIK_DASHBOARD_PORT:-8088}"
LOG_LEVEL="${TRAEFIK_LOG_LEVEL:-WARN}"

# Also for volumes from before, when all of them belonged to uid 1001. Only the Let's Encrypt account
# and its certificates are written by Traefik itself.
mkdir -p /tmp/dynamic /ca /tls /letsencrypt
chown 0:0 /tmp/dynamic /ca /tls
chown "$TRAEFIK_UID_GID" /letsencrypt
chmod 755 /tmp/dynamic /tls
chmod 700 /ca /letsencrypt

hosts="$(site_hosts)"

# ─── Limits that follow the memory of the container ─────────────────────────
# Beyond this number of open files new connections have to wait. Without a limit, a few thousand of
# them would use up the memory and end Traefik, and with it the connections of everybody.
memory="$(cat /sys/fs/cgroup/memory.max 2>/dev/null || true)"
case "$memory" in
  ''|*[!0-9]*) memory=268435456 ;;
esac
open_files=$((memory / 40000))
[ "$open_files" -le 65536 ] || open_files=65536
# Fails only where the limit is lower already
# shellcheck disable=SC3045 # not part of POSIX, but the shell of this image (Alpine) has it
ulimit -n "$open_files" 2>/dev/null || true
export GOMEMLIMIT=$((memory / 100 * 80))

# ─── Prepare TLS Mode ────────────────────────────────────────────────────────
IS_LE=0
LE_CHALLENGE="${LETSENCRYPT_CHALLENGE:-http}"
if [ "$TLS_MODE" = "letsencrypt" ]; then
  IS_LE=1
  [ -n "${LETSENCRYPT_EMAIL:-}" ] || fail "LETSENCRYPT_EMAIL is required when TLS_CONFIG=letsencrypt"
  touch /letsencrypt/acme.json
  chmod 600 /letsencrypt/acme.json
  chown "$TRAEFIK_UID_GID" /letsencrypt/acme.json
  if [ "$LE_CHALLENGE" = "dns" ]; then
    [ -n "${LETSENCRYPT_DNS_PROVIDER:-}" ] || fail "LETSENCRYPT_DNS_PROVIDER is required when LETSENCRYPT_CHALLENGE=dns"
    # Access to the DNS provider, one NAME=value per line. In a file, because every provider has
    # other names, and so that only this container gets them.
    if [ -r /certs/dns.env ]; then
      while IFS= read -r line || [ -n "$line" ]; do
        line="$(printf '%s' "$line" | tr -d '\r')"
        case "$line" in
          [A-Z]*=*)
            value="${line#*=}"
            case "$value" in
              \"*\"|\'*\') value="${value#?}"; value="${value%?}" ;;
            esac
            export "${line%%=*}=$value"
            ;;
        esac
      done < /certs/dns.env
    fi
  fi
  for h in $hosts; do
    bare="${h#[}"; bare="${bare%]}"
    case "$bare" in
      localhost|127.*|10.*|192.168.*|172.16.*|172.17.*|172.18.*|172.19.*|172.2[0-9].*|172.3[0-1].*|*:*)
        fail "TLS_CONFIG=letsencrypt requires public DNS hostnames in SITE_ORIGINS (found: $h)"
        ;;
      *[!0-9.]*) ;;
      *) fail "TLS_CONFIG=letsencrypt cannot issue certificates for IP addresses ($h)" ;;
    esac
  done
  echo "[traefik] TLS mode: letsencrypt (challenge=$LE_CHALLENGE, email=${LETSENCRYPT_EMAIL})"
else
  sh /traefik/certs.sh init
fi

# ─── Partition SITE_ORIGINS hosts (localhost omits HSTS) ────────────────────
# Traefik knows IPv6 addresses only without their brackets. With them the whole rule is invalid,
# and the other addresses in it stop working too.
host_expr() {
  bare="${1#[}"
  printf 'Host(`%s`)' "${bare%]}"
}

local_hosts_rule=""
public_hosts_rule=""
for h in $(printf '%s\n' "$hosts" | sort -u); do
  expr="$(host_expr "$h")"
  if [ "$h" = "localhost" ]; then
    local_hosts_rule="${local_hosts_rule:+${local_hosts_rule} || }${expr}"
  else
    public_hosts_rule="${public_hosts_rule:+${public_hosts_rule} || }${expr}"
  fi
done

# ─── Write Static Configuration (/tmp/traefik-static.yml) ────────────────────
cat > /tmp/traefik-static.yml <<EOF
global:
  checkNewVersion: false
  sendAnonymousUsage: false

log:
  level: ${LOG_LEVEL}
  format: json

# Request paths & headers can contain share tokens and session JWTs — drop them from logs.
# The id of an answer is the one in the audit log.
accessLog:
  format: json
  fields:
    defaultMode: keep
    names:
      RequestPath: drop
      RequestLine: drop
    headers:
      defaultMode: drop
      names:
        X-Request-Id: keep
    queryParameters:
      defaultMode: drop

api:
  dashboard: true
  insecure: false
  disableDashboardAd: true

ping:
  entryPoint: dashboard

entryPoints:
  # Everybody connects here. It only counts the open connections of each client, before TLS starts,
  # and hands them on to "websecure": Traefik has no such limit for HTTPS itself.
  outside:
    address: ":8443"
    http:
      aliasHeadersStrategy: reject
    transport:
      respondingTimeouts:
        # For the first message of TLS
        readTimeout: 10s
      lifecycle:
        graceTimeOut: 30s
  websecure:
    address: "127.0.0.1:8444"
    # The address of the client, from "outside"
    proxyProtocol:
      trustedIPs:
        - "127.0.0.1/32"
    http2:
      maxConcurrentStreams: 250
    http:
      sanitizePath: true
      aliasHeadersStrategy: reject
      # The API and the web app refuse more than 16 KB
      maxHeaderBytes: 32768
      maxHeaderValueCount: 500
      encodedCharacters:
        allowEncodedNullCharacter: false
    transport:
      respondingTimeouts:
        # For the whole request: a backup of 64 MB has to arrive within this time
        readTimeout: 180s
        idleTimeout: 65s
      lifecycle:
        graceTimeOut: 30s
  dashboard:
    address: ":${DASHBOARD_PORT}"
    http:
      sanitizePath: true
      aliasHeadersStrategy: reject
EOF

if [ "$IS_LE" -eq 1 ]; then
  if [ "$LE_CHALLENGE" = "http" ]; then
    cat >> /tmp/traefik-static.yml <<EOF
  web:
    address: ":8000"
    http:
      sanitizePath: true
      aliasHeadersStrategy: reject
      redirections:
        entryPoint:
          # The port of the outside, not that of the entry point
          to: ":${HTTPS_PORT:-8443}"
          scheme: https
          permanent: true
EOF
  fi
  cat >> /tmp/traefik-static.yml <<EOF

certificatesResolvers:
  letsencrypt:
    acme:
      email: "${LETSENCRYPT_EMAIL}"
      storage: /letsencrypt/acme.json
EOF
  if [ -n "${LETSENCRYPT_CA_SERVER:-}" ]; then
    cat >> /tmp/traefik-static.yml <<EOF
      caServer: "${LETSENCRYPT_CA_SERVER}"
EOF
  fi
  if [ "$LE_CHALLENGE" = "dns" ]; then
    cat >> /tmp/traefik-static.yml <<EOF
      dnsChallenge:
        provider: "${LETSENCRYPT_DNS_PROVIDER}"
        delayBeforeCheck: ${LETSENCRYPT_DNS_DELAY:-10}
EOF
    if [ -n "${LETSENCRYPT_DNS_RESOLVERS:-}" ]; then
      echo "        resolvers:" >> /tmp/traefik-static.yml
      for r in $(printf '%s' "$LETSENCRYPT_DNS_RESOLVERS" | tr ',' ' '); do
        r="${r#\"}"; r="${r%\"}"; r="${r#\'}"; r="${r%\'}"
        [ -n "$r" ] && echo "          - \"${r}\"" >> /tmp/traefik-static.yml
      done
    fi
  else
    cat >> /tmp/traefik-static.yml <<EOF
      httpChallenge:
        entryPoint: web
EOF
  fi
fi

cat >> /tmp/traefik-static.yml <<EOF

providers:
  file:
    directory: /tmp/dynamic
    watch: true
EOF

# ─── Write Dynamic TLS Configuration (/tmp/dynamic/tls.yml) ─────────────────
cat > /tmp/dynamic/tls.yml <<EOF
tls:
  options:
    default:
      minVersion: VersionTLS12
      sniStrict: false
      cipherSuites:
        - TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        - TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
      curvePreferences:
        - X25519MLKEM768
        - X25519
        - CurveP384
        - CurveP256
EOF

if [ "$IS_LE" -eq 0 ]; then
  cat >> /tmp/dynamic/tls.yml <<EOF
  stores:
    default:
      defaultCertificate:
        certFile: /tls/server.crt
        keyFile: /tls/server.key
  certificates:
    - certFile: /tls/server.crt
      keyFile: /tls/server.key
EOF
fi

# ─── Write Dynamic Routers, Middlewares & Services (/tmp/dynamic/routes.yml) ─
# All limits count each client on its own: with one counter for everybody, a single client could
# use it up and lock all others out. An IPv6 client owns a whole /64 network.
#
# There is no "buffering" here on purpose. It collects a request before anybody has checked who
# sends it, and an answer before it is passed on, so either could fill the memory of the gateway.
# The API limits the size itself, and reads large files only for people who may send them.
cat > /tmp/dynamic/routes.yml <<EOF
tcp:
  middlewares:
    connections-per-client:
      inFlightConn:
        amount: 500
  serversTransports:
    with-client-address:
      proxyProtocol:
        version: 2
  services:
    websecure:
      loadBalancer:
        serversTransport: with-client-address
        servers:
          - address: "127.0.0.1:8444"
  routers:
    https:
      entryPoints:
        - outside
      rule: "HostSNI(\`*\`)"
      middlewares: [connections-per-client]
      service: websecure
      tls:
        passthrough: true
    # Answered with a redirect to https://
    http:
      entryPoints:
        - outside
      rule: "HostSNI(\`*\`)"
      middlewares: [connections-per-client]
      service: websecure

http:
  middlewares:
    rate-limit:
      rateLimit:
        average: 100
        burst: 500
        period: 1s
        sourceCriterion:
          ipStrategy:
            ipv6Subnet: 64
    in-flight:
      inFlightReq:
        amount: 300
        sourceCriterion:
          ipStrategy:
            ipv6Subnet: 64
    security-headers:
      headers:
        customRequestHeaders:
          X-Real-IP: ""
          Forwarded: ""
          Upgrade: ""
          # The API gives every request an id for the audit log. Nobody else may choose it.
          X-Request-Id: ""
          X-Middleware-Subrequest: ""
        customResponseHeaders:
          X-Powered-By: ""
          Server: ""
    hsts-header:
      headers:
        stsSeconds: 31536000
        stsIncludeSubdomains: true
        forceSTSHeader: true
    gateway-health-path:
      replacePath:
        path: /ping
    dashboard-redirect:
      redirectRegex:
        regex: "^(https?://[^/]+)/?$"
        replacement: "\${1}/dashboard/"
        permanent: false
    redirect-to-https-port:
      redirectScheme:
        scheme: https
        port: "${HTTPS_PORT:-8443}"
        permanent: false
    dashboard-https:
      redirectScheme:
        scheme: https
        port: "${DASHBOARD_PORT}"
        permanent: false
    dashboard-local-ip:
      ipAllowList:
        sourceRange:
          - "127.0.0.1/32"
          - "::1/128"
EOF

if [ -n "${TRAEFIK_DASHBOARD_ALLOW_IPS:-}" ]; then
  for cidr in $(printf '%s' "$TRAEFIK_DASHBOARD_ALLOW_IPS" | tr ',' ' '); do
    cidr="${cidr#\"}"; cidr="${cidr%\"}"; cidr="${cidr#\'}"; cidr="${cidr%\'}"
    [ -n "$cidr" ] || continue
    case "$cidr" in
      */*) ;;
      *:*) cidr="${cidr}/128" ;;
      *)   cidr="${cidr}/32" ;;
    esac
    echo "          - \"${cidr}\"" >> /tmp/dynamic/routes.yml
  done
else
  cat >> /tmp/dynamic/routes.yml <<EOF
          - "10.0.0.0/8"
          - "172.16.0.0/12"
          - "192.168.0.0/16"
          - "fc00::/7"
EOF
fi

# The dashboard shows the whole configuration. Opened on this computer only, it needs no login. As
# soon as other devices can reach it, it needs one, and HTTPS so that nobody reads the password.
dashboard_users="${TRAEFIK_DASHBOARD_USERS:-}"
if [ -n "${TRAEFIK_DASHBOARD_PASSWORD:-}" ]; then
  dashboard_users="admin:$(printf '%s' "$TRAEFIK_DASHBOARD_PASSWORD" | openssl passwd -apr1 -stdin)${dashboard_users:+,$dashboard_users}"
fi
DASHBOARD_ON=1
DASHBOARD_TLS=0
case "${TRAEFIK_DASHBOARD_BIND:-127.0.0.1}" in
  127.*|::1|\[::1\]|localhost) ;;
  *)
    DASHBOARD_TLS=1
    if [ -z "$dashboard_users" ]; then
      DASHBOARD_ON=0
      echo "[traefik] The dashboard is off: with TRAEFIK_DASHBOARD_BIND=$TRAEFIK_DASHBOARD_BIND other devices can reach it, so it needs TRAEFIK_DASHBOARD_PASSWORD" >&2
    fi
    ;;
esac

DASHBOARD_MIDDLEWARES="rate-limit, dashboard-local-ip"
if [ -n "$dashboard_users" ]; then
  cat >> /tmp/dynamic/routes.yml <<EOF
    dashboard-auth:
      basicAuth:
        removeHeader: true
        users:
EOF
  for user in $(printf '%s' "$dashboard_users" | tr ',' ' '); do
    echo "          - \"${user}\"" >> /tmp/dynamic/routes.yml
  done
  DASHBOARD_MIDDLEWARES="$DASHBOARD_MIDDLEWARES, dashboard-auth"
fi

cat >> /tmp/dynamic/routes.yml <<EOF

  services:
    api-svc:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: "http://api:8081"
    web-svc:
      loadBalancer:
        passHostHeader: true
        servers:
          - url: "http://frontend:8082"

  routers:
    gateway-health:
      entryPoints:
        - websecure
      rule: "Path(\`/gateway-health\`)"
      priority: 300
      middlewares:
        - gateway-health-path
      service: ping@internal
      tls: {}

EOF

if [ "$DASHBOARD_ON" -eq 1 ]; then
  # Only by an address of this installation. Otherwise a web page could point a name of its own at
  # this computer and read the dashboard through the browser of somebody who works here.
  dashboard_hosts="$(host_expr localhost) || $(host_expr 127.0.0.1) || $(host_expr '[::1]')${public_hosts_rule:+ || $public_hosts_rule}"
  dashboard_tls=""
  if [ "$DASHBOARD_TLS" -eq 1 ]; then
    dashboard_tls="      tls: {}"
    cat >> /tmp/dynamic/routes.yml <<EOF
    dashboard-to-https:
      entryPoints:
        - dashboard
      rule: "${dashboard_hosts}"
      priority: 50
      middlewares: [rate-limit, dashboard-local-ip, dashboard-https]
      service: noop@internal

EOF
  fi
  cat >> /tmp/dynamic/routes.yml <<EOF
    dashboard-root:
      entryPoints:
        - dashboard
      rule: "(${dashboard_hosts}) && Path(\`/\`)"
      priority: 250
      middlewares: [${DASHBOARD_MIDDLEWARES}, dashboard-redirect]
      service: api@internal
${dashboard_tls}

    dashboard-ui:
      entryPoints:
        - dashboard
      rule: "(${dashboard_hosts}) && (PathPrefix(\`/api\`) || PathPrefix(\`/dashboard\`))"
      priority: 200
      middlewares: [${DASHBOARD_MIDDLEWARES}]
      service: api@internal
${dashboard_tls}

EOF
fi

emit_host_routers() {
  suffix="$1"
  host_rule="$2"
  use_hsts="$3"

  extra_mw=""
  if [ "$use_hsts" -eq 1 ]; then
    extra_mw=", hsts-header"
  fi
  tls_block="      tls: {}"
  if [ "$IS_LE" -eq 1 ]; then
    tls_block="      tls:
        certResolver: letsencrypt"
  fi

  cat >> /tmp/dynamic/routes.yml <<EOF
    api-routes-${suffix}:
      entryPoints:
        - websecure
      rule: "(${host_rule}) && (PathPrefix(\`/api/\`) || Path(\`/health\`) || Path(\`/docs\`) || PathPrefix(\`/docs/\`) || Path(\`/api-docs\`) || PathPrefix(\`/api-docs/\`))"
      priority: 150
      middlewares: [rate-limit, in-flight, security-headers${extra_mw}]
      service: api-svc
${tls_block}

    # Pages and files: nothing is ever sent to the web app
    web-routes-${suffix}:
      entryPoints:
        - websecure
      rule: "(${host_rule}) && (Method(\`GET\`) || Method(\`HEAD\`))"
      priority: 100
      middlewares: [rate-limit, in-flight, security-headers${extra_mw}]
      service: web-svc
${tls_block}

    http-upgrade-${suffix}:
      entryPoints:
        - websecure
      rule: "${host_rule}"
      priority: 50
      middlewares: [rate-limit, redirect-to-https-port]
      service: noop@internal
EOF
}

if [ -n "$local_hosts_rule" ]; then
  emit_host_routers "local" "$local_hosts_rule" 0
fi
if [ -n "$public_hosts_rule" ]; then
  emit_host_routers "public" "$public_hosts_rule" 1
fi

chown "0:${TRAEFIK_UID_GID#*:}" /tmp/traefik-static.yml /tmp/dynamic/*.yml
chmod 640 /tmp/traefik-static.yml /tmp/dynamic/*.yml

# Renews the self-signed certificate and picks up replaced ones, without downtime. As root, which
# alone can read the key of the authority.
if [ "$IS_LE" -eq 0 ]; then
  sh /traefik/certs.sh watch &
fi

exec su-exec traefik traefik --configFile=/tmp/traefik-static.yml
