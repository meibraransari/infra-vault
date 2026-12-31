#!/bin/sh
# Generates Traefik static + dynamic configuration from environment variables and runs Traefik
# as an unprivileged user (uid 1001) on a read-only root filesystem.
set -eu

. /traefik/hosts.sh

TRAEFIK_UID_GID="${TRAEFIK_UID_GID:-1001:1001}"
TLS_MODE="${TLS_CONFIG:-self-signed}"
DASHBOARD_PORT="${TRAEFIK_DASHBOARD_PORT:-8088}"
LOG_LEVEL="${TRAEFIK_LOG_LEVEL:-WARN}"

# Ensure named volumes & tmp dynamic directory are owned by uid 1001 before dropping root
mkdir -p /tmp/dynamic /ca /tls /letsencrypt
chmod 755 /tmp/dynamic /tls
chmod 700 /ca /letsencrypt
chown "$TRAEFIK_UID_GID" /tmp/dynamic /ca /tls /letsencrypt

hosts="$(site_hosts)"

# ─── Prepare TLS Mode ────────────────────────────────────────────────────────
IS_LE=0
LE_CHALLENGE="${LETSENCRYPT_CHALLENGE:-http}"
if [ "$TLS_MODE" = "letsencrypt" ]; then
  IS_LE=1
  [ -n "${LETSENCRYPT_EMAIL:-}" ] || fail "LETSENCRYPT_EMAIL is required when TLS_CONFIG=letsencrypt"
  touch /letsencrypt/acme.json
  chmod 600 /letsencrypt/acme.json
  chown "$TRAEFIK_UID_GID" /letsencrypt/acme.json
  if [ "$LE_CHALLENGE" = "dns" ] && [ -z "${LETSENCRYPT_DNS_PROVIDER:-}" ]; then
    fail "LETSENCRYPT_DNS_PROVIDER is required when LETSENCRYPT_CHALLENGE=dns"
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
elif [ "$TLS_MODE" = "internal" ] || [ "$TLS_MODE" = "self-signed" ]; then
  su-exec traefik sh /traefik/certs.sh init
else
  sh /traefik/certs.sh init
fi

# ─── Partition SITE_ORIGINS hosts (localhost omits HSTS) ────────────────────
local_hosts_rule=""
public_hosts_rule=""
for h in $(printf '%s\n' "$hosts" | sort -u); do
  expr="Host(\`${h}\`)"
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
accessLog:
  format: json
  fields:
    defaultMode: keep
    names:
      RequestPath: drop
      RequestLine: drop
    headers:
      defaultMode: drop
    queryParameters:
      defaultMode: drop

api:
  dashboard: true
  insecure: false
  disableDashboardAd: true

ping:
  entryPoint: dashboard

entryPoints:
  websecure:
    address: ":8443"
    http2:
      maxConcurrentStreams: 250
    http:
      sanitizePath: true
      aliasHeadersStrategy: reject
      maxHeaderBytes: 1048576
      maxHeaderValueCount: 500
      encodedCharacters:
        allowEncodedNullCharacter: false
    transport:
      respondingTimeouts:
        readTimeout: 60s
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
          to: websecure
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
cat > /tmp/dynamic/routes.yml <<EOF
http:
  middlewares:
    rate-limit:
      rateLimit:
        average: 100
        burst: 500
        period: 1s
    in-flight:
      inFlightReq:
        amount: 300
    limit-body-2m:
      buffering:
        maxRequestBodyBytes: 2097152
        memRequestBodyBytes: 2097152
    limit-body-12m:
      buffering:
        maxRequestBodyBytes: 12582912
        memRequestBodyBytes: 12582912
    limit-body-64m:
      buffering:
        maxRequestBodyBytes: 67108864
        memRequestBodyBytes: 16777216
    security-headers:
      headers:
        customRequestHeaders:
          X-Real-IP: ""
          Forwarded: ""
          Upgrade: ""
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

DASHBOARD_MIDDLEWARES="dashboard-local-ip"
if [ -n "${TRAEFIK_DASHBOARD_USERS:-}" ]; then
  cat >> /tmp/dynamic/routes.yml <<EOF
    dashboard-auth:
      basicAuth:
        users:
          - "${TRAEFIK_DASHBOARD_USERS}"
EOF
  DASHBOARD_MIDDLEWARES="dashboard-local-ip, dashboard-auth"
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

    dashboard-root:
      entryPoints:
        - dashboard
      rule: "Path(\`/\`)"
      priority: 250
      middlewares: [${DASHBOARD_MIDDLEWARES}, dashboard-redirect]
      service: api@internal

    dashboard-ui:
      entryPoints:
        - dashboard
      rule: "PathPrefix(\`/api\`) || PathPrefix(\`/dashboard\`)"
      priority: 200
      middlewares: [${DASHBOARD_MIDDLEWARES}]
      service: api@internal
EOF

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
    backup-restore-${suffix}:
      entryPoints:
        - websecure
      rule: "(${host_rule}) && Path(\`/api/v1/system-settings/backup/restore\`)"
      priority: 200
      middlewares: [rate-limit, in-flight, limit-body-64m, security-headers${extra_mw}]
      service: api-svc
${tls_block}

    transfers-import-${suffix}:
      entryPoints:
        - websecure
      rule: "(${host_rule}) && (Path(\`/api/v1/transfers/import\`) || Path(\`/api/v1/transfers/import/preview\`))"
      priority: 200
      middlewares: [rate-limit, in-flight, limit-body-12m, security-headers${extra_mw}]
      service: api-svc
${tls_block}

    api-routes-${suffix}:
      entryPoints:
        - websecure
      rule: "(${host_rule}) && (PathPrefix(\`/api/\`) || Path(\`/health\`) || Path(\`/docs\`) || PathPrefix(\`/docs/\`) || Path(\`/api-docs\`) || PathPrefix(\`/api-docs/\`))"
      priority: 150
      middlewares: [rate-limit, in-flight, limit-body-2m, security-headers${extra_mw}]
      service: api-svc
${tls_block}

    web-routes-${suffix}:
      entryPoints:
        - websecure
      rule: "${host_rule}"
      priority: 100
      middlewares: [rate-limit, in-flight, limit-body-2m, security-headers${extra_mw}]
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

chmod 600 /tmp/traefik-static.yml /tmp/dynamic/*.yml
chown -R "$TRAEFIK_UID_GID" /tmp/traefik-static.yml /tmp/dynamic

# Watch & renew self-signed/custom certs without downtime under unprivileged uid 1001
if [ "$IS_LE" -eq 0 ] && { [ "$TLS_MODE" = "internal" ] || [ "$TLS_MODE" = "self-signed" ]; }; then
  su-exec traefik sh /traefik/certs.sh watch &
fi

exec su-exec traefik traefik --configFile=/tmp/traefik-static.yml
