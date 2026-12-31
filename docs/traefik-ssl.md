---
layout: default
title: Traefik v3 & 3-Way SSL Setup
section: Deployment & SSL
description: Complete guide to Infra Vault's hardened Traefik v3 gateway, local-IP dashboard, and 3-way SSL setup (Self-Signed, Let's Encrypt, Managed/Custom SSL).
---

# 🔐 Traefik v3 Gateway & 3-Way SSL Setup

Infra Vault uses a single hardened **Traefik v3 (`traefik:v3.8.3`)** container (`infra_vault_traefik`) as its reverse proxy and TLS terminator.

---

## 🛡️ 1. Security Controls Built Into Traefik v3

| Control | Implementation in `deploy/traefik/` |
| :--- | :--- |
| **Zero Docker Socket Exposure** | Does **not** mount `/var/run/docker.sock`. Dynamically compiles an isolated File Provider configuration (`/tmp/traefik-static.yml` & `/tmp/dynamic/*.yml`) on boot. |
| **Unprivileged Runtime** | Initializes cert permissions briefly at startup, then drops root privileges permanently (`exec su-exec traefik`, `uid 1001`) on a read-only root filesystem (`tmpfs /tmp`). |
| **Modern TLS & Post-Quantum KEM** | TLS 1.2 & TLS 1.3 only, strict AEAD ECDHE cipher suites, and `X25519MLKEM768` post-quantum hybrid key exchange preferred before `X25519` / `CurveP384` / `CurveP256`. |
| **Host Spoofing & Upgrade Protection** | Only hosts listed in `SITE_ORIGINS` reach backend services (unknown `Host` headers receive `404`). Drops client `X-Real-IP`, `Forwarded`, `Upgrade`, and `X-Powered-By`; enforces `aliasHeadersStrategy: reject` and `allowEncodedNullCharacter: false`. |
| **Flood, Concurrency & Body Caps** | `rateLimit` (`100 req/s`, `burst: 500`), `inFlightReq` (`300`), and per-route `buffering` body limits (`2 MB` standard, `12 MB` imports, `64 MB` backup restore). |
| **Zero-Token Access Logging** | JSON access logs explicitly drop `RequestPath`, `RequestLine`, query parameters, and headers so external burn-link tokens and session JWTs are never written to logs. |
| **Zero Phone-Home Telemetry** | `global.checkNewVersion: false` and `global.sendAnonymousUsage: false` for strict air-gapped compliance. |

---

## ⚙️ 2. Choosing Your SSL Certificate Mode (`TLS_CONFIG`)

Set `TLS_CONFIG` in `.env` to one of the three supported modes below, then run `docker compose up -d --build`:

| Mode | `.env` `TLS_CONFIG` | Port 80 Required? | Best For |
| :--- | :--- | :---: | :--- |
| **1. Self-Signed SSL** | `self-signed` *(or `internal`)* | No | Localhost, LAN IP (`192.168.1.11`), air-gapped private networks |
| **2. Let's Encrypt SSL** | `letsencrypt` | Yes (`http`) / No (`dns`) | Public internet domains (`HTTP-01`) or private/wildcard domains (`DNS-01`) |
| **3. Managed / Custom SSL** | `custom` *(or `/certs/<cert> /certs/<key>`)* | No | Cloudflare Origin CA, AWS ACM/ALB, DigiCert, Sectigo, Step-CA, Enterprise ADCS, Certbot |

---

## 🔐 3. Way 1: Self-Signed SSL (`TLS_CONFIG=self-signed`)

Creates a persistent **ECDSA P-256 Private Root CA** (`infra_vault_traefik_ca` volume) and signs a leaf SAN certificate containing every hostname and IP in `SITE_ORIGINS`. Auto-renews 90 days before expiration and hot-reloads zero-downtime.

### Setup Steps
1. Configure `.env`:
   ```ini
   HTTPS_PORT=8443
   PUBLIC_URL=https://192.168.1.11:8443
   SITE_ORIGINS=https://localhost:8443,https://192.168.1.11:8443
   TLS_CONFIG=self-signed
   ```
   *(Or run `bash scripts/start-lan.sh` to auto-populate LAN IP & export the CA.)*
2. Start the stack:
   ```bash
   docker compose up -d --build --wait
   ```
3. Export the public Root CA file (`infra-vault-ca.crt` contains no private key) and install it on client devices:
   ```bash
   docker compose cp traefik:/tls/ca.crt deploy/certs/infra-vault-ca.crt
   ```

| Client OS | Import Command |
| :--- | :--- |
| **Windows (Admin PowerShell)** | `Import-Certificate -FilePath deploy\certs\infra-vault-ca.crt -CertStoreLocation Cert:\LocalMachine\Root` |
| **macOS** | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain deploy/certs/infra-vault-ca.crt` |
| **Ubuntu / Debian** | `sudo cp deploy/certs/infra-vault-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates` |
| **RHEL / Fedora** | `sudo cp deploy/certs/infra-vault-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust` |

---

## 🌐 4. Way 2: Let's Encrypt Automatic SSL (`TLS_CONFIG=letsencrypt`)

Uses Traefik's native ACME client (`infra_vault_traefik_acme:/letsencrypt/acme.json`, mode `0600`) to automatically request and renew publicly trusted certificates.

> ⚠️ **Requirements:** `SITE_ORIGINS` must contain valid public DNS domain names (never raw IPs or `localhost`), and `LETSENCRYPT_EMAIL` is required. Use Let's Encrypt's staging CA while testing: `LETSENCRYPT_CA_SERVER=https://acme-staging-v02.api.letsencrypt.org/directory`.

### Option 2A: HTTP-01 Challenge (Public Port 80 Open)
1. Point DNS `A`/`AAAA` records for your domain (e.g., `vault.company.com`) to your server's public IP and allow TCP ports `80` and `443`.
2. Set `.env`:
   ```ini
   HTTPS_PORT=443
   PUBLIC_URL=https://vault.company.com
   SITE_ORIGINS=https://vault.company.com
   TLS_CONFIG=letsencrypt
   LETSENCRYPT_EMAIL=ops@company.com
   LETSENCRYPT_CHALLENGE=http
   ```
3. Launch using the Let's Encrypt HTTP-01 Compose overlay (automatically redirects HTTP `80` → HTTPS `443` while letting ACME `/.well-known/acme-challenge/` through):
   ```bash
   docker compose -f docker-compose.yml -f deploy/traefik/docker-compose.letsencrypt.yml up -d --build
   ```

### Option 2B: DNS-01 Challenge (Zero Port 80 Exposure / Wildcard / Intranet)
1. Set `.env` with your DNS provider supported by Traefik/Lego (`cloudflare`, `route53`, `digitalocean`, `gcloud`, etc.) and API credentials:
   ```ini
   HTTPS_PORT=443
   PUBLIC_URL=https://vault.company.com
   SITE_ORIGINS=https://vault.company.com
   TLS_CONFIG=letsencrypt
   LETSENCRYPT_EMAIL=ops@company.com
   LETSENCRYPT_CHALLENGE=dns
   LETSENCRYPT_DNS_PROVIDER=cloudflare
   LETSENCRYPT_DNS_DELAY=10
   LETSENCRYPT_DNS_RESOLVERS=1.1.1.1:53,8.8.8.8:53
   CF_DNS_API_TOKEN=your_cloudflare_dns_edit_token
   ```
2. Start standard Compose (only HTTPS `:443`/`:8443` is exposed):
   ```bash
   docker compose up -d --build
   ```

---

## 📜 5. Way 3: Managed SSL or Custom SSL (`TLS_CONFIG=custom`)

Use this when certificates are provided by:
- **Managed Cloud / CDN SSL:** Cloudflare Origin CA (`SSL/TLS: Full (Strict)`), AWS ACM Private / ALB origin re-encrypt certificates, Azure App Gateway / GCP Load Balancer origin certs.
- **Commercial / Enterprise PKI:** DigiCert, Sectigo, GlobalSign, HashiCorp Vault PKI, Microsoft ADCS, Step-CA, or standalone `certbot`.

### Setup Steps
1. Place the **full certificate chain** (server leaf + intermediate CA) and **private key** inside `deploy/certs/` (git-ignored):
   ```bash
   sudo install -m 644 fullchain.pem deploy/certs/cert.pem
   sudo install -m 600 privkey.pem   deploy/certs/key.pem
   ```
2. Configure `.env`:
   ```ini
   HTTPS_PORT=443
   PUBLIC_URL=https://vault.company.com
   SITE_ORIGINS=https://vault.company.com
   TLS_CONFIG=custom
   # Or specify custom filenames relative to /certs:
   # TLS_CONFIG=/certs/fullchain.pem /certs/privkey.pem
   ```
3. Start or reload Traefik (`docker compose up -d --build`, or `docker compose restart traefik` whenever you rotate `.pem` files). Traefik checks key/certificate matching and expiry at startup and warns when fewer than 14 days remain.

---

## 🧭 6. Traefik Dashboard (Local IP Only)

Traefik's real-time dashboard shows routers, middlewares, TLS status, and backend service health on port **`8088`**:

- **Default Production Safe Binding:** `TRAEFIK_DASHBOARD_BIND=127.0.0.1` (`http://127.0.0.1:8088/dashboard/`) — accessible only on loopback or over SSH tunnel (`ssh -L 8088:127.0.0.1:8088 user@server`).
- **Private LAN Access:** When using `bash scripts/start-lan.sh` or setting `TRAEFIK_DASHBOARD_BIND=0.0.0.0` (or your LAN IP) in `.env`, open `http://<LAN_IP>:8088/dashboard/`.
- **Defense-in-Depth IP & Auth Protection:**
  - By default (when `TRAEFIK_DASHBOARD_ALLOW_IPS` is empty), Traefik attaches `ipAllowList` permitting **only** loopback & private RFC1918 local subnets (`127.0.0.1/32`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`).
  - **Strict Single-IP / Admin Allowlist:** Set `TRAEFIK_DASHBOARD_ALLOW_IPS=192.168.1.50` (or comma-separated IPs/CIDRs) in `.env` and restart Traefik — wide LAN subnets are replaced so **only** loopback + your listed IP(s) can open the dashboard. Any other LAN or public IP receives **`403 Forbidden`**.
  - Optional BasicAuth: generate a bcrypt pair (`htpasswd -nbB admin 'strong-pass'`) and set `TRAEFIK_DASHBOARD_USERS` in `.env`.
