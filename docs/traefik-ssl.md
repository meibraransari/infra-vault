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
| **Unprivileged Runtime** | Initializes cert permissions briefly at startup, then drops root privileges permanently (`exec su-exec traefik`, `uid 1001`) on a read-only root filesystem (`tmpfs /tmp`). The rules, the certificate and the CA belong to root: the process that talks to the internet can **neither change its own rules nor read the private CA key**. |
| **Modern TLS & Post-Quantum KEM** | TLS 1.2 & TLS 1.3 only, strict AEAD ECDHE cipher suites, and `X25519MLKEM768` post-quantum hybrid key exchange preferred before `X25519` / `CurveP384` / `CurveP256`. |
| **Host Spoofing & Upgrade Protection** | Only hosts listed in `SITE_ORIGINS` reach backend services (unknown `Host` headers receive `404`). Drops client `X-Real-IP`, `Forwarded`, `Upgrade`, `X-Request-Id`, `X-Middleware-Subrequest`, and `X-Powered-By`; enforces `aliasHeadersStrategy: reject` and `allowEncodedNullCharacter: false`. Only `GET` and `HEAD` reach the web app. |
| **Flood & Concurrency Limits per Client** | Each client address (IPv6: each `/64` network) has its own limits: `500` open connections, `300` requests at the same time, `100 req/s` with `burst: 500`. One client that uses up its limits **cannot lock out anybody else**. |
| **Nothing Is Collected in Memory** | The gateway passes requests and downloads on without storing them, so unfinished uploads cannot fill it up. Headers above `32 KB` are refused (`431`), and a request has to arrive within 3 minutes. The API limits the size itself (`1 MB` standard, `12 MB` import files, `64 MB` backup restore), and reads large files only for people who may send them. |
| **Limits That Follow `TRAEFIK_MEMORY_LIMIT`** | The number of open connections and the memory target are worked out at the start from the memory of the container (about 6,700 connections with `256 MB`). |
| **Zero-Token Access Logging** | JSON access logs explicitly drop `RequestPath`, `RequestLine`, query parameters, and headers so external burn-link tokens and session JWTs are never written to logs. The only header kept is `X-Request-Id`: it is the same id as `requestId` in the audit log, so an entry can be traced to its connection. |
| **Zero Phone-Home Telemetry** | `global.checkNewVersion: false` and `global.sendAnonymousUsage: false` for strict air-gapped compliance. |

### 🩺 Self-Check of the Running Gateway

Run this after every change in `deploy/traefik/` or of the gateway settings in `.env` (CI runs it on every push). It only sends a few requests to this computer and changes nothing. It also checks that the pages of the web app run no scripts but their own, and that the health check of the gateway leaves no processes behind:

```bash
bash scripts/check-gateway.sh
```

### 🌊 Floods From Many Addresses

The limits count each client on its own. If the server is open to the internet, add a limit for new connections at the firewall as well, or put a CDN / DDoS protection in front. A CDN may store `/_next/static/`, but never the pages: each page view has its own [one-time value for scripts](./architecture.html). Docker's published ports pass the `DOCKER-USER` chain, not `INPUT`:

```bash
sudo iptables -I DOCKER-USER -p tcp -m conntrack --ctorigdstport 443 --ctstate NEW -m hashlimit \
  --hashlimit-name infravault --hashlimit-above 50/sec --hashlimit-burst 200 --hashlimit-mode srcip -j DROP
```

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
   Separate the addresses with a comma. IPv6 addresses stand in brackets, as in `https://[fd00::12]:8443`.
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
   **Other providers** need other names, see the [list of Lego](https://go-acme.github.io/lego/dns/). Put them into `deploy/certs/dns.env` (git-ignored), one `NAME=value` per line. Only the gateway gets them:
   ```ini
   AWS_ACCESS_KEY_ID=...
   AWS_SECRET_ACCESS_KEY=...
   AWS_REGION=eu-central-1
   ```
   If a value is the path of a file, for example of a Google service account, put the file into `deploy/certs/` as well, name it as `/certs/<file>`, and make it readable for uid `1001`.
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
3. Start the stack (`docker compose up -d --build`). Key/certificate matching and expiry are checked at the start, with a warning when fewer than 14 days remain.
4. **Renewing:** just replace the `.pem` files. The new certificate is picked up **without a restart** within 12 hours (`CERT_RENEW_SECONDS`), or at once with `docker compose restart traefik`. If certificate and key do not belong together, the old pair stays in use and the log says so.

---

## 🧭 6. Traefik Dashboard (Local IP Only)

Traefik's real-time dashboard shows routers, middlewares, TLS status, and backend service health on port **`8088`**:

- **Default Production Safe Binding:** `TRAEFIK_DASHBOARD_BIND=127.0.0.1` (`http://127.0.0.1:8088/dashboard/`) — accessible only on loopback or over SSH tunnel (`ssh -L 8088:127.0.0.1:8088 user@server`). No login needed.
- **Private LAN Access:** With `TRAEFIK_DASHBOARD_BIND=0.0.0.0` (or your LAN IP) in `.env`, other devices can reach the dashboard. It then **needs a login and is served over HTTPS only**: open `https://<LAN_IP>:8088/dashboard/` and sign in as `admin` with `TRAEFIK_DASHBOARD_PASSWORD`. `bash scripts/start-lan.sh` generates this password in `.env`. Without one, the dashboard stays off and the log of the gateway says why.
- **Defense-in-Depth IP & Auth Protection:**
  - By default (when `TRAEFIK_DASHBOARD_ALLOW_IPS` is empty), Traefik attaches `ipAllowList` permitting **only** loopback & private RFC1918 local subnets (`127.0.0.1/32`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`).
  - **Strict Single-IP / Admin Allowlist:** Set `TRAEFIK_DASHBOARD_ALLOW_IPS=192.168.1.50` (or comma-separated IPs/CIDRs) in `.env` and restart Traefik — wide LAN subnets are replaced so **only** loopback + your listed IP(s) can open the dashboard. Any other LAN or public IP receives **`403 Forbidden`**.
  - **More users:** generate a bcrypt pair for each (`htpasswd -nbB ops 'strong-pass'`) and set `TRAEFIK_DASHBOARD_USERS='ops:$2y$05$...'` in `.env`, comma-separated. Keep the **single quotes**: without them Docker Compose replaces everything after a `$`.
  - The dashboard answers only to `localhost` and the hosts in `SITE_ORIGINS`, so a website somebody opens cannot read it through a DNS name of its own (DNS rebinding).
