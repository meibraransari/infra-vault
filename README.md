<div align="center">

<img src="apps/frontend/public/infra-vault-logo.svg" alt="Infra Vault Logo" width="96" height="96" />

# 🛡️ Infra Vault

**Zero-Trust, Air-Gapped Ready Infrastructure &amp; DevOps Secrets Control Plane**  
_Encrypt everything in RAM. Share at micro-level with expiry. Own every bit of your infrastructure._

[![GitHub Repository](https://img.shields.io/badge/GitHub-infra--vault-14B8A6?style=for-the-badge&logo=github)](https://github.com/meibraransari/infra-vault)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178C6?style=for-the-badge&logo=typescript&logoColor=white)](./apps/api)
[![PostgreSQL 18](https://img.shields.io/badge/PostgreSQL-18-336791?style=for-the-badge&logo=postgresql&logoColor=white)](./docker-compose.yml)
[![Redis 8.12](https://img.shields.io/badge/Redis-8.12-DC382D?style=for-the-badge&logo=redis&logoColor=white)](./docker-compose.yml)
[![AES-256-GCM](https://img.shields.io/badge/AES--256--GCM-Envelope%20KMS-10B981?style=for-the-badge)](#)
[![Air-Gapped Ready](https://img.shields.io/badge/100%25%20Offline-Air--Gapped%20Ready-0EA5E9?style=for-the-badge)](#)
[![License](https://img.shields.io/badge/License-PolyForm%20Noncommercial%201.0.0-F59E0B?style=for-the-badge)](./LICENSE)

<br />

<img src="apps/frontend/public/infra-vault-hero.jpg" alt="Infra Vault Zero-Trust Architecture" width="760" />

<br /><br />

[**📖 Official Documentation (GitHub Pages)**](https://meibraransari.github.io/infra-vault/) · [**✨ Features Matrix**](./docs/features-reference.md) · [**⚡ Quick Start**](#-quick-start) · [**🔐 3-Way SSL**](./docs/traefik-ssl.md) · [**🏭 Production**](./docs/deployment-production.md) · [**🔌 API Reference**](./docs/api-reference.md) · [**🆚 Comparison**](#-comparison-infra-vault-vs-popular-alternatives)

</div>

---

## ✨ Overview

**Infra Vault** is a self-hosted, enterprise-grade infrastructure secrets control plane engineered for DevOps, SRE, Platform Engineering, and multi-client teams. Built with **TypeScript, Express, Prisma ORM, PostgreSQL 18, Redis 8.12, and Next.js 16**, it pairs **AES-256-GCM envelope encryption** with **6-tier time-bound micro-sharing**, **mandatory/optional offline TOTP 2FA**, **RBAC & session management**, **HMAC-SHA256 audit chains**, and a **100% air-gapped runtime bundle** (zero external JS, CSS, or font CDNs).

---

## 🛡️ Core Capabilities

> 📚 Full A-to-Z documentation is published at **[`https://meibraransari.github.io/infra-vault/`](https://meibraransari.github.io/infra-vault/)** (source in [`docs/`](./docs/index.md)) — covering [**all Features**](./docs/features-reference.md), [**Prerequisites**](./docs/prerequisites.md), [**Traefik & 3-Way SSL**](./docs/traefik-ssl.md), [**Production Setup**](./docs/deployment-production.md), and [**API Reference**](./docs/api-reference.md).

| Core Pillar | What You Get Out of the Box |
| :--- | :--- |
| **🏢 5-Layer Infrastructure Hierarchy** | `Organization → Project → Environment (Dev / Quality / Staging / Prod / Custom) → Nested Folders (server-9/db) → Typed Credentials`, complete with org avatars, metadata, and guided **① ② ③** onboarding. |
| **🔐 35 Typed Credentials & Envelope KMS** | Cloud, Database, DevOps, Network, SSH (`Ed25519` RAM keygen), and multi-row `.env` import/export — each protected by a unique **AES-256-GCM DEK** wrapped by `ENCRYPTION_MASTER_KEY`, plus sequential versioning (`v1 → vN`), rollback, rotation tracking, and a unified sidebar **♻️ Recycle Bin** (Credentials, Folders, Envs, Projects, Roles & Webhooks). |
| **📥 Import & 📤 Export by File** | Move in within minutes: download a **template** (CSV for Excel, or JSON) for any of the 35 types, fill it in, **check it row by row** and import up to 5,000 credentials at once, or bring your `.env` files. Export a **selection, folder, subfolder, environment, project or organization** as a passphrase-encrypted file. Follows roles and a permission of its own, never available through shares or temporary access, and every exported credential is audited. |
| **🔗 6-Tier Time-Bound Micro-Sharing** | Share **Tenant**, **Project**, **Environment**, **Folder**, **Sub-Folder**, or **Single Credential** (`READ` / `WRITE` + expiry) across teams **without** granting permanent org/project membership, plus PIN-protected Burn-After-Reading external drops. |
| **🛡️ Zero-Trust Auth, SSO, LDAP, 2FA, Micro-RBAC & Sessions** | **OIDC SSO (PKCE S256)**, **LDAP / Active Directory (LDAPS/StartTLS)**, **SCIM 2.0 Provisioning**, **Granular Role Mapping**, Built-in + Custom 16-permission RBAC Matrix + **Per-User Micro-Permission Overrides & Permission-Driven GUI**, **Offline RFC 6238 TOTP 2FA** (`REQUIRE_TOTP_2FA`), **Active Session Manager**, and **JIT elevation**. |
| **🤖 Machine Passports & Federated Workloads** | Secretless **Federated Workload Credentials** (GitHub Actions, GitLab CI, Kubernetes OIDC JWT exchange) + short-lived `bv_...` Machine Passports with **IP/CIDR binding**, **Infisical-style `iv-run.sh` (`run`, `export`, `get`, `--watch`)**, `.infravault.json` config, and single-call atomic `/runtime-bundle`. |
| **📜 Audit Trail, Alerts & Live Control Plane** | Tamper-evident **HMAC-SHA256 audit logs** with Source IP attribution, **9 native Alert Providers** (**Slack, Google Chat, Discord, Microsoft Teams, PagerDuty, Datadog, Mattermost, Telegram & SIEM**) + **Security Digest**, **90 hot-reloaded PostgreSQL `system_setting` controls**, Encrypted `.ivbackup` Disaster Recovery & Master KEK Re-Wrap, Executive/per-page Analytics Dashboards, and live **`System Info`**. |

---

## 📚 Documentation (GitHub Pages & `docs/`)

All documentation has been unified into the structured [**`docs/`**](./docs/index.md) portal (published on GitHub Pages at **[https://meibraransari.github.io/infra-vault/](https://meibraransari.github.io/infra-vault/)**):

- **🌐 [Online Documentation Portal (`docs/`)](https://meibraransari.github.io/infra-vault/)** — Modular beginner-to-enterprise documentation with categorized sidebar navigation, instant search, and Prev/Home/Next page navigation.
- **✨ [Features Matrix & Guide Index](./docs/features-reference.md)** — Clean module-by-module capability index linking directly to focused deep-dive guides across dashboards, vault, sharing, RBAC, SSO, CLI, and operations.
- **📋 [Prerequisites](./docs/prerequisites.md) & [Quick Start](./docs/quick-start.md)** — System sizing, Docker/Linux requirements, LAN setup, and initial Owner registration.
- **🔐 [Traefik v3 & 3-Way SSL](./docs/traefik-ssl.md) & [Production Deployment](./docs/deployment-production.md)** — Self-Signed CA, Let's Encrypt (HTTP-01/DNS-01), Managed/Custom SSL, Local-IP Dashboard, backups, monitoring, and key rotation.
- **🔌 [Complete REST API Reference](./docs/api-reference.md)** & **[Upgrades / Troubleshooting](./docs/troubleshooting-upgrades.md)** — Full endpoints, schemas, rate limits, Machine Passports, `iv-run.sh`, and Admin CLI.

---

## 🆚 Comparison: Infra Vault vs. Popular Alternatives

| Capability | 🛡️ Infra Vault | Infisical | Vaultwarden (Bitwarden) | HashiCorp Vault | Doppler |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Deployment & License Model** | **Self-Hosted Docker, source available, free for noncommercial use** *(PG 18 + Redis 8)* | Freemium Docker / SaaS | Free Self-Hosted Binary/Docker | Binary / Cluster / HCP | Cloud SaaS Only |
| **Paid Tier / Feature Paywalls** | **None (All RBAC, Audit & Sharing unlocked)** | Paid tiers for Custom Roles & Audit | None (fixed org roles) | Enterprise HSM / Namespaces gated | Per-seat SaaS tiers |
| **Air-Gapped / Offline Runtime Ready** | **Yes (Local WOFF2 fonts, Swagger & static bundles)** | Partial (telemetry/CDN checks) | Yes | Yes (UI bundled) | No (Cloud SaaS) |
| **Vault Hierarchy** | `Org → Project → Env → Nested Folders/Subfolders → Secret` | `Org → Project → Env → Folder → Secret` | `Org → Collection → Item` | Mounts + KV Paths | `Workplace → Project → Config` |
| **Typed Infra Schemas + SSH Keygen** | **35 Infra Templates + CSV/JSON/`.env` Import + Encrypted Export + Ed25519 Keygen** | Generic KV (+ integrations) | Login/Card/Note/Identity/SSH | Separate secret engines | Key/Value + `.env` |
| **True Versioning + Unified Recycle Bin** | **Sequential `v1..vN` + One-Click Reactivate + Sidebar Recycle Bin (Creds, Folders, Envs, Projects, Users, Roles & Alerts) + Auto-Purge** | Version snapshots + Trash | Password history + Trash | KV v2 versions | Config rollback logs |
| **6-Tier Time-Bound Micro-Sharing** | **Tenant, Project, Env, Folder, Sub-Folder & Single Secret (`READ`/`WRITE` + Expiry + Searchable Recipients)** | Single-level / Limited | Org Collection / Send | Policy + TTL tokens | Env-wide access |
| **Burn-After-Reading Drops w/ PIN** | **Yes (`maxViews` atomic counter + bcrypt PIN + Org Manager + Ack/Remaining Receipt)** | Secret share links | Bitwarden Send | Cubbyhole wrapping | Limited |
| **Offline TOTP 2FA & Org Enforcement** | **Yes (RFC 6238 QR + `REQUIRE_TOTP_2FA` + Recovery Codes)** | Enterprise SSO / 2FA | Built-in TOTP | External OIDC / MFA | Built-in MFA |
| **Live Session Manager & RBAC Kickout** | **Yes (`user_session` IP/UA + User Self-Signout + Admin Kick + Owner Global Kill Switch)** | Session tokens | Web vault deauth | Lease/Token revoke | Paid audit/sessions |
| **Custom + Per-User Micro-Permissions & GUI Access Control** | **Yes (`16` permissions across `custom_role`, `builtin_role_override` & per-user `+Grant / -Revoke` overrides driving exact Sidebar, tabs, Command Palette & API `403` guards)** | Paid tier for Custom Roles | Fixed built-in roles | HCL Policies | Paid tier |
| **Enterprise Identity (OIDC SSO, LDAP/AD, SCIM 2.0 & Role Mapping)** | **Included (PKCE OIDC + Zero-Dep LDAPS/StartTLS + SCIM + Live Claim Simulator)** | Enterprise / Paid SSO & SCIM | Basic / Paid SAML & SCIM | Paid Enterprise Namespaces | Paid Team / Enterprise |
| **Secretless Federated Workload Identity (CI/CD OIDC)** | **Included (GitHub Actions, GitLab CI, Kubernetes & Custom OIDC JWKS Exchange)** | Machine Identities / Enterprise | Limited / API Keys | AWS/GCP/JWT Auth | OIDC on Enterprise |
| **Per-Project Environment Roles (`dev`/`qa`-Only Devs)** | **Included (`allowedEnvironments` enforced across API, Vault Explorer, Diff, Export, Recycle Bin & Shares)** | Paid Environment Access | Limited | Complex HCL Path Rules | Per-Config Env Access |
| **Zero-Restart DB Settings Control Plane** | **Yes (`90` hot-reloaded settings + 7 SMTP Providers + `.ivbackup` & KEK Re-Wrap)** | Restart/env changes required | Admin panel | HCL reload/restart | SaaS UI |
| **Zero-Trust Auth & Swagger Security** | **Auth-Protected `/api-docs` & `/docs` (`401`), Restart Session Invalidation, Global + Passport IP/CIDR, Incident Freeze (`423`)** | Token revocation + Enterprise IP | 2FA / Password policy | Auth methods + CIDR tokens | Service tokens + Enterprise IP |
| **HMAC Audit Chain + SSRF-Safe Alerts** | **100% Action Coverage + Source IPs + 9 Alert Providers (Slack, GChat, Discord, Teams, PagerDuty, Datadog, Mattermost, Telegram, SIEM) + Security Digest** | Paid audit retention | Basic org events | File/Syslog audit | Paid audit logs |
| **Executive & Per-Page Dashboards** | **Executive Control-Plane Dashboard + 10 In-Page Analytics Dashboards + Metadata Inventory CSV** | Basic overview | Vault list only | Metrics endpoint | Config list only |
| **Memory-Only Injection CLI & Bundle** | **Yes (`iv-run.sh run \| export \| get`, `--watch` ETag reload, `.infravault.json`, atomic `/runtime-bundle`)** | `infisical run \| export \| watch` | `bw` CLI | `vault kv` / Agent | `doppler run` |

---

## 🏗️ Architecture & Repository Structure

```text
Browser / Runtime CLI (scripts/iv-run.sh)
        │
        ├── HTTPS :8443 / :443 ──► Traefik v3 Gateway (no Docker socket, TLS 1.2/1.3 + PQ KEM)
        │                              ├── /api, /docs, /health ──► Express API
        │                              └── / ─────────────────────► Next.js web app
        └── Local IP :8088 ──────► Traefik Dashboard (ipAllowList: loopback / RFC1918 LAN only)
        ▼ private network: CORS + Helmet + Global IP Allowlist + Rate Limiters
Express API
  ├── Authenticate Middleware (Live DB User + BuiltinRoleOverride + CustomRole + Redis jti + Passport IP)
  ├── RBAC & Project Access Guard (+ JIT Auto-Expiry Cleanup)
  ├── Redis 8 Rate Limiter, Lockout Tracker, JWT Blocklist & Metadata Cache
  ├── AES-256-GCM Envelope Encryption (Unique DEK per credential wrapped by Master KEK)
  ├── SystemSettingsService (Hot-reloaded from PostgreSQL `system_setting`)
  └── PostgreSQL 18 (17 tracked Prisma migrations, applied by a separate container and database role)
```

```text
├── docker-compose.yml            # Full stack (Traefik v3 HTTPS gateway, frontend, api, postgres 18, redis 8.12)
├── docker-compose.dev.yml        # Opens PostgreSQL and Redis to this computer for development
├── .env.example                  # Bootstrap environment template
├── README.md                     # Core overview, hero architecture, comparison & quick start
├── docs/                         # Complete A-to-Z GitHub Pages documentation site (18 guides)
├── CONTRIBUTING.md               # Contributor guidelines & security PR checklist
├── SECURITY.md                   # How to report a vulnerability privately
├── CODE_OF_CONDUCT.md            # Community standards & moderation guidelines
├── LICENSE                       # PolyForm Noncommercial 1.0.0 (free for noncommercial use)
├── deploy/
│   ├── traefik/                  # Traefik v3 Dockerfile, dynamic security config, cert/ACME manager & LE overlay
│   ├── certs/                    # Put your custom/managed certificate here (never committed)
│   └── db-roles.sh               # Creates the two database roles
├── apps/
│   ├── api/
│   │   ├── Dockerfile            # API multi-stage production container (Node.js 24)
│   │   ├── prisma/
│   │   │   ├── schema.prisma     # PostgreSQL 18 Prisma schema
│   │   │   └── migrations/       # 17 tracked SQL migrations for zero-issue clean installs
│   │   └── src/                  # Express routes, controllers, services, middlewares, schemas
│   └── frontend/
│       ├── Dockerfile            # Next.js 16 standalone container (Node.js 24)
│       ├── public/               # Local logo SVG, hero artwork & offline static assets
│       └── src/                  # App Router pages, bundled @fontsource fonts, Vault, Shares, RBAC, Settings
└── scripts/
    ├── start-lan.sh              # Detects LAN IP, generates secrets, sets HTTPS addresses & starts stack
    ├── backup.sh                 # Writes a database dump and removes old ones
    ├── setup-dev.sh              # Local dev setup helper
    ├── generate-secrets.sh       # Generates cryptographically strong DB/Redis/JWT/KEK values
    ├── check-images.mjs          # Checks that every container image is pinned by digest
    └── iv-run.sh                 # Zero-disk memory-only secret injector CLI
```

---

## ⚡ Quick Start

### 📋 Prerequisites
- Docker & Docker Compose
- Node.js 24 LTS *(only if running API/frontend directly outside Docker)*

| You want to | Use |
| :--- | :--- |
| Try it on your computer or in your local network | [Option 1](#-option-1-automated-lan--local-launch-for-testing) |
| Set the addresses yourself | [Option 2](#-option-2-standard-docker-compose) |
| Run it for real users with your own domain | [Option 3](#-option-3-production-server) |

### 🌐 Option 1: Automated LAN + Local Launch (for testing)
Auto-detects your host LAN IPv4 address, generates cryptographic secrets if missing, sets the HTTPS addresses, builds the containers, runs all 15 Prisma migrations, waits for health checks and saves the root certificate that other devices need to import:

```bash
git clone https://github.com/meibraransari/infra-vault.git
cd infra-vault
bash scripts/start-lan.sh
```

Do not use this script on a production server: it can replace your domain in `.env` with `localhost` and the LAN IP.

### 🐳 Option 2: Standard Docker Compose

```bash
git clone https://github.com/meibraransari/infra-vault.git
cd infra-vault
# Creates .env with strong random secrets (existing values are kept)
bash -c 'source scripts/lib.sh && ensure_env_file'
# Set PUBLIC_URL and SITE_ORIGINS in .env if you need more than https://localhost:8443
docker compose up -d --build
```

### 🏭 Option 3: Production Server
Follow [**Production Deployment (`docs/deployment-production.md`)**](./docs/deployment-production.md) from the beginning. It covers the domain, 3-way SSL certificate setup, firewall, backups, monitoring, updates and key rotation, and ends with a go-live checklist. Use a Linux host, because Docker Desktop hides the address of clients.

### 🌍 Default Service Endpoints

| Service | Local URL | LAN URL (example `192.168.1.11`) |
| :--- | :--- | :--- |
| **🖥️ Web Console (Next.js)** | `https://localhost:8443` | `https://<LAN_IP>:8443` |
| **⚡ Control Plane API** | `https://localhost:8443/api/v1` | `https://<LAN_IP>:8443/api/v1` |
| **📘 Swagger OpenAPI UI** | `https://localhost:8443/api-docs/` *(auth-protected; launch via Settings)* | `https://<LAN_IP>:8443/api-docs/` |
| **🧭 Traefik Dashboard (Local IP Only)** | `http://127.0.0.1:8088/dashboard/` | `https://<LAN_IP>:8088/dashboard/` *(when enabled by `start-lan.sh` / `TRAEFIK_DASHBOARD_BIND`; user `admin`, password `TRAEFIK_DASHBOARD_PASSWORD` in `.env`)* |
| **❤️ Health Endpoint** | `https://localhost:8443/health` | `https://<LAN_IP>:8443/health` |

The **Traefik v3** reverse proxy (`infra_vault_traefik`) is the sole external network entrypoint and supports **3 SSL certificate modes** (`TLS_CONFIG=self-signed`, `letsencrypt`, or `custom` — detailed in [**Traefik v3 & 3-Way SSL Setup**](./docs/traefik-ssl.md)). The Traefik Dashboard (`:8088`) is protected by strict `ipAllowList` rules allowing only loopback and private RFC1918 local IPs (plus optional `TRAEFIK_DASHBOARD_USERS` BasicAuth).

Traefik enforces TLS 1.2 and 1.3 (`X25519MLKEM768` post-quantum hybrid key exchange), 100 requests per second (`burst: 500`) and 300 concurrent requests per client, header-alias rejection (`aliasHeadersStrategy: reject`), and zero Docker daemon socket mounting. Access logs drop `RequestPath`, query strings, and headers so share tokens never reach disk logs.

> ⬆️ **Updating an existing installation?** Read [**Upgrades, Admin CLI & Troubleshooting**](./docs/troubleshooting-upgrades.md) first.

> 🔐 **First-Run Setup:** Run `docker compose exec api npm run setup:token`, open `https://<LAN_IP>:8443` and register the initial **Owner** with that token (`Organization A` & `Project A` with `Development`, `Quality`, `Staging`, `Production` environments are created automatically, recovery codes can be saved via **💾 Save Code**, and public registration locks after setup). See [**Quick Start (`docs/quick-start.md`)**](./docs/quick-start.md) and the full [**Docs Portal**](https://meibraransari.github.io/infra-vault/).

> 📥 **Moving In:** Open **Vault Explorer → 📥 Import**, download the template, fill it in, check it and import it, or choose the `.env` files you already have. Missing projects, environments and folders are created for you. Step by step: [**Import & Export Credentials**](./docs/import-export.md).

---

## 🔧 Environment Variables (`.env.example`)

Only bootstrap infrastructure and cryptographic keys live in `.env`. All 90 runtime application controls (Swagger UI toggle, credential export files, synchronized container logging, `REQUIRE_TOTP_2FA`, `VAULT_READ_ONLY_MODE`, `TRUSTED_PROXIES`, external burn-link/JIT/passport guardrails, trash retention, maintenance banner, password complexity & JWT TTL, single-active SMTP provider relay, Global IP/CIDR allowlist, and webhook SSRF policy) live in PostgreSQL (`system_setting`) under **⚙️ Settings**.

| Variable | Required | Description |
| :--- | :---: | :--- |
| `NODE_ENV` | Yes | Runtime mode (`production` / `development`) |
| `HTTPS_PORT` | No | Port of the HTTPS gateway (default `8443`) |
| `PUBLIC_URL` | Yes | Address people use, for links in emails and CLI help |
| `SITE_ORIGINS` | Yes | Every address the gateway answers on, separated by commas |
| `TLS_CONFIG` | No | `self-signed` / `internal` (own Root CA), `letsencrypt` (ACME HTTP-01/DNS-01), or `custom` (`/certs/cert.pem /certs/key.pem`) |
| `TLS_CERT_DIR` | No | Folder with your custom/managed certificate files (default `./deploy/certs`), mounted read-only as `/certs` |
| `LETSENCRYPT_*` | If `letsencrypt` | `LETSENCRYPT_EMAIL`, `LETSENCRYPT_CHALLENGE` (`http` or `dns`), `LETSENCRYPT_DNS_PROVIDER`, optional `LETSENCRYPT_CA_SERVER` |
| `TRAEFIK_DASHBOARD_*` | No | Local-IP Traefik Dashboard (`TRAEFIK_DASHBOARD_BIND=127.0.0.1`, `TRAEFIK_DASHBOARD_PORT=8088`, `TRAEFIK_DASHBOARD_PASSWORD` for access from the LAN, optional `TRAEFIK_DASHBOARD_USERS` / `ALLOW_IPS`) |
| `*_MEMORY_LIMIT` / `*_PIDS_LIMIT` | No | Container RAM & PID ceilings (`API_MEMORY_LIMIT=1g`, `WEB_MEMORY_LIMIT=512m`, `DB_MEMORY_LIMIT=1g`, `TRAEFIK_MEMORY_LIMIT=256m`, `TRAEFIK_PIDS_LIMIT=256`, `REDIS_MEMORY_LIMIT=256m`, `REDIS_PIDS_LIMIT=64`) |
| `GATEWAY_BIND` | No | Address of this computer that Traefik HTTPS listens on (default `0.0.0.0`, all) |
| `EDGE_SUBNET`, `EDGE_DYNAMIC_RANGE`, `GATEWAY_IP` | No | Private network between Traefik, web app and API. Change all three if it overlaps with yours |
| `PRINT_OTP_IN_LOG` | No | Default `false`. Prints sign-in codes in API logs, only with `NODE_ENV=development` |
| `POSTGRES_DB` | Yes | PostgreSQL database name (`infravault`) |
| `POSTGRES_USER` | Yes | PostgreSQL administrator, used only to create the two roles below |
| `POSTGRES_PASSWORD` | Yes | Strong PostgreSQL password (URL-safe hex recommended) |
| `DB_MIGRATOR_PASSWORD` | Yes | Role that owns the tables and applies migrations |
| `REDIS_PASSWORD` | Yes | Strong Redis auth password |
| `DB_APP_PASSWORD` | Yes | Role of the running API: reads and writes rows, nothing else |
| `JWT_SECRET` | Yes | 48+ byte random secret for signing JWT access tokens |
| `JWT_REFRESH_SECRET` | Yes | 48+ byte random secret for signing refresh tokens |
| `ENCRYPTION_MASTER_KEY` | Yes | 64 hex character (256-bit) Master KEK for AES-256-GCM key wrapping. **Back it up** |
| `REQUIRE_BOUND_CIPHERTEXT` | No | Set to `true` after `npm run crypto:upgrade` reports no unreadable records |
| `AUDIT_HMAC_SECRET` | No | Optional dedicated HMAC key for audit chain signing (defaults to `ENCRYPTION_MASTER_KEY` if empty) |

---

## 🛠️ Maintenance & Useful Commands

```bash
# 🧹 Clean reset (deletes ALL data and Traefik's local CA/ACME volumes, runs all 17 Prisma migrations fresh, and rebuilds)
docker compose down -v && docker compose up -d --build

# 🩺 Inspect container health & Traefik/API/Web/DB logs
docker compose ps
docker compose logs -f traefik api frontend postgres

# 🔑 Generate fresh cryptographic secrets
bash scripts/generate-secrets.sh

# 🧑‍💼 Administration on the server (setup token, platform administrators, lost authenticator, key rotation)
docker compose exec api npm run admin

# 💾 Database backup to backups/ (restoring: see docs/settings-operations.md)
bash scripts/backup.sh

# 🚀 Memory-only secret injection. The passport comes from INFRA_VAULT_TOKEN, --token-file or --token-stdin
bash scripts/iv-run.sh run \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --api-login \
  --watch --interval 60 \
  -- node server.js

# 🔑 Machine Passport API Login (exchanges bv_... for short-lived Bearer JWT to query credentials or bundles)
curl --cacert deploy/certs/infra-vault-ca.crt -X POST https://192.168.1.11:8443/api/v1/auth/passport-login \
  -H "Content-Type: application/json" \
  -d '{"token":"bv_xxxxxxxx","expiresIn":"1h"}'
```

---

## 🤝 Contributing, Community & 📜 License

- **🛠️ Contributions:** Bug reports, security hardening, and pull requests are welcome — please read [`CONTRIBUTING.md`](./CONTRIBUTING.md) first for local setup steps and our security/audit/migration checklist.
- **🔒 Security:** Found a vulnerability? Please report it privately, as described in [`SECURITY.md`](./SECURITY.md).
- **🤝 Code of Conduct:** Participation in this project is governed by our [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).
- **📜 License ([`LICENSE`](./LICENSE)):** [PolyForm Noncommercial 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0) — Copyright © 2026 **Ibrar Ansari**. This summary does not replace the license text:

  | Who | What is allowed |
  | :--- | :--- |
  | Individuals, for personal and hobby use, study and research | ✅ Use, change and share it for free |
  | Schools, charities, public research, health and safety organizations, and government | ✅ Use, change and share it for free |
  | Companies and any other commercial use, including internal use | ❌ Only with written permission from the author |
  | Selling it, modified versions of it, or a hosted service based on it | ❌ Only with written permission from the author |

  Everybody who passes on a copy must include the license and its `Required Notice` line. The source code is public, but because commercial use is restricted, this is a *source-available* license and not "open source" as defined by the Open Source Initiative. For commercial permission, contact the author through [GitHub](https://github.com/meibraransari).
