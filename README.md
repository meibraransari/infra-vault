# 🛡️ Infra Vault

<div align="center">
  <strong>Zero-Trust, Air-Gapped Ready Infrastructure &amp; DevOps Secrets Control Plane</strong>
  <br />
  <a href="https://github.com/meibraransari/infra-vault">github.com/meibraransari/infra-vault</a>
  <br /><br />
  <img src="https://img.shields.io/badge/TypeScript-5.3-3178C6" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Next.js-16-000000" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-18-336791" alt="PostgreSQL 18" />
  <img src="https://img.shields.io/badge/Redis-8.12-DC382D" alt="Redis 8.12" />
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-10B981" alt="AES-256-GCM" />
  <img src="https://img.shields.io/badge/Runtime-100%25%20Offline%20%2F%20Air--Gapped-0EA5E9" alt="Air-Gapped Ready" />
  <img src="https://img.shields.io/badge/License-Non--Resale%20(IV--SANR%201.0)-F59E0B" alt="Source-Available Non-Resale License" />
</div>

---

## ✨ Overview

**Infra Vault** is a self-hosted, enterprise-grade infrastructure secrets control plane engineered for DevOps, SRE, Platform Engineering, and multi-client teams. Built with **TypeScript, Express, Prisma ORM, PostgreSQL 18, Redis 8.12, and Next.js 16**, it combines AES-256-GCM envelope encryption, nested server folders, true credential versioning with trash/restore, **6-tier time-bound micro-sharing** (Tenant, Project, Environment, Folder, Sub-Folder, Single Credential + Burn-After-Reading Drops), customizable RBAC roles with auto-expiring JIT access, Machine Identity Passports with IP/CIDR binding, HMAC-chained audit verification, DNS-SSRF guarded webhook alerts, and a **100% offline/air-gapped runtime bundle** (no external JS/CSS/font CDNs).

> 📘 **Documentation Guides:**
> - **📖 [A-to-Z Usage Guide (`USAGE_GUIDE.md`)](./USAGE_GUIDE.md)** — Complete step-by-step operator, admin, developer, and CLI walkthrough covering every page and feature.
> - **🔌 [REST API Reference (`API_REFERENCE.md`)](./API_REFERENCE.md)** — Complete endpoint reference, RBAC matrix, schemas, headers, and Machine Passport workflows.

---

## 🚀 Complete Feature Highlights

### 📊 0. Enterprise Executive Dashboard, In-Page Dashboards & Card/Row Views (`/dashboard`, `?tab=dashboard`)
- **📈 Executive Security & Operations Dashboard (`/dashboard`):** Control-plane overview spanning all accessible organizations — live KPI sparklines (including **live sessions**, **TOTP 2FA adoption**, **credential rotation overdue warnings**, and **Scope Shares**), **14-day Multi-Series Activity Trend Chart** (writes, decrypted reads, shares granted, security alerts), **Interactive Pie & Donut Charts** (credential categories, alert channels, audit actor origins, live sessions by auth method, TOTP enrollment), **Bar Charts** (lifecycle environments, top audited actions, **🌐 Top Source IPs**), and quick-action jump cards.
- **📊 Dedicated In-Page Dashboard Tabs (`?tab=dashboard`):** Every core page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, and **Profile**) includes an interactive header tab switcher (**📊 Dashboard** vs the **Workspace** view) *(excluded cleanly on **System Info** and **Settings**, while the left sidebar retains a single top-level **Dashboard** entry)*.
- **⊞ Card View & ☰ Row View Persistence (`ViewModeToggle`):** Toggle seamlessly between multi-column **Card View** grids and dense **Row View** tables across Dashboards, Workspaces, Vault Explorer, Trash, Shares, and Alerts (preferences saved per section).

### 🏢 1. Multi-Organization, Project, Environment & Nested Folder Hierarchy
- **Clean 5-Layer Infrastructure Tree:**  
  `Organization (Tenant) → Project → Environment (Development, Quality, Staging, Production, or Custom) → Nested Folders / Sub-Folders (server-9/db/replica) → Typed Credentials`
- **🧭 Guided 1-2-3 Workspace Flow (`/workspace`):** Color-coded round step indicators (**① Select Organization** → **② Select Project** → **③ Open Vault**) paired with single-line dropdown switchers and a cross-org directory.
- **🏢 Organization & Project Lifecycle (`/projects`):** Manage metadata (`ownerTeam`, `stack`, `region`, `criticality`, `repoUrl`), rename/edit/delete orgs & projects, customize organization emojis or upload custom logos (`OrgAvatar`), and trigger direct **🔗 Share Org** / **🔗 Share Project** flows.
- **🌿 Environment Manager (`/vault`):** Pre-configured `Development`, `Quality`, `Staging`, and `Production` environments plus unlimited custom environments with icons/emojis, colors, protection locks, cascading slug renames, and deletion guards.
- **📂 Linux/Windows-Style Nested Folders (`/vault`):** Create arbitrary nested paths (`server-9`, `server-9/db`, `aws/prod/rds`), inspect infrastructure metadata (`serverHost`, `serviceType`, `ownerTeam`, `notes`), rename/move folders cleanly across credentials & active shares, and resize/collapse the Infrastructure Tree pane.

### 🔐 2. 35 Typed Infrastructure Credentials, Versioning & Vault Trash (`/vault`)
- **Guided Top-to-Bottom Vault Layout:** Color-coded steps (**① Select Environment** → **② Select or Create Folder** → **③ Add or Manage Credentials**) with a full-width top **Infrastructure Tree** and uncrowded full-width **Credentials** workspace below (`ENV VAR` badges, `Reveal`, `Edit`, `History`, `Share`, `Delete`, `🔗 Shared` indicators).
- **🗂️ 35 Supported Credential Templates (with scrollable category picker):**
  - **☁️ Cloud (6):** AWS IAM, Google Cloud (GCP), Microsoft Azure, Cloudflare DNS/Workers, DigitalOcean, HashiCorp Vault / KMS
  - **🗄️ Database & Storage (10):** PostgreSQL, MySQL / MariaDB, MongoDB, Redis, SQL Server, Oracle DB, Elasticsearch / OpenSearch, Apache Kafka, RabbitMQ, MinIO / S3
  - **⚙️ DevOps & Infra (9):** Grafana, Kubernetes Cluster/Kubeconfig, Container Registry, TLS/SSL Cert, GitHub PAT/App, GitLab Token/Runner, Terraform Cloud/State, Jenkins/CI, Generic Infra Secret
  - **🔑 Access & Network (4):** SSH / Server Keypair, Login / Password, VPN / WireGuard Tunnel, Network Device / SNMPv3
  - **🧩 Application (6):** Environment Variable (multi-row `KEY=VALUE` batch editor with inline **Import `.env`** & **Export `.env`**), API Key / Token, SMTP Mail Relay, Slack / Webhook, OAuth 2.0 / OIDC, Software License
- **🛡️ AES-256-GCM Envelope Encryption:** Each secret is encrypted in RAM with a unique DEK wrapped by `ENCRYPTION_MASTER_KEY`; plaintext never touches disk or logs.
- **🔄 True Sequential Credential Versioning & Rollback:** Every edit creates `v1 → v2 → v3` with an optional **Change Note** and automatically promotes the new version as active. Open **History** (or click `vN Active`) to inspect decrypted historical snapshots in RAM or **Reactivate** any older version with one click.
- **🗑️ Vault Trash & Safe Recovery (`/vault` → Trash):** Soft-deleted credentials can be browsed in Card or Row View, **Restored** (`SECRET_RESTORE`, auto-resolving any name collisions), or permanently **Purged** (`SECRET_PURGE`) with full RBAC & HMAC audit logging.
- **🔑 Built-In Security Tools, Bulk Actions & Rotation Tracking:** Server-side **Ed25519 SSH Keypair Generator** (`RAM`-only), client CSPRNG generator (`🎲`), configurable clipboard auto-clear (`CLIPBOARD_CLEAR_SECONDS`), copyable `psql`/`ssh`/`export` snippets, dynamic `${KEY}` reference resolution (`?resolve=true`), **Compare Envs** Diff Matrix with one-click promotion, **Bulk Multi-Select** (Move Folder & Move to Trash), **Rotation Cadence Warnings** (`rotationDays`), `25/50/100` pagination, resizable description box, and `Ctrl+K` / `Cmd+K` Command Palette.

### 🔗 3. 6-Tier Micro-Sharing & Burn-After-Reading Drops (`/shares`, `/projects`, `/vault`, `/share/[token]`)
- **🌐 All Sharing Levels Unified in One Place (`/shares` + `+ Grant Share (Any Level)`):** Grant, search, filter, extend, edit, and revoke time-bound `READ` or `WRITE` shares across every tier **without** granting permanent Organization or Project membership:
  1. **🏢 Tenant (Organization) Level (`TENANT`):** Scoped access to all projects, environments, folders, and credentials inside an organization (`/projects` → **🔗 Share Org** or `/shares`).
  2. **📁 Project Level (`PROJECT`):** Scoped access to all environments and folders in a project (`/projects` → **🔗 Share Project** or `/shares`).
  3. **🌿 Environment Level (`ENVIRONMENT`):** Scoped access to all folders and secrets inside one environment (e.g. `production`).
  4. **📂 Folder Level (`FOLDER`):** Scoped access to a folder path and all nested children (`server-9` includes `server-9/*`).
  5. **🗂️ Sub-Folder Level (`SUBFOLDER`):** Strict nested sub-path isolation (`server-9/db` shares only `server-9/db` and its children, never parent `server-9` secrets or sibling folders).
  6. **🔑 Single Credential Level (`CREDENTIAL`):** Exact single-secret access (`Org A → Project A → Production → server-9/db → DB_READONLY`).
- **✏️ Inline `WRITE` Editing, Expiry Extension & Shared Badges:** Recipients with `WRITE` access at Credential, Folder, Sub-Folder, Project, Environment, or Tenant level can update plaintext or structured JSON payloads directly inside `/shares` (creating an audited, active `SecretVersion`), admins can extend expiry/permissions inline (`PATCH /api/v1/shares/...`), and every covered credential shows a `🔗` shared indicator in Vault Explorer.
- **🔥 Burn-After-Reading External Drops (`/shares?tab=external`, `/share/[token]`):** Generate view-capped (`maxViews`), expiring external URLs with optional bcrypt-hashed **PIN protection**, managed and revocable organization-wide in the **External Burn Links** tab.

### 🛡️ 4. RBAC Role Manager, Zero-Trust Session Security, JIT Elevation & Machine Passports (`/access`, `/profile`, `/runtime-cli`)
- **🏛️ Built-In Roles (`OWNER`, `ADMIN`, `AUDITOR`, `USER`) & 🎭 Custom Roles (`custom_role` + `builtin_role_override`):** Inspect, customize display names/colors/descriptions, or reset the 15-permission matrix per organization, and create bespoke roles across **5 permission groups** (*Projects, Vault, Sharing, Audit, Administration*).
- **🔒 Hardened Auth, Offline TOTP 2FA, Session Epoch Invalidation & Member Offboarding:**
  - Strict `MIN_PASSWORD_LENGTH` enforcement and **Password / OTP View toggles** (`PasswordInput`) across auth and admin modals.
  - **Offline RFC 6238 Authenticator App 2FA (`TOTP`) + Global Policy Enforcement (`REQUIRE_TOTP_2FA`):** Generates air-gapped QR codes (`qrcode`) and encrypted secrets in PostgreSQL (`totp_secret_encrypted`) with login enforcement (`requiresTotp`), emergency recovery fallback, and a one-click **📱 Force TOTP 2FA for All Users** switch in **Settings** (`REQUIRE_TOTP_2FA`) that enforces mandatory inline QR enrollment at login (`requiresTotpSetup` + `/auth/totp/enroll-complete`) and prevents disabling 2FA.
  - **Session Epoch (`token_epoch` / `tokens_valid_after`) + Live `user_session` Tracking + Dedicated Self-Service Session History:** Every sign-in, token refresh, and org switch records IP address, User-Agent, auth method, and timestamps in `user_session`. In **Profile (`/profile`)**, each user can inspect **💻 My Recent Signed-In History (Max 5 Latest)** and click **🚫 Sign Out All Other Sessions (My Account)** to evict *only their own* other PCs/browsers while keeping the active browser signed in. Changing passwords, admin temporary resets, disabling TOTP, or recovery-code sign-in also invalidates prior tokens (`POST /api/v1/auth/logout`, `/auth/sessions/revoke-all`).
  - **🖥️ Active Session Manager & Role-Hierarchy Kickout (`/access?tab=sessions`):** Inspect all logged-in operators across the organization with their IP address, browser/OS, auth method, and live activity; terminate individual device sessions (`SESSION_KICK`) or kick all sessions for a user (`SESSION_KICK_USER_ALL`). Strictly enforces RBAC hierarchy: least roles (`USER`, `AUDITOR`) cannot kick anyone (`403`), `ADMIN` can kick `USER`/`AUDITOR`/`ADMIN` sessions but cannot kick `OWNER` sessions, and `OWNER` retains full session termination authority.
  - **Offboarding Share Kill-Switch (`OFFBOARD_SHARES_REVOKED`):** Removing an organization member automatically revokes all active Credential, Folder, and Scope shares held by that user (plus one-click `POST /api/v1/shares/revoke-user`).
  - Redis brute-force lockouts (`LOGIN_LOCKED`) & **60-Second Inactivity Countdown Modal**.
- **🙋 Just-In-Time (JIT) Elevation (`/access?tab=jit`):** Interactive 3-step JIT guide (`Request → Approve → Open JIT Vault`), shareable JIT Review URLs, automatic `ProjectMember.jit_expires_at` enforcement & `JIT_EXPIRE` cleanup/audit, and direct Vault deep-links upon approval.
- **🔑 Machine Identity Passports, IP/CIDR Binding, API Login & Atomic Runtime Injection (`/access`, `/runtime-cli`, `scripts/iv-run.sh`):**
  - Provision one-time `bv_...` tokens using `SmoothMultiSelect` scope pickers (`*:read`, `production:read`, custom envs) and per-Passport **IP/CIDR allowlist binding** (`allowed_ips`, editable live via **Edit IPs**, audited on denial as `PASSPORT_IP_DENIED`).
  - Exchange passports via `POST /api/v1/auth/passport-login` (`--api-login`) or send `X-Passport-Token` to inject 200+ secrets in a single atomic **`POST /runtime-bundle`** request directly into child process RAM without `.env` disk writes or per-secret `429` rate limits.
- **👤 Profile, Custom Avatar & Emergency Recovery (`/profile`):** Upload image avatars or pick emoji/initial avatars, manage display metadata & timezone (`SmoothSelect`), rotate passwords, and download 8 emergency recovery codes (`infravault-recovery-codes.txt`).

### 📜 5. Complete Audit Coverage, Multi-Channel SSRF-Safe Alerts, PostgreSQL Settings & Air-Gapped Packaging (`/audit`, `/alerts`, `/settings`, `/system-info`)
- **📜 100% Action Audit Coverage with Source IP Tracing (`/audit`):** Immutable HMAC-SHA256 chained trail covering **every** control-plane event (`CREATE`, `LIST`, `ACCESS_VALUE`, `UPDATE`, `ROTATE`, `VERSION_ACTIVATE`, `DELETE`, `SECRET_RESTORE`, `SECRET_PURGE`, `BULK_IMPORT`, `RUNTIME_BUNDLE_FETCH`, `VAULT_DIFF`, `VAULT_TRASH_LIST`, `SECRET_VERSION_LIST`, `TENANT_SECRET_LIST`, `SSH_KEYGEN`, `ENV_*`, `FOLDER_*`, `SHARE_*`, `FOLDER_SHARE_*`, `SCOPE_SHARE_*`, `EXTERNAL_LINK_*`, `LOGIN`, `LOGOUT`, `LOGIN_FAILED`, `LOGIN_LOCKED`, `PASSPORT_LOGIN`, `PASSPORT_IP_DENIED`, `JIT_*`, `ROLE_*`, `MEMBER_*`, `ORG_*`, `PROJECT_*`, `WEBHOOK_*`, `SYSTEM_SETTINGS_*`, `SMTP_TEST`, `AUDIT_VERIFY`, `AUDIT_EXPORT`) with automatic `AuditLog.ip_address` recording (`🌐 Source IP` column, card badge, inline forensic drawer, and CSV/JSON exports). Includes server-side `25/50/100` pagination, **Verify HMAC Chain**, and **CSV/JSON Export**.
- **✈️ 100% Offline / Air-Gapped Assets:** Local `@fontsource/space-grotesk`, `@fontsource/inter`, and `@fontsource/roboto-mono` WOFF2 font packages, local static images/SVGs, and self-hosted `swagger-ui-dist` assets mean **zero runtime external CDN or Google Fonts requests** (verified cleanly inside production containers).
- **🔔 Multi-Channel Security Alerts (`/alerts`):** Configure **💬 Slack Incoming Webhooks**, **🗨️ Google Chat Webhooks**, and **🔌 Custom Webhooks / SIEM** (`X-InfraVault-Signature` HMAC-SHA256), hardened with DNS-resolution SSRF protection (`PRIVATE_CIDR_TARGETS`) and `redirect: 'error'` on outbound `fetch()` calls.
- **⚙️ Database-Backed System Settings (`system_setting` table, 26 settings across 5 cards):** Zero-restart hot-reload for Swagger OpenAPI (`/api-docs`, `/docs`), synchronized **`LOG_LEVEL` (`DEBUG`, `INFO`, `WARN`, `ERROR`) & `ENABLE_CONSOLE_LOG` across both `infra_vault_api` and `infra_vault_web` containers**, Nodemailer SMTP (`SMTP_PASS` AES-256-GCM encrypted at rest, dev/signup-only OTP console logs vs strict SMTP in production), **📱 Mandatory Offline TOTP 2FA Enforcement (`REQUIRE_TOTP_2FA`)**, **🌐 Global IP/CIDR Allowlist (`ENABLE_GLOBAL_IP_RESTRICTION`)**, brute-force/idle policies, clipboard TTL, retention windows, and SSRF webhook overrides.
- **🎭 Demo Seeder & ☢️ 2-Step Danger Wipe (`/settings` — Superadmin `OWNER` only):** Confirmation-guarded (`LOAD DEMO DATA`) seed of **5 Organizations, 15 Projects, custom environments, nested folders, and 210+ typed credentials** with active shares/JIT/passports/alerts, paired with a 2-step confirmed wipe tool (`DELETE ALL DATA`).
- **🖥️ Live System Info (`/system-info`):** Live API uptime/memory, **🌐 Web Frontend (`infra_vault_web`) container probe & `ENABLE_CONSOLE_LOG` / `LOG_LEVEL` status**, PostgreSQL 18 latency & 8 live entity counts (including **Active Sessions** and **TOTP 2FA Users**), Redis 8 latency, encryption/KMS status, and **📱 2FA (`REQUIRE_TOTP_2FA`), Session & Global IP Guardrails** telemetry.

---

## 🆚 Comparison: Infra Vault vs. Popular Alternatives

| Capability | 🛡️ Infra Vault | Infisical | Vaultwarden (Bitwarden) | HashiCorp Vault | Doppler |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Deployment & License Model** | **100% Open Self-Hosted Docker** *(PG 18 + Redis 8)* | Freemium Docker / SaaS | Free Self-Hosted Binary/Docker | Binary / Cluster / HCP | Cloud SaaS Only |
| **Paid Tier / Feature Paywalls** | **None (All RBAC, Audit & Sharing unlocked)** | Paid tiers for Custom Roles & Audit | None (fixed org roles) | Enterprise HSM / Namespaces gated | Per-seat SaaS tiers |
| **Air-Gapped / Offline Runtime Ready** | **Yes (Local WOFF2 fonts, Swagger & static bundles)** | Partial (telemetry/CDN checks) | Yes | Yes (UI bundled) | No (Cloud SaaS) |
| **Vault Hierarchy** | `Org → Project → Env → Nested Folders/Subfolders → Secret` | `Org → Project → Env → Folder → Secret` | `Org → Collection → Item` | Mounts + KV Paths | `Workplace → Project → Config` |
| **Typed Infra Schemas + SSH Keygen** | **35 Infra Templates + `.env` Import/Export + Ed25519 Keygen** | Generic KV (+ integrations) | Login/Card/Note/Identity/SSH | Separate secret engines | Key/Value + `.env` |
| **True Versioning + Trash / Restore** | **Sequential `v1..vN` + One-Click Reactivate + Trash/Restore Bin** | Version snapshots + Trash | Password history + Trash | KV v2 versions | Config rollback logs |
| **6-Tier Time-Bound Micro-Sharing** | **Tenant, Project, Env, Folder, Sub-Folder & Single Secret (`READ`/`WRITE` + Expiry)** | Single-level / Limited | Org Collection / Send | Policy + TTL tokens | Env-wide access |
| **Burn-After-Reading Drops w/ PIN** | **Yes (`maxViews` atomic counter + bcrypt PIN + Org Manager)** | Secret share links | Bitwarden Send | Cubbyhole wrapping | Limited |
| **Custom + Customizable Built-In Roles** | **Yes (`15` permissions across `custom_role` + `builtin_role_override`)** | Paid tier for Custom Roles | Fixed built-in roles | HCL Policies | Paid tier |
| **Zero-Restart DB Settings Control Plane** | **Yes (`25` hot-reloaded settings in PostgreSQL `system_setting`)** | Restart/env changes required | Admin panel | HCL reload/restart | SaaS UI |
| **Zero-Trust Auth & IP Hardening** | **JWT `jti` Logout, Lockout, Idle Modal, Global + Passport IP/CIDR** | Token revocation + Enterprise IP | 2FA / Password policy | Auth methods + CIDR tokens | Service tokens + Enterprise IP |
| **HMAC Audit Chain + SSRF-Safe Alerts** | **100% Action Coverage + Verify/Export + Slack / GChat / SIEM Alerts** | Paid audit retention | Basic org events | File/Syslog audit | Paid audit logs |
| **Memory-Only Injection CLI & Bundle** | **Yes (`scripts/iv-run.sh` + `--api-login` + atomic `/runtime-bundle`)** | `infisical run` | `bw` CLI | `vault kv` / Agent | `doppler run` |

---

## 🏗️ Architecture & Repository Structure

```text
Browser (Next.js :8082) / Runtime CLI (scripts/iv-run.sh)
        │
        ▼ HTTP/JSON + CORS + Helmet + Global IP Allowlist + Rate Limiters
Express API (:8081)
  ├── Authenticate Middleware (Live DB User + BuiltinRoleOverride + CustomRole + Redis jti + Passport IP)
  ├── RBAC & Project Access Guard (+ JIT Auto-Expiry Cleanup)
  ├── Redis 8 Rate Limiter, Lockout Tracker, JWT Blocklist & Metadata Cache
  ├── AES-256-GCM Envelope Encryption (Unique DEK per credential wrapped by Master KEK)
  ├── SystemSettingsService (Hot-reloaded from PostgreSQL `system_setting`)
  └── PostgreSQL 18 (7 Tracked Prisma Migrations in apps/api/prisma/migrations/)
```

```text
├── docker-compose.yml            # Full 4-service stack (frontend, api, postgres 18, redis 8.12)
├── .env.example                  # Bootstrap environment template (ports 8081 / 8082)
├── README.md                     # Project overview, feature summary & setup guide
├── USAGE_GUIDE.md                # Complete A-to-Z user, admin, security & CLI manual
├── API_REFERENCE.md              # Full REST API, schema & Runtime CLI specification
├── CONTRIBUTING.md               # Contributor guidelines & security PR checklist
├── CODE_OF_CONDUCT.md            # Community standards & moderation guidelines
├── LICENSE                       # Infra Vault Source-Available Non-Resale License (No Selling / No Paid SaaS)
├── apps/
│   ├── api/
│   │   ├── Dockerfile            # API multi-stage production container (port 8081)
│   │   ├── entrypoint.sh         # Applies tracked Prisma migrations cleanly on boot
│   │   ├── prisma/
│   │   │   ├── schema.prisma     # PostgreSQL 18 Prisma schema
│   │   │   └── migrations/       # 7 tracked SQL migrations for zero-issue clean installs
│   │   └── src/                  # Express routes, controllers, services, middlewares, schemas
│   └── frontend/
│       ├── Dockerfile            # Next.js 16 standalone container (port 8082, lockfile-safe)
│       └── src/                  # App Router pages, bundled @fontsource fonts, Vault, Shares, RBAC, Settings
└── scripts/
    ├── start-lan.sh              # Auto-detects LAN IP, generates secrets, configures CORS & starts stack
    ├── setup-dev.sh              # Local dev setup helper
    ├── generate-secrets.sh       # Generates cryptographically strong DB/Redis/JWT/KEK values
    └── iv-run.sh                 # Zero-disk memory-only secret injector CLI
```

---

## ⚡ Quick Start

### 📋 Prerequisites
- Docker & Docker Compose
- Node.js 18+ *(only if running API/frontend directly outside Docker)*

### 🌐 Option 1: Automated LAN + Local Launch (Recommended)
Auto-detects your host LAN IPv4 address, generates cryptographic secrets if missing, configures `CORS_ORIGINS` and `API_URL`, builds the containers, runs all 7 Prisma migrations, and waits for health checks:

```bash
bash scripts/start-lan.sh
```

### 🐳 Option 2: Standard Docker Compose

```bash
cp .env.example .env
# Generate strong random secrets with `bash scripts/generate-secrets.sh` and update .env
docker compose up -d --build
```

### 🌍 Default Service Endpoints

| Service | Local URL | LAN URL (example `192.168.1.11`) |
| :--- | :--- | :--- |
| **🖥️ Web Console (Next.js)** | `http://localhost:8082` | `http://<LAN_IP>:8082` |
| **⚡ Control Plane API** | `http://localhost:8081` | `http://<LAN_IP>:8081` |
| **📘 Swagger OpenAPI UI** | `http://localhost:8081/api-docs/` *(or `/docs`)* | `http://<LAN_IP>:8081/api-docs/` |
| **❤️ Health Endpoint** | `http://localhost:8081/health` | `http://<LAN_IP>:8081/health` |

> 🔐 **First-Run Setup:** Open `http://<LAN_IP>:8082` to register the initial **Owner** account (`Organization A` & `Project A` with `Development`, `Quality`, `Staging`, `Production` environments are created automatically, recovery codes can be downloaded as `.txt`, and public registration locks after setup). See [**`USAGE_GUIDE.md`**](./USAGE_GUIDE.md) for the full A-to-Z walkthrough.

---

## 🔧 Environment Variables (`.env.example`)

Only bootstrap infrastructure and cryptographic keys live in `.env`. All 25 runtime application controls (Swagger UI toggle, SMTP relay & encrypted credentials, brute-force lockout, idle timeout, clipboard auto-clear, Global IP/CIDR allowlist, and webhook SSRF policy) live in PostgreSQL (`system_setting`) under **⚙️ Settings**.

| Variable | Required | Description |
| :--- | :---: | :--- |
| `NODE_ENV` | Yes | Runtime mode (`production` / `development`) |
| `HOST` | No | Bind interface for the API server (`0.0.0.0` for LAN & Docker access) |
| `API_PORT` | No | Exposed host API port (default `8081`) |
| `FRONTEND_PORT` | No | Exposed host Frontend port (default `8082`) |
| `API_URL` | Yes | Public API URL (`http://localhost:8081` or `http://<LAN_IP>:8081`) |
| `NEXT_PUBLIC_API_URL` | No | Set to `auto` to resolve API hostname dynamically in browser |
| `NEXT_PUBLIC_API_PORT` | No | API port paired with `NEXT_PUBLIC_API_URL=auto` (default `8081`) |
| `CORS_ORIGINS` | Yes | Comma-separated allowed browser origins (localhost + loopback + LAN IP origins) |
| `PRINT_OTP_IN_LOG` | No | Default `true` in `.env.example`; prints OTP codes in API logs **only** when `NODE_ENV=development` or during initial **Signup** (`production` sends login OTPs via SMTP email only) |
| `POSTGRES_DB` | Yes | PostgreSQL database name (`infravault`) |
| `POSTGRES_USER` | Yes | PostgreSQL username (`postgres`) |
| `POSTGRES_PASSWORD` | Yes | Strong PostgreSQL password (URL-safe hex recommended) |
| `DATABASE_URL` | Yes | PostgreSQL URI (used by local CLI/Prisma tools) |
| `REDIS_PASSWORD` | Yes | Strong Redis auth password |
| `REDIS_URL` | Yes | Redis URI (used by local dev tools) |
| `JWT_SECRET` | Yes | 48+ byte random secret for signing JWT access tokens |
| `JWT_REFRESH_SECRET` | Yes | 48+ byte random secret for signing refresh tokens |
| `ENCRYPTION_MASTER_KEY` | Yes | 64 hex character (256-bit) Master KEK for AES-256-GCM key wrapping |
| `AUDIT_HMAC_SECRET` | No | Optional dedicated HMAC key for audit chain signing (defaults to `ENCRYPTION_MASTER_KEY` if empty) |

---

## 🛠️ Maintenance & Useful Commands

```bash
# 🧹 Clean reset (deletes DB/Redis volumes, runs all 7 Prisma migrations fresh, and rebuilds)
docker compose down -v && docker compose up -d --build

# 🩺 Inspect container health & API/DB logs
docker compose ps
docker compose logs -f api postgres

# 🔑 Generate fresh cryptographic secrets
bash scripts/generate-secrets.sh

# 🚀 Memory-only secret injection into a child process (via X-Passport-Token or --api-login)
bash scripts/iv-run.sh \
  --url http://192.168.1.11:8081 \
  --project <PROJECT_ID> \
  --env production \
  --token bv_xxxxxxxx \
  --api-login \
  -- node server.js

# 🔑 Machine Passport API Login (exchanges bv_... for short-lived Bearer JWT to query credentials or bundles)
curl -X POST http://192.168.1.11:8081/api/v1/auth/passport-login \
  -H "Content-Type: application/json" \
  -d '{"token":"bv_xxxxxxxx","expiresIn":"1h"}'
```

---

## 🤝 Contributing, Community & 📜 License

- **🛠️ Contributions:** Bug reports, security hardening, and pull requests are welcome — please read [`CONTRIBUTING.md`](./CONTRIBUTING.md) first for local setup steps and our security/audit/migration checklist.
- **🤝 Code of Conduct:** Participation in this project is governed by our [`CODE_OF_CONDUCT.md`](./CODE_OF_CONDUCT.md).
- **📜 License ([`LICENSE`](./LICENSE)):** Released under the **Infra Vault Source-Available Non-Resale License (IV-SANR 1.0)** — Copyright © 2026 **Ibrar Ansari**. Everyone is **free to use, self-host, run internally, inspect, and modify** Infra Vault, **but nobody may sell Infra Vault, modified versions/forks, or offer it as a paid SaaS or commercial hosted service** without separate written authorization.

