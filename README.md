# 🛡️ Infra Vault

<div align="center">
  <strong>Zero-Trust Infrastructure &amp; DevOps Secrets Control Plane</strong>
  <br />
  <a href="https://github.com/meibraransari/infra-vault">github.com/meibraransari/infra-vault</a>
  <br /><br />
  <img src="https://img.shields.io/badge/TypeScript-5.3-3178C6" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Next.js-16-000000" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-18-336791" alt="PostgreSQL 18" />
  <img src="https://img.shields.io/badge/Redis-8.12-DC382D" alt="Redis 8.12" />
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-10B981" alt="AES-256-GCM" />
</div>

---

## ✨ Overview

**Infra Vault** is a self-hosted, enterprise-grade infrastructure secrets platform engineered for DevOps, SRE, Platform Engineering, and multi-client teams. Built with **TypeScript, Express, Prisma ORM, PostgreSQL 18, Redis 8, and Next.js 16**, it combines envelope-encrypted credential storage, nested server folders, true credential versioning, micro-level time-bound sharing, customizable RBAC roles, tamper-evident HMAC audit chains, and zero-restart runtime configuration in a clean Docker Compose deployment with automatic LAN IP support.

> 📘 **Looking for endpoint specs, schemas, and headers?** See the dedicated [**API Reference (`API_REFERENCE.md`)**](./API_REFERENCE.md).

---

## 🚀 Complete Feature Highlights

### 📊 0. Redesigned Enterprise Operations Dashboard, Page-Level Dashboard Tabs & Card/Row Views (`/dashboard`, `?tab=dashboard`)
- **📈 Executive Security & Operations Dashboard (`/dashboard`):** Redesigned control-plane command center covering your entire infrastructure footprint — multi-organization & project KPIs with live sparklines, **14-day Multi-Series Activity Trend Chart** (writes, decrypted reads, shares granted, security alerts), **Interactive Pie & Donut Charts** (credential categories, alert channels, audit actor origins), **Bar Charts** (lifecycle environments, top audited actions), and live status summaries linking every page.
- **📊 Dedicated In-Page Dashboard Tabs (`?tab=dashboard`):** Every feature page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, plus **Profile**) includes an interactive top tab switcher (**📊 Dashboard** vs the **Page Workspace**) featuring page-specific KPIs, **Pie/Donut charts**, **Bar charts**, and **14-day Trend charts** *(excluded on **System Info** and **Settings**; left sidebar stays streamlined with a single top-level **Dashboard** entry)*.
- **⊞ Card View & ☰ Row View Everywhere (`ViewModeToggle`):** Switch cleanly between responsive multi-column **Card View** grids and dense **Row View** tables across Dashboards, Org & Project directory, Vault Explorer credentials, Shared With Me, and Alert Channels (preferences persisted per section).

### 🏢 1. Multi-Organization, Project, Environment & Nested Folder Hierarchy
- **Clean 5-Layer Infrastructure Tree:**  
  `Organization (e.g. Organization A) → Project (e.g. Project A) → Environment (Development, Quality, Staging, Production, or Custom) → Nested Server Folders (e.g. server-9/db/readonly) → Typed Credentials`
- **🧭 Guided 1-2-3 Workspace Flow & Directory (`/workspace`):** Numbered, color-coded round step indicators (**① Select Organization** → **② Select Project** → **③ Open Vault**) paired with single-line dropdown switchers and a visual directory listing all accessible organizations and projects.
- **🏢 Organization & Project Lifecycle (`/projects`):** View full organization & project metadata (`ownerTeam`, `stack`, `region`, `criticality`, `repoUrl`, member/credential/share counters), rename, edit, delete, and customize Organization emoji icons or upload custom image logos (`OrgAvatar`).
- **🌿 Environment Manager (`/vault`):** Manage `Development`, `Quality`, `Staging`, `Production` defaults plus unlimited custom environments with custom **icons/emojis, color tags, protection locks**, region/cluster metadata, cascading slug renames, and deletion guards.
- **📂 Linux/Windows-Style Nested Folders (`/vault`):** Create arbitrary folder depths (`server-9`, `server-9/db`, `server-9/db/replica`), inspect server metadata (`serverHost`, `serviceType`, `ownerTeam`, `notes`), rename/move paths across secrets & shares, and collapse/expand tree branches cleanly.

### 🔐 2. 35 Typed Infrastructure Credentials & Vault Explorer (`/vault`)
- **Top-to-Bottom Enterprise Layout & Guided 1-2-3 Steps:** Numbered color-coded step badges (**① Select Environment** → **② Select or Create Folder** → **③ Add or Manage Credentials**) guide new operators alongside a full-width **Infrastructure Tree** card on top (with collapsible toggle and horizontal environment grid) and an uncrowded full-width **Credentials** workspace below so badges (`ENV VAR`) and actions (`Reveal`, `Edit`, `History`, `Share`, `Delete`) remain crisp and accessible.
- **🗂️ 35 Supported Credential Templates (with thick visible category picker & scrollbar):**
  - **☁️ Cloud:** AWS IAM, Google Cloud (GCP), Microsoft Azure, Cloudflare DNS/Workers, DigitalOcean, HashiCorp Vault / KMS
  - **🗄️ Database & Storage:** PostgreSQL, MySQL / MariaDB, MongoDB, Redis, SQL Server, Oracle DB, Elasticsearch / OpenSearch, Apache Kafka, RabbitMQ, MinIO / S3
  - **⚙️ DevOps & Infra:** Grafana, Kubernetes Cluster/Kubeconfig, Container Registry, TLS/SSL Cert, GitHub PAT/App, GitLab Token/Runner, Terraform Cloud/State, Jenkins/CI, Generic Infra Secret
  - **🔑 Access & Network:** SSH / Server Keypair, Login / Password, VPN / WireGuard Tunnel, Network Device / SNMPv3
  - **🧩 Application:** Environment Variable (multi-row `KEY=VALUE` batch editor with inline **Import `.env`** & **Export `.env`**), API Key / Token, SMTP Mail Relay, Slack / Webhook, OAuth 2.0 / OIDC, Software License
- **🛡️ AES-256-GCM Envelope Encryption:** Every credential is encrypted in RAM with a unique Data Encryption Key (DEK) wrapped by the server Master KEK (`ENCRYPTION_MASTER_KEY`). Plaintext never touches disk or logs.
- **🔄 True Credential Versioning & Reactivation:**
  - Every credential edit creates a new sequential version (`v1 → v2 → v3`) with an optional **Version Change Note** and activates it by default.
  - Open **History** (or click the active `vN Active` badge) to **Inspect** any historical version's decrypted payload in RAM or **Reactivate** any older version with one click (`v1` becomes active without creating duplicate snapshots; subsequent edits safely advance to the next unused version).
- **🔑 Built-In Security Productivity Tools:**
  - Server-side **Ed25519 SSH Keypair Generator** (`POST /api/v1/vault/tools/generate-ssh`)
  - Client-side CSPRNG strong password/secret generator (`🎲`) & Show/Hide (`👁️`) toggles
  - **30-second clipboard auto-clear** *(configurable live via `CLIPBOARD_CLEAR_SECONDS` in System Settings)* + copyable `psql` / `ssh` / `export` runtime snippets
  - **Dynamic `${KEY}` Reference Resolution** (`?resolve=true`), **Environment Diff Matrix** (`Compare Envs` w/ one-click **+ Add to Env** promotion), & **25/50/100 Pagination**
  - **🗑️ Deleted Credentials Trash & Restore Bin (`/vault` → Trash):** Soft-deleted secrets can be reviewed in Card or Row View, safely **Restored** (`SECRET_RESTORE`, auto-resolving any name conflicts), or permanently **Purged** (`SECRET_PURGE`) with full RBAC & HMAC audit logging
  - **Resizable 3-line Description field** & global **`Ctrl+K` / `Cmd+K` Quick Jump Command Palette**

### 🔗 3. Multi-Level Micro-Sharing Across Tenants, Projects, Folders, Sub-Folders & Single Credentials (`/shares`, `/share/[token]`)
- **🌐 All Sharing Levels Unified in One Place (`/shares` + `+ Grant Share (Any Level)`):** Grant and inspect time-bound `READ` or `WRITE` shares across every infrastructure tier without granting permanent organization or project membership:
  1. **🏢 Tenant (Organization) Level (`TENANT`):** Time-bound access across all projects, environments, and credentials within an organization (`/projects` → **🔗 Share Org** or `/shares`).
  2. **📁 Project Level (`PROJECT`):** Time-bound access across all environments and folders inside a specific project (`/projects` → **🔗 Share Project** or `/shares`).
  3. **🌿 Environment Level (`ENVIRONMENT`):** Scoped access to all credentials inside one project environment (e.g., `production`).
  4. **📂 Folder Level (`FOLDER`):** Access to all credentials inside a top-level folder and all nested child paths (e.g., `server-9/*`).
  5. **🗂️ Sub-Folder Level (`SUBFOLDER`):** Granular nested path isolation (e.g., `server-9/db/*` shares only `server-9/db` and its sub-paths, never parent or sibling folders).
  6. **🔑 Single Credential Level (`CREDENTIAL`):** Exact single-secret sharing (`Organization A → Project A → Production → server-9/db → readonly-user`).
- **✏️ Inline `WRITE` Editing, Expiry Extension & Search/Level Filtering:** Recipients with `WRITE` shares at Credential, Folder, Sub-Folder, Project, or Tenant level can update plaintext or structured JSON credentials directly from `/shares` (creating an audited, active `SecretVersion`), while admins can search across org/person/folder, filter by scope level, and extend expiry or toggle permissions inline (`PATCH /api/v1/shares/...`). Every covered credential displays a `🔗` shared indicator in Vault Explorer.
- **🔥 Burn-After-Reading External Share Links (`/shares?tab=external`, `/share/[token]`):** Generate public time-limited vendor drop links with atomic view counters (`maxViews`) and optional bcrypt-hashed **PIN protection**, plus inspect and revoke all active links across the organization from the dedicated **External Burn Links** tab.

### 🛡️ 4. Role Manager (Built-In + Custom), JIT Access & Machine Passports (`/access`)
- **🏛️ Built-In Organization Roles (`OWNER`, `ADMIN`, `AUDITOR`, `USER`) — View, Edit & Reset:**
  - Inspect full 15-permission matrices via **View**, customize role display name, color, description, and granted permissions per organization via **Edit** (`builtin_role_override` table), or **Reset to System Default** cleanly (with `OWNER` core governance protection against accidental lockout).
- **🎭 Custom Role Manager (`custom_role` table):** Create, edit, and delete bespoke RBAC roles (e.g. *DevOps Lead*, *SRE On-Call*) across 15 granular permission keys.
- **⚡ Live PostgreSQL Session Validation, Server-Side Logout & Idle Warning:** Every authenticated request verifies user existence, organization membership, `BuiltinRoleOverride`, `CustomRole`, and Redis `jti` revocation (`POST /api/v1/auth/logout`) so sign-outs, role updates, revocations, or DB resets take effect immediately — paired with a 60-second inactivity countdown warning modal before auto-logout.
- **🙋 Just-In-Time (JIT) Elevation Requests, Auto-Expiry & Direct Access URLs (`/access?tab=jit`):** Interactive 3-step JIT workflow guide right inside the tab (`Request → Approve → Open JIT Vault`), shareable **JIT Review URLs** (`/access?tab=jit&requestId=<id>`) upon request creation, expiry timestamps (`ProjectMember.jit_expires_at` enforced live on every request with automatic `JIT_EXPIRE` cleanup & audit log), and clickable/copyable **JIT Vault Access URLs** (`/vault?orgId=<org>&projectId=<proj>&jitRequestId=<id>`) once `APPROVED`.
- **🔑 Machine Identity Passports, IP Binding, API Login & Batch Runtime CLI (`/access`, `/runtime-cli`, `scripts/iv-run.sh`):** Provision one-time `bv_...` tokens using a multi-select **Scope Dropdown (`SmoothMultiSelect`)** covering global wildcards (`*:read`, `*:write`, `*:*`), all project/custom environments (`development:read`, `quality:read`, `staging:read`, `production:read`), quick presets, and **per-Passport IP/CIDR allowlist binding** (`allowed_ips`, editable live via **Edit IPs**). Exchange Machine Passports via **`POST /api/v1/auth/passport-login`** for short-lived `Bearer` JWTs (REST API Login) or pass `X-Passport-Token` / `--api-login` in `scripts/iv-run.sh` to inject entire 200+ key environments in a single atomic **`POST /runtime-bundle`** request directly into child process RAM without hitting per-secret rate limits or writing `.env` files to disk.
- **👤 Operator Profile, Avatar & Recovery (`/profile`):** Dedicated profile management page allowing every user to set a custom **Avatar** (upload PNG/JPG/WebP/SVG, paste image URL, choose emoji preset, or colored initials rendered across TopBar, Sidebar, and Organization Members), **Display Name**, **Job Title**, **Department**, **Phone**, **Preferred Timezone** (`SmoothSelect`), **Bio**, password updates, and 8 emergency recovery codes (downloadable as `.txt`).
- **👤 Admin User Provisioning & Emergency Codes:** Pre-provision users with temporary passwords (`mustChangePassword` enforcement), reset member passwords, and download recovery codes (`infravault-recovery-codes.txt`) during first-run setup.

### 📜 5. Complete Expandable Audit Trail, Multi-Channel Alerts, Air-Gapped Assets & Telemetry (`/audit`, `/alerts`, `/settings`, `/system-info`)
- **📜 Complete Audit Coverage & Forensic Trail (`/audit`):** Immutable HMAC-SHA256 chained log covering **every action across the control plane** — including secret reads/writes/versions/diff/trash/keygen/bundle-fetches, tenant/project/environment/folder/sub-folder/credential shares & writes, login/logout/OTP/lockout, JIT approvals/expiries, RBAC custom/built-in role edits, webhook create/update/ping/delete, SMTP test pings, and audit verification (`AUDIT_VERIFY`) & CSV/JSON exports (`AUDIT_EXPORT`). Server-side `25/50/100` pagination and Card/Row view switching with inline JSON inspection.
- **✈️ 100% Offline / Air-Gapped Runtime Assets:** All frontend JavaScript bundles, CSS stylesheets, SVG/PNG graphics, Swagger OpenAPI assets (`swagger-ui-dist`), and WOFF2 fonts (`@fontsource/space-grotesk`, `@fontsource/inter`, `@fontsource/roboto-mono`) are compiled and bundled directly into the container images with **zero external CDN or Google Fonts network requests at runtime**.
- **🔔 Multi-Channel Security Alerts (`/alerts`):** Dedicated sidebar Alert Channels control plane supporting **💬 Slack Incoming Webhooks** (Block Kit cards), **🗨️ Google Chat Webhooks** (formatted chat messages), and **🔌 Custom Webhooks / SIEM** (HMAC-SHA256 signed JSON with `X-InfraVault-Signature`), hardened with DNS-resolution SSRF checks & HTTP `redirect: 'error'` protection. Subscribe with multi-select event filters (`CREATE`, `UPDATE`, `ROTATE`, `ACTIVATE_VERSION`, `DELETE`, `ACCESS_VALUE`, `RUNTIME_BUNDLE_FETCH`, `ENV_*`, `FOLDER_*`, `SHARE_*`, `JIT_*`, `LOGIN_FAILED`, `LOGIN_LOCKED`, `LOGOUT`, `PASSPORT_IP_DENIED`, `ROLE_*`, `SYSTEM_SETTINGS_UPDATE`, or `*`), edit/pause channels anytime, and run live **Test Alert** pings with HTTP delivery diagnostics.
- **⚙️ Database-Backed System Settings Engine (`/settings`, `system_setting` table):** Card-wise control plane with **Zero-Restart Hot Reload**:
  - Toggle **Swagger OpenAPI UI** (`ENABLE_SWAGGER` at `/api-docs` & `/docs`) live
  - Configure **Nodemailer SMTP** relay + encrypted `SMTP_PASS` + environment-scoped **OTP Delivery Policy**: OTP codes print in API logs **only** in `development` mode (`NODE_ENV=development`) or during initial **Signup** (`POST /api/v1/auth/signup/otp`); in `production` (`NODE_ENV=production`), runtime login OTPs are delivered strictly via **SMTP mail only** and never logged + live **Verify SMTP** button
  - Configure **🌐 Global IP Address & Subnet Allowlist** (`ENABLE_GLOBAL_IP_RESTRICTION` + `GLOBAL_ALLOWED_IPS` in IPv4/IPv6 & CIDR notation such as `192.168.1.0/24, 10.0.0.0/8`) + SSRF protection (`ALLOW_INTERNAL_WEBHOOK_URLS` disabled by default to block RFC1918/metadata targets) with live client IP detection and `IpAccessGuard`
  - Configure `APP_BASE_URL`, `CORS_ORIGINS`, `ENABLE_CONSOLE_LOG`, `LOG_LEVEL`, `ALLOW_PASSWORD_LOGIN`, `MIN_PASSWORD_LENGTH`, `MAX_FAILED_LOGIN_ATTEMPTS` + `LOCKOUT_MINUTES` *(Redis brute-force lockout w/ `LOGIN_LOCKED` alerts)*, `SESSION_IDLE_TIMEOUT_MINUTES` *(inactivity auto-logout)*, `OTP_EXPIRY_MINUTES`, `CLIPBOARD_CLEAR_SECONDS`, `AUDIT_RETENTION_DAYS`, `MAX_EXTERNAL_SHARE_HOURS`, optional `AUDIT_HMAC_SECRET` key separation, and internal Postgres port isolation (`127.0.0.1:5432`)
- **🎭 Demo Data Loader & ☢️ Danger Zone (Superadmin Only in `/settings`):**
  - Strictly restricted to Superadmin (**`OWNER`**) both in UI and API (`rbacMiddleware('owner')` + live DB `OWNER` check).
  - **Load Dummy Demo Data (`POST /api/v1/system-settings/demo-data`):** One-click seeding of a large enterprise demo dataset (**5 Organizations** — *Acme FinTech Cloud*, *Nimbus SaaS Platform*, *Vertex AI & MLOps*, *Aether Logistics & IoT*, *Helios Healthcare Vault* — **15 Projects**, custom environments, nested server folders, **210 encrypted credentials/keys** across AWS/GCP/Azure/PostgreSQL/Redis/Grafana/Kubernetes/SSH/TLS/`.env` with v1/v2 history, micro-shares, JIT requests, Machine Passports with IP bindings, and Alert webhooks).
  - **Clean All Data (`POST /api/v1/system-settings/danger/clean-all-data`):** Enforces a **2-step confirmation** (warning prompt + checkbox + typing `DELETE ALL DATA`) before wiping all organizations, projects, credentials, shares, roles, passports, webhooks, demo users, and audit logs (resetting cleanly to `Organization A` / `Project A`, or optional full factory reset).
- **🖥️ Live System Info & Telemetry (`/system-info`):** Displays overall cluster status, API version/uptime/memory, PostgreSQL 18 version/ping & live table counts, Redis 8 latency, and encryption/auth subsystem health.
- **🔗 Consistent Navigation, Smooth Controls & Professional UI Components:**
  - **🎛️ Smooth Animated Dropdowns (`SmoothSelect` & `SmoothMultiSelect`):** Portal-mounted, dark-glass single and multi-select menus across every page and modal with animated chevron rotation, automatic search filtering, quick-select presets, removable scope pills, and grouped options (`Built-In Roles`, `Custom Roles`, `Global Wildcards`, and per-environment scopes).
  - **📅 Professional Date & Date-Time Calendar (`CalendarPicker`):** Custom dark-theme calendar and 24-hour time selector with quick expiry presets (`+1h`, `+24h`, `+7d`, `+30d`) for micro-shares and date-range filtering in Audit Logs.
  - **✖️ Unified Close & Action Buttons (`CloseButton`):** Consistent vector close buttons across every modal and tactile hover/focus/disabled button states across the console.
  - **🛡️ Brand Home & Navigation:** Clicking the top-left **Infra Vault Control Plane** logo refreshes and navigates straight to `/dashboard`; collapsible/expandable left rail, top-right **GitHub repository link** across both pre-login (`/`, `/login`, `/docs`, `/share/[token]`) and authenticated views, and first-run lock on public registration.

---

## 🆚 Comparison: Infra Vault vs. Popular Alternatives

| Capability | 🛡️ Infra Vault | Infisical | Vaultwarden (Bitwarden) | HashiCorp Vault | Doppler |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Self-Hosted Stack** | Docker Compose (PG 18 + Redis 8) | Docker / SaaS | Rust binary / Docker | Binary / Cluster / HCP | Cloud SaaS only |
| **Paid Tier / License Gates** | **None (100% open & unrestricted)** | Paid tiers for custom roles/audit | Free self-hosted | Enterprise HSM/namespaces gated | Per-seat SaaS pricing |
| **Hierarchy Model** | `Org → Project → Env → Nested Folder → Secret` | `Org → Project → Env → Folder → Secret` | `Org → Collection → Vault Item` | Mounts + KV paths | `Workplace → Project → Config` |
| **35 Typed Infra Forms + Ed25519 SSH Keygen** | **Yes (35 templates + batch `.env`)** | Generic KV (+ integrations) | Login/Card/Note/Identity/SSH | Separate secret engines | Key/Value + `.env` |
| **True Credential Versioning + Old Reactivation** | **Yes (inspect & reactivate any `vN`)** | Version snapshots | Password history | KV v2 versions | Config logs |
| **Micro-Level Single Secret & Folder Share w/ Expiry** | **Yes (`READ`/`WRITE` + exact expiry)** | Limited | Collection / Send | Policy + TTL tokens | Env-wide only |
| **Burn-After-Reading External Drop w/ PIN** | **Yes (`maxViews` + bcrypt PIN)** | Secret sharing links | Bitwarden Send | Cubbyhole wrapping | Limited |
| **Customizable Built-In & Custom RBAC Roles** | **Yes (`custom_role` + `builtin_role_override`)** | Paid tier for custom roles | Fixed org roles | HCL Policies | Paid tier |
| **PostgreSQL Zero-Restart Settings Engine** | **Yes (`system_setting` hot reload)** | Env restart needed for most | Admin panel + restart | HCL reload/restart | SaaS UI |
| **Expandable HMAC Audit Chain + Verifier** | **Yes + CSV/JSON Export + Webhooks** | Paid audit retention | Basic org events | File/Syslog audit | Paid audit logs |
| **Memory-Only Process Injection CLI** | **Yes (`scripts/iv-run.sh`)** | `infisical run` | Bitwarden CLI `bw` | `vault kv` / Agent | `doppler run` |

---

## 🏗️ Architecture & Repository Structure

```
Browser (Next.js :8082) / Runtime CLI (scripts/iv-run.sh)
        │
        ▼ HTTP/JSON + CORS + Helmet + Rate Limiters
Express API (:8081)
  ├── Authenticate Middleware (Live DB User / BuiltinRoleOverride / CustomRole + Passport)
  ├── RBAC + Project Access Guard
  ├── Redis 8 Rate Limiter & Metadata Cache
  ├── AES-256-GCM Envelope Encryption (Unique DEK per credential wrapped by Master KEK)
  ├── SystemSettingsService (Hot-reloaded from PostgreSQL `system_setting`)
  └── PostgreSQL 18 (Prisma Migrations in apps/api/prisma/migrations/)
```

```text
├── docker-compose.yml            # Full 4-service stack (frontend, api, postgres 18, redis 8.12)
├── .env.example                  # Bootstrap environment template (ports 8081 / 8082)
├── README.md                     # Project overview, features & setup guide
├── API_REFERENCE.md              # Full REST API & Runtime CLI specification
├── apps/
│   ├── api/
│   │   ├── Dockerfile            # API multi-stage production container (port 8081)
│   │   ├── entrypoint.sh         # Runs `prisma migrate deploy` (with db push fallback) on boot
│   │   ├── prisma/
│   │   │   ├── schema.prisma     # PostgreSQL 18 Prisma schema
│   │   │   └── migrations/       # Tracked SQL migrations for clean from-scratch installs
│   │   └── src/                  # Express routes, controllers, services, middlewares, schemas
│   └── frontend/
│       ├── Dockerfile            # Next.js 16 standalone container (port 8082)
│       └── src/                  # App Router pages, Vault Explorer, Role Manager, Audit, Settings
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
Auto-detects your host LAN IPv4 address, generates cryptographic secrets if missing, configures `CORS_ORIGINS` and `API_URL`, builds the containers, runs Prisma migrations, and waits for all health checks:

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

> 🔐 **First-Run Setup:** Open the Web Console (`http://<LAN_IP>:8082`) to register the initial **Owner** account (`Organization A` & `Project A` with `Development`, `Quality`, `Staging`, `Production` environments are provisioned automatically, and public registration locks after setup).

---

## 🔧 Environment Variables (`.env.example`)

Only bootstrap infrastructure and cryptographic keys live in `.env`. Runtime application behavior (Swagger UI on/off, SMTP email delivery, OTP console fallback, password login toggle, log level, clipboard timer, and retention windows) is stored and managed live in PostgreSQL (`system_setting` table) under **⚙️ Settings**.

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
| `PRINT_OTP_IN_LOG` | No | Default `true` in `.env.example`; prints OTP codes in API logs **only** when `NODE_ENV=development` or during initial **Signup** (in `production`, login OTPs send via SMTP mail only) |
| `POSTGRES_DB` | Yes | PostgreSQL database name (`infravault`) |
| `POSTGRES_USER` | Yes | PostgreSQL username (`postgres`) |
| `POSTGRES_PASSWORD` | Yes | Strong PostgreSQL password (URL-safe hex recommended) |
| `DATABASE_URL` | Yes | PostgreSQL URI (used by local CLI/Prisma tools) |
| `REDIS_PASSWORD` | Yes | Strong Redis auth password |
| `REDIS_URL` | Yes | Redis URI (used by local dev tools) |
| `JWT_SECRET` | Yes | 48+ byte random secret for signing JWT access tokens |
| `JWT_REFRESH_SECRET` | Yes | 48+ byte random secret for signing refresh tokens |
| `ENCRYPTION_MASTER_KEY` | Yes | 64 hex character (256-bit) Master KEK for AES-256-GCM key wrapping |

---

## 🛠️ Maintenance & Useful Commands

```bash
# 🧹 Clean reset (deletes DB/Redis volumes, runs Prisma migrations fresh, and rebuilds)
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

# 🔑 Machine Passport API Login (exchanges bv_... for short-lived Bearer JWT to query any credential)
curl -X POST http://192.168.1.11:8081/api/v1/auth/passport-login \
  -H "Content-Type: application/json" \
  -d '{"token":"bv_xxxxxxxx","expiresIn":"1h"}'
```
