# Infra Vault

<div align="center">
  <strong>Self-Hosted Infrastructure &amp; DevOps Secrets Control Plane</strong>
  <br /><br />
  <img src="https://img.shields.io/badge/TypeScript-5.3-3178C6" alt="TypeScript" />
  <img src="https://img.shields.io/badge/Next.js-16-000000" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-18-336791" alt="PostgreSQL 18" />
  <img src="https://img.shields.io/badge/Redis-7-DC382D" alt="Redis 7" />
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-10B981" alt="AES-256-GCM" />
</div>

---

## Overview

**Infra Vault** ([`github.com/meibraransari/infra-vault`](https://github.com/meibraransari/infra-vault)) is a self-hosted, zero-trust infrastructure secrets management platform designed for DevOps, SRE, and multi-client engineering teams. Built with TypeScript, Express, Prisma ORM, PostgreSQL 18, Redis 7, and Next.js, it unifies hierarchical secret storage, micro-level time-bound sharing, custom RBAC roles, tamper-evident HMAC audit chains, and zero-restart runtime configuration in a single Docker Compose stack with out-of-the-box LAN IP support.

---

## Complete Feature Set

### 1. Multi-Organization, Project & Environment Hierarchy
- **Hierarchy:** `Organization → Project → Environment (dev / preview / prod / custom) → Folder Path (e.g. server-9/db) → Typed Credentials`.
- **Single-Line Switcher & Organization Directory (`/workspace`):** Single-line top dropdowns for Organization and Project switching paired with a full directory listing all organizations.
- **Organization & Project Lifecycle (`/projects`):** View full project/org metadata (Owner Team, Stack, Region, Criticality, Repo URL, Secret/Share counts, Assigned Members), rename, edit, delete, and customize Organization icons or upload custom organization logos/images.

### 2. Typed Infrastructure Credentials & Vault Tools (`/vault`)
- **16 Typed Infrastructure Templates:** Environment Variables (multi-row key=value batch builder), SSH Keypairs, Passwords, API Keys, AWS IAM, GCP Service Accounts, Azure Service Principals, PostgreSQL, MySQL, MongoDB, Redis, Grafana, Kubernetes Tokens/Kubeconfig, Container Registries, TLS Certificates, OAuth Secrets, and Generic Blobs.
- **AES-256-GCM Envelope Encryption:** Every credential gets a unique Data Encryption Key (DEK) wrapped by the master KEK; plaintext values exist only in RAM during requests.
- **Ed25519 SSH Keypair Generator:** Generate ephemeral Ed25519 SSH keys server-side (`POST /api/v1/vault/tools/generate-ssh`).
- **Strong Secret Generator & Visibility Controls:** Client-side CSPRNG generator (`crypto.getRandomValues`), inline Show/Hide eye toggles, 30-second clipboard auto-clear, and 1-click DB/CLI connection snippets (`psql`, `ssh`, `export`).
- **Dynamic Variable Reference Resolution:** Resolve `${KEY}` placeholders cleanly (`?resolve=true`) within an environment.
- **Environment Diff Matrix:** Side-by-side comparison grid across `dev`, `preview`, and `prod` showing missing keys and version drift.
- **Credential Version History & Rollback:** Every create/update/rotate snapshots into `SecretVersion` with 1-click rollback to any prior version.
- **Resizable 3-Line Description Field & Command Palette:** `Ctrl+K` / `Cmd+K` global quick switcher for routes, organizations, projects, and secrets.

### 3. Micro-Level, Folder & Burn-After-Reading Sharing (`/shares`, `/share/[token]`)
- **Micro-Level Credential Sharing:** Share a single credential (`Org A → Project C → prod → server-9/db → readonly-user`) with another user using exact `READ` or `WRITE` permission and an ISO expiry timestamp — recipients see **only** shared items without inheriting org or project membership.
- **Folder-Level Micro-Sharing:** Grant time-bound access to an entire environment folder (e.g. `server-9/db`) with automatic shared badges.
- **Burn-After-Reading External Share Links:** Generate public time-limited vendor links (`/share/[token]`) with atomic view counters (`maxViews`) and optional PIN protection (`bcrypt`).

### 4. Access Control, Role Manager & Just-In-Time (JIT) Governance (`/access`)
- **Built-In Hierarchy + Custom Role Manager (`custom_role` table):**
  - Built-in roles: `OWNER`, `ADMIN`, `AUDITOR`, `USER`, plus per-project `ADMIN`, `EDITOR`, `VIEWER`.
  - **Custom Roles:** Create, edit, and delete custom roles (e.g. *DevOps Lead*, *SRE On-Call*) with 15 granular permissions (`access_all_projects`, `manage_projects`, `read_secrets`, `manage_secrets`, `rotate_secrets`, `delete_secrets`, `share_secrets`, `read_audit`, `verify_audit`, `manage_identities`, `invite_users`, `manage_roles`, `manage_webhooks`, `manage_tenant`, `manage_system_settings`).
  - **Live DB Session & Permission Enforcement:** Every JWT request validates user existence, org membership, and live role/custom permissions against PostgreSQL so role edits, removals, or DB resets take effect immediately (`401`/`403`) with zero stale ghost sessions.
- **Admin Password Provisioning & Reset:** Enforce `mustChangePassword` on newly provisioned or admin-reset accounts, plus operator password rotation and 8 backup recovery codes.
- **Just-In-Time (JIT) Access Requests:** Project members can request temporary elevated roles (`4h`, `8h`, etc.) with Admin/Owner approval/denial.
- **Machine Identity Passports & Memory-Only CLI (`scripts/iv-run.sh`):** One-time `X-Passport-Token` machine auth with environment:action scopes (`prod:read`) and memory-only process injection without writing `.env` files to disk.

### 5. Immutable Audit Chain, Webhooks & System Settings Engine (`/audit`, `/settings`, `/system-info`)
- **Tamper-Evident HMAC Audit Chain:** Canonical JSONB-serialized HMAC-SHA256 hash chain across every read, create, update, rollback, share, reveal, role change, org/project action, and setting change — plus **Verify HMAC Chain** and **CSV/JSON Export**.
- **HMAC-Signed Security Webhooks:** Dispatch security/audit events to Slack or SIEM endpoints with SSRF protection and test ping.
- **Database-Backed System Settings Engine (`system_setting` table):** Card-wise settings interface with **Zero-Restart Hot Reload** for Swagger UI (`ENABLE_SWAGGER` toggle at `/api-docs` & `/docs`), Nodemailer SMTP relay + encrypted `SMTP_PASS`, `OTP_CONSOLE_FALLBACK`, HTTP console logging, `LOG_LEVEL`, CORS origins, and auth/retention policies.
- **System Info & Telemetry (`/system-info`):** Dedicated sidebar panel displaying live cluster health, API memory/uptime, PostgreSQL 18 ping & record counts, Redis ping, Active Workspace info, and copyable `scripts/iv-run.sh` command.

---

## Tool Comparison: Infra Vault vs. Popular Alternatives

| Capability | Infra Vault | Infisical | Vaultwarden (Bitwarden) | HashiCorp Vault | Doppler |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Deployment Model** | Self-hosted Docker Compose (PostgreSQL 18 + Redis) | Self-hosted Docker / SaaS | Self-hosted Rust binary / Docker | Self-hosted binary / Cluster / HCP | Cloud SaaS only |
| **Billing / Licensing Required** | **None (100% open & unrestricted)** | Enterprise features gated by paid license | Free self-hosted | Enterprise namespaces/HSM gated | Per-seat SaaS pricing |
| **Hierarchy** | `Org → Project → Env → Folder → Typed Secret` | `Org → Project → Env → Folder → Secret` | `Org → Collection → Vault Item` | Mounts + KV paths | `Workplace → Project → Config` |
| **16 Typed Infra Forms (SSH, AWS, GCP, PG, K8s, etc.)** | Built-in rich templates + Ed25519 SSH keygen | Generic key/value (+ integrations) | Login/Card/Note/Identity/SSH | Generic KV (separate secret engines) | Key/Value + `.env` |
| **Micro-Level Single Secret & Folder Share w/ Expiry** | **Yes** (`READ`/`WRITE` + exact ISO expiry, zero org bleed) | Limited (Project/Env scoped or link share) | Collection-based or Bitwarden Send | Policy + TTL tokens | Environment access only |
| **Burn-After-Reading External Links w/ PIN** | **Yes** (`maxViews` + PIN + atomic burn) | Secret sharing links | Bitwarden Send | Cubbyhole wrapping tokens | Limited share links |
| **Custom Granular RBAC Roles** | **Yes** (`custom_role` table, live hot enforcement) | Paid tier for custom roles | Fixed org roles | HCL Policies (CLI/config) | Paid tier for custom roles |
| **PostgreSQL `system_setting` Zero-Restart UI** | **Yes** (live Swagger toggle, SMTP, logs, auth rules) | Restart needed for most env vars | Admin panel + env restart | Config HCL reload/restart | SaaS dashboard |
| **HMAC-Chained Tamper-Evident Audit Verifier** | **Yes** + CSV/JSON Export + Signed Webhooks | Audit logs (UI/Enterprise) | Basic org event logs | File/Syslog audit devices | Paid tier audit logs |
| **Memory-Only Process Injection CLI** | **Yes** (`scripts/iv-run.sh` + Machine Passports) | `infisical run` | Bitwarden CLI `bw` | `vault kv` / Vault Agent | `doppler run` |
| **Built-in Live System Info & LAN Auto-Discovery** | **Yes** (`/system-info` + `start-lan.sh` auto-CORS) | Health endpoint only | Admin diagnostics | `vault status` | SaaS status page |

---

## Architecture

```
Browser (Next.js :3001) / CLI (`scripts/iv-run.sh`)
        │
        ▼ HTTP/JSON + CORS + Helmet
Express API (:3000)
  ├── Authenticate Middleware (Live DB User/Membership/CustomRole + Passport Token)
  ├── RBAC + Project Access Guard (Org Role + Custom Role Permissions + Project Role)
  ├── Redis 7 Rate Limiter & Metadata Cache
  ├── AES-256-GCM Envelope Encryption (Unique DEK per credential wrapped by Master KEK)
  ├── SystemSettingsService (Hot-reloaded from PostgreSQL `system_setting` table)
  └── PostgreSQL 18 (Organizations, Projects, Secrets, SecretVersion, CustomRole,
                     CredentialShare, FolderShare, ExternalShareLink, AuditLog, SystemSetting)
```

---

## Quick Start

### Prerequisites

- Docker & Docker Compose
- Node.js 18+ (only if running API/frontend outside Docker)

### Option 1: Automated LAN + Local Launch (Recommended)

Auto-detects your host LAN IPv4 address, generates cryptographic secrets if missing, configures `CORS_ORIGINS` and `API_URL`, builds the containers, and waits for health checks:

```bash
bash scripts/start-lan.sh
```

### Option 2: Standard Docker Compose

```bash
cp .env.example .env
# Generate strong random secrets with `bash scripts/generate-secrets.sh` and set them in .env
docker compose up -d --build
```

### Service Endpoints

| Service | Local URL | LAN URL (example `192.168.1.11`) |
| :--- | :--- | :--- |
| **Web Console (Next.js)** | `http://localhost:3001` | `http://<LAN_IP>:3001` |
| **Control Plane API** | `http://localhost:3000` | `http://<LAN_IP>:3000` |
| **Swagger OpenAPI UI** | `http://localhost:3000/api-docs/` (or `/docs`) | `http://<LAN_IP>:3000/api-docs/` |
| **Health Endpoint** | `http://localhost:3000/health` | `http://<LAN_IP>:3000/health` |
| **Redis Commander** | `http://localhost:8081` | `http://<LAN_IP>:8081` |

> **First-Run Setup:** Open the Web Console (`http://<LAN_IP>:3001`) to register the initial **Owner** account (public self-registration automatically locks once the first user is created).

---

## Environment Variables (`.env.example`)

Only bootstrap infrastructure and cryptographic keys live in `.env`. Runtime application settings (Swagger UI on/off, SMTP email delivery, OTP console fallback, password login toggle, log level, and retention windows) are stored and managed live in PostgreSQL (`system_setting` table) under **Settings**.

| Variable | Required | Description |
| :--- | :--- | :--- |
| `NODE_ENV` | Yes | Runtime mode (`production` / `development`) |
| `API_PORT` | No | Exposed host API port (default `3000`) |
| `FRONTEND_PORT` | No | Exposed host Frontend port (default `3001`) |
| `REDIS_COMMANDER_PORT` | No | Exposed Redis Commander UI port (default `8081`) |
| `API_URL` | Yes | Public API URL (`http://localhost:3000` or `http://<LAN_IP>:3000`) |
| `NEXT_PUBLIC_API_URL` | No | Set to `auto` to resolve API host dynamically in browser |
| `NEXT_PUBLIC_API_PORT` | No | API port used with `NEXT_PUBLIC_API_URL=auto` (default `3000`) |
| `CORS_ORIGINS` | Yes | Comma-separated allowed origins (localhost + LAN IP origins) |
| `POSTGRES_DB` | Yes | PostgreSQL database name (`infravault`) |
| `POSTGRES_USER` | Yes | PostgreSQL username (`postgres`) |
| `POSTGRES_PASSWORD` | Yes | Strong PostgreSQL password (URL-safe hex recommended) |
| `DATABASE_URL` | Yes | PostgreSQL URI (used by local CLI/Prisma tools) |
| `REDIS_PASSWORD` | Yes | Strong Redis auth password |
| `REDIS_URL` | Yes | Redis URI (used by local dev tools) |
| `JWT_SECRET` | Yes | 48+ byte random secret for signing JWT access tokens |
| `JWT_REFRESH_SECRET` | Yes | 48+ byte random secret for signing refresh tokens |
| `ENCRYPTION_MASTER_KEY` | Yes | 64 hex character (256-bit) Master KEK for AES-256-GCM wrapping |

---

## Maintenance & Useful Commands

```bash
# Clean reset (deletes DB/Redis volumes and starts fresh)
docker compose down -v && docker compose up -d --build

# Check service status & logs
docker compose ps
docker compose logs -f api

# Generate fresh cryptographic secrets
bash scripts/generate-secrets.sh
```
