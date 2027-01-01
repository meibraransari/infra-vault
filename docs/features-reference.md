---
layout: default
title: Features Matrix & Guide Index
section: Getting Started
description: Organized capability matrix mapping every Infra Vault feature across dashboards, vault, sharing, RBAC, SSO/SCIM, CLI, Traefik Hot-Block, and settings to its detailed guide.
---

# ✨ Infra Vault — Features Matrix & Guide Index

Instead of packing every module into a single wall of text, Infra Vault organizes detailed guides by topic. Use this index to scan **all implemented capabilities** and jump directly to the deep-dive guide for any module.

---

## 🧭 Architecture & Infrastructure Guides

| Capability Area | Highlights & Scope | Detailed Guide |
| :--- | :--- | :--- |
| **System Sizing & Prerequisites** | Hardware tiers (Dev/Prod/Enterprise), swap-disabled memory caps (`mem_limit == memswap_limit`), Linux vs Docker Desktop source-IP rules, NTP sync, ports, `DOCKER-USER` firewall guidance | [**📋 Prerequisites & System Requirements**](./prerequisites.html) |
| **Zero-Trust Architecture** | 7-container isolation (`edge` vs internal `data` bridge), least-privilege PostgreSQL roles (`migrator` vs `app`), AES-256-GCM DEK/KEK envelope encryption, HMAC audit chains, 100% air-gapped UI & Swagger assets | [**🏗️ Architecture & Security Design**](./architecture.html) |
| **Local, LAN & First-Run Setup** | Automated `scripts/start-lan.sh`, manual `.env` workflow, `setup:token` initial Owner registration, recovery code backup, CA certificate trust on Windows/macOS/Linux | [**⚡ Quick Start (Local & LAN)**](./quick-start.html) |
| **Linux Production Hardening** | Host setup, `ensure_env_file`, pinned image digests, dual Platform Admins (`npm run admin`), monitoring checks, emergency response playbook, Go-Live checklist | [**🏭 Production Deployment**](./deployment-production.html) |
| **Traefik v3 & 3-Way SSL Gateway** | Zero Docker socket ingress, Post-Quantum hybrid KEM (`X25519MLKEM768`), **Self-Signed / Let's Encrypt (HTTP-01 & DNS-01) / Managed Custom SSL**, strict `SITE_ORIGINS` host filtering, rate/concurrency/body caps, redacted JSON logs, a self-check (`scripts/check-gateway.sh`) & Local-IP Dashboard (`:8088`, login required from the LAN) | [**🔐 Traefik v3 & 3-Way SSL Setup**](./traefik-ssl.html) |

---

## 🏢 Core Vault, Secrets & Sharing Guides

| Capability Area | Highlights & Scope | Detailed Guide |
| :--- | :--- | :--- |
| **5-Layer Tree & Best Practices** | `Organization → Project → Environment → Nested Folders → Credentials`, ascending `A → Z` ordering, `🔒 Protected Lock ON`, folder infrastructure metadata, dynamic TopBar, `Ctrl+K` jump & **Folder Best Practices** blueprint | [**🏢 Organizations, Projects & Folders**](./organizations-hierarchy.html) |
| **35 Typed Credentials & Vault Trash** | Purpose-built forms across Cloud (6), DB & Storage (10), DevOps (9), Access & Network (4), and App (6); Ed25519 RAM SSH keygen; `${KEY}` reference resolution; `v1 → vN` versioning & rollback; Compare Envs Diff; metadata CSV; unified **♻️ Recycle Bin** across 7 resource types | [**🔑 Credentials, Versioning & Recycle Bin**](./vault-credentials.html) |
| **Bulk Import & Encrypted Export** | Downloadable CSV/JSON templates for all 35 types, `.env` & multi-project import with row-by-row diff review, atomic 5,000-row transactions, passphrase-encrypted `.ivexport` (`scrypt` + AES-256-GCM), `CREDENTIAL_EXPORT_MODE`, spreadsheet formula protection & pre-download audit logging | [**📥📤 Import & Export Credentials**](./import-export.html) |
| **6-Tier Micro-Sharing & Burn Drops** | Time-bound `READ` / `WRITE` sharing across **Tenant, Project, Environment, Folder, Sub-Folder & Single Credential** without permanent membership; searchable `RecipientSelect`; Project Admin share management (`findShareReach`); inline `WRITE` editing; PIN-protected **🔥 Burn-After-Reading** links with live receipt close | [**🔗 6-Tier Micro-Sharing & Burn Links**](./sharing-burn-links.html) |

---

## 🛡️ Identity, Access Control & Machine Runtime Guides

| Capability Area | Highlights & Scope | Detailed Guide |
| :--- | :--- | :--- |
| **Micro-RBAC, Env Roles, JIT & Sessions** | Built-in + Custom roles across 16 permissions, **Per-User `+Grant / -Revoke` overrides**, **Strict Permission-Driven UI (`RoutePermissionGuard`)**, `dev`/`qa`-only **Environment Roles**, Dual-Control **JIT Elevation**, **Active Session Manager** & Role-Hierarchy Kickout, Offboarding Share Kill-Switch | [**🛡️ Users, Micro-RBAC, Env Roles & JIT**](./rbac-users-jit.html) |
| **Enterprise SSO, LDAP, SCIM & Workloads** | **OIDC SSO (PKCE `S256`)** with anti-pre-hijack protections, zero-dep **LDAP/AD (LDAPS & StartTLS)**, Claim/Group **Role Mapping Rules & Dry-Run Simulator**, tenant-isolated **SCIM 2.0** (`/Users`, `/Groups`), and secretless **CI/CD Workload OIDC Federation** | [**🆔 OIDC SSO, LDAP, SCIM & Workloads**](./enterprise-identity.html) |
| **Machine Passports & `iv-run.sh` CLI** | IP/CIDR-bound `bv_...` Machine Passports, configurable `MAX_PASSPORT_TOKEN_TTL`, atomic `/runtime-bundle` with `ETag` (`304 Not Modified`) & 32 MB guard, and memory-only **`scripts/iv-run.sh`** (`run`, `export`, `get`, `--watch`, `.infravault.json`) | [**🤖 Machine Passports & Runtime CLI**](./machine-cli.html) |

---

## 📜 Operations, Governance & Reference Guides

| Capability Area | Highlights & Scope | Detailed Guide |
| :--- | :--- | :--- |
| **Dashboards, Audit Chain & 9 Alerts** | Executive Dashboard (**Readiness Score %** + Action Needed) + **10 In-Page Dashboards (`?tab=dashboard`)**, **HMAC-SHA256** audit chain with Source IPs, cross-org share mirroring & auto-fit/resizable table, **9 Alert Providers** (Slack, Google Chat, Discord, Teams, PagerDuty, Datadog, Mattermost, Telegram, SIEM) with DNS-pinned SSRF guard, Security Digest & **System Info** | [**📜 Audit Logs, Dashboards & Alerts**](./audit-alerts-dashboards.html) |
| **Settings, Profile, Backup & Key Rotation** | **90 hot-reloaded `system_setting` controls**, 7 SMTP email relay providers (`Test Connection` & `Send Test Email`), Operator Profile (air-gapped avatars, `REQUIRE_TOTP_2FA`, max 5 personal sign-in history, recovery codes), `.ivbackup.json` snapshots, `scripts/backup.sh`, `pg_restore` & `ENCRYPTION_MASTER_KEY` rotation | [**⚙️ Settings, Backup & Key Rotation**](./settings-operations.html) |
| **REST API & Gateway Reference** | Complete documentation of every `/api/v1/*`, `/api/v1/scim/v2/*`, `/api-docs/`, rate limit, size limit, Traefik status code (`403 HOT_BLOCKED`, `413`, `429`), request header, and `system_setting` key | [**🔌 Complete REST API Reference**](./api-reference.html) |
| **Upgrades, Admin CLI & Troubleshooting** | Zero-data-loss upgrade checklists, version migration notes, `npm run admin` maintenance CLI (`setup:token`, `grant-admin`, `reset-mfa`, `allow-password-login`, `activate-user`, `unlink-identity`, `rotate-key`, `crypto:upgrade`), rollback steps, and symptom-by-symptom diagnostics | [**🛠️ Upgrades, Admin CLI & Troubleshooting**](./troubleshooting-upgrades.html) |
