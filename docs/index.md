---
layout: default
title: Overview & Home
section: Getting Started
description: Complete A-to-Z documentation for Infra Vault — Zero-Trust, Air-Gapped Ready Infrastructure & DevOps Secrets Control Plane.
---

<div align="center">
  <img src="./assets/infra-vault-logo.svg" alt="Infra Vault Logo" width="88" height="88" />
  <h1>🛡️ Infra Vault Documentation</h1>
  <p><strong>Zero-Trust, Air-Gapped Ready Infrastructure &amp; DevOps Secrets Control Plane</strong><br />
  <em>Encrypt everything in RAM. Share at micro-level with expiry. Own every bit of your infrastructure.</em></p>
  <img src="./assets/infra-vault-hero.jpg" alt="Infra Vault Zero-Trust Architecture" width="760" />
</div>

---

## 👋 Welcome to Infra Vault

**Infra Vault** is a self-hosted, enterprise-grade infrastructure and DevOps secrets control plane designed for SREs, DevOps engineers, platform teams, and agencies managing multiple clients, environments, servers, databases, API keys, and CI/CD pipelines.

Built with **Traefik v3**, **TypeScript**, **Express**, **Prisma ORM**, **PostgreSQL 18**, **Redis 8.12**, and **Next.js 16**, Infra Vault combines **AES-256-GCM envelope encryption** with **6-tier micro-sharing**, **micro-RBAC & per-user GUI enforcement**, **OIDC / LDAP / SCIM / Workload Federation**, **HMAC-SHA256 audit logs**, **9 real-time alert providers**, and a **100% offline/air-gapped web console**.

---

## 🧭 Choose Your Reading Path

| Who You Are | Start Here |
| :--- | :--- |
| **🆕 First-Time Beginner** | [1. Prerequisites & System Requirements](./prerequisites.html) → [2. Quick Start (Local & LAN)](./quick-start.html) → [3. Organizations & Folders](./organizations-hierarchy.html) → [4. Credentials & Vault](./vault-credentials.html) |
| **🏭 Sysadmin / Production Engineer** | [Architecture & Security](./architecture.html) → [Production Deployment](./deployment-production.html) → [Traefik v3 & 3-Way SSL](./traefik-ssl.html) → [Settings, Backup & Key Rotation](./settings-operations.html) |
| **🛡️ Security / IAM Architect** | [Users, Micro-RBAC & JIT](./rbac-users-jit.html) → [OIDC, LDAP, SCIM & Workloads](./enterprise-identity.html) → [6-Tier Micro-Sharing](./sharing-burn-links.html) → [Audit Logs & Alerts](./audit-alerts-dashboards.html) |
| **🤖 CI/CD & Developer** | [Machine Passports & `iv-run.sh` CLI](./machine-cli.html) → [Import & Export](./import-export.html) → [Complete REST API Reference](./api-reference.html) |

---

## ✨ Core Capabilities at a Glance

| Pillar | What Infra Vault Delivers |
| :--- | :--- |
| **🏢 5-Layer Tree** | `Organization (Tenant) → Project → Environment → Nested Folders / Sub-Folders → Typed Credentials` with ascending `A → Z` ordering and protection locks. |
| **🔐 35 Typed Credentials** | Purpose-built forms for Cloud (AWS, GCP, Azure, Cloudflare, DO, KMS), DBs (PostgreSQL, MySQL, Mongo, Redis, Kafka, Elasticsearch, etc.), DevOps (Kubernetes, TLS, GitHub, GitLab, Terraform, Jenkins), Access (Ed25519 SSH keygen, VPN, SNMP), and `.env` App vars. |
| **📥📤 Import & Export** | Download CSV/JSON templates for all 35 types, import `.env`/CSV/JSON up to 5,000 rows atomically with row-by-row diff review, and export passphrase-encrypted `.ivenc` bundles (`scrypt` + AES-256-GCM). |
| **🔗 6-Tier Micro-Sharing** | Share **Tenant**, **Project**, **Environment**, **Folder**, **Sub-Folder**, or **Single Credential** (`READ` or `WRITE` + expiry) **without** granting permanent org membership — plus PIN-protected **🔥 Burn-After-Reading** external links. |
| **🛡️ Micro-RBAC & Federation** | Built-in + Custom 16-permission roles, **Per-User `+Grant / -Revoke` overrides**, **Permission-Driven UI**, **Per-Project Environment Roles** (`dev`-only / `qa`-only), **JIT Elevation**, **OIDC SSO (PKCE S256)**, **LDAP/AD**, **SCIM 2.0**, and **Federated Workloads**. |
| **🤖 Runtime Injection CLI** | `bv_...` Machine Passports (with IP/CIDR binding & TTL limits) + Infisical-style `scripts/iv-run.sh` (`run`, `export`, `get`, `--watch` ETag reload, `.infravault.json`). |
| **🚪 Traefik v3 Gateway** | TLS 1.2/1.3 + `X25519MLKEM768` post-quantum hybrid KEM, 3-way SSL (**Self-Signed CA**, **Let's Encrypt HTTP-01/DNS-01**, **Managed/Custom SSL**), rate/concurrency limits, body limits, redacted JSON logs, and local-IP Dashboard (`:8088`). |
| **📜 Audit & 9 Alerts** | Tamper-evident HMAC-SHA256 audit chain with Source IP attribution, **9 alert providers** (Slack, Google Chat, Discord, MS Teams, PagerDuty, Datadog, Mattermost, Telegram, Custom HMAC SIEM), **49 PostgreSQL hot-reloaded Settings**, and `.ivbackup.json` snapshots. |

> 💡 **Browse by Topic:** Looking for step-by-step screenshots, formulas, or examples? Open the [**✨ Features Matrix & Guide Index**](./features-reference.html) to jump directly to any module's dedicated guide instead of reading one giant document.

---

## 🆚 Comparison: Infra Vault vs. Alternatives

| Capability | 🛡️ Infra Vault | Infisical | Vaultwarden | HashiCorp Vault | Doppler |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Self-Hosted Model** | **Docker Compose (PG 18 + Redis 8), source-available free for noncommercial use** | Freemium Docker / SaaS | Free Docker/Binary | Binary / Cluster / Enterprise | Cloud SaaS Only |
| **Feature Paywalls** | **None (All RBAC, Audit, SSO, SCIM, Sharing unlocked)** | Paid tiers for Custom Roles, SSO, Audit | Fixed org roles | Paid HSM / Namespaces | Per-seat SaaS tiers |
| **100% Air-Gapped Assets** | **Yes (Local WOFF2 fonts, Swagger & assets)** | Partial | Yes | Yes | No |
| **Typed Infra + SSH Keygen** | **35 Templates + CSV/JSON/`.env` Import + Encrypted Export + Ed25519 RAM Keygen** | Generic KV | Login/Card/SSH | Separate Secret Engines | KV + `.env` |
| **6-Tier Micro-Sharing + Burn Links** | **Tenant / Project / Env / Folder / Sub-Folder / Secret + PIN Burn Drops** | Single-level / Limited | Collection / Send | Complex Policy + TTL | Env-wide |
| **Per-User Micro-RBAC + Env Roles** | **16 Permissions + Per-User `+Grant/-Revoke` + `dev`/`qa` Env Isolation** | Paid Custom Roles | Fixed roles | HCL Policies | Paid |
| **Zero-Restart DB Control Plane** | **Yes (88 `system_setting` controls + 7 SMTP providers + `.ivbackup`)** | Env/Restart required | Admin panel | HCL reload | SaaS UI |
| **Secret Injection CLI** | **Yes (`iv-run.sh run \| export \| get --watch`, memory-only)** | `infisical` CLI | `bw` CLI | `vault` Agent | `doppler` CLI |

---

## 🌐 Enabling GitHub Pages for This Documentation

Repository maintainers can publish this exact `docs/` folder as a full documentation website on GitHub Pages in 3 clicks:

1. Open your repository on GitHub → **Settings** → **Pages**.
2. Under **Build and deployment → Source**, choose **Deploy from a branch**.
3. Select branch **`prod`** (or **`main`**) and folder **`/docs`**, then click **Save**.
