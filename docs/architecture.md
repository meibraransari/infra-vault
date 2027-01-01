---
layout: default
title: Architecture & Security Design
section: Getting Started
description: Deep dive into Infra Vault's 7-container architecture, network segmentation, envelope KMS encryption, database role separation, and zero-trust runtime guards.
---

# 🏗️ Architecture & Security Design

Infra Vault is designed from the ground up on **defense-in-depth**, ensuring that compromise of one layer cannot expose plaintext secrets, database schemas, or Docker host control.

---

## 🧩 1. High-Level Request & Network Topology

```text
Browser / Machine Runtime CLI (scripts/iv-run.sh)
        │
        ├── HTTPS :8443 / :443 ──► infra_vault_traefik (Traefik v3.8.3)
        │                             │   • No Docker daemon socket
        │                             │   • TLS 1.2/1.3 + X25519MLKEM768 PQ KEM
        │                             │   • Strict SITE_ORIGINS Host matching
        │                             │   • RateLimit (100/s) + Body caps (2M/12M/64M)
        │                             │   • Redacted JSON logs (no RequestPath/headers)
        │                             ├── / ──────────────► infra_vault_web (Next.js 16)
        │                             └── /api, /docs ────► infra_vault_api (Express + Node 24)
        │                                                       │ (internal `data` network)
        │                                                       ├──► infra_vault_db (PostgreSQL 18)
        │                                                       └──► infra_vault_redis (Redis 8.12)
        └── Local IP :8088 ──────► Traefik Dashboard (ipAllowList: loopback & RFC1918 only)
```

---

## 📦 2. The Seven Containers

Five containers run continuously; two initialize database privileges and migrations on startup (`Exited (0)`):

| Container | Compose Service | Network(s) | Read-Only RootFS | Security Role |
| :--- | :--- | :--- | :---: | :--- |
| `infra_vault_traefik` | `traefik` | `edge` (`10.213.80.2`) | ✅ (`tmpfs /tmp`) | Sole external HTTPS ingress; terminates TLS (**Self-Signed / Let's Encrypt / Custom**), runs as `uid 1001` after cert init, never mounts Docker socket. |
| `infra_vault_web` | `frontend` | `edge` | ✅ (`tmpfs /tmp, .next/cache`) | Serves pre-built Next.js 16 standalone UI + offline `@fontsource` WOFF2 fonts; a strict Content-Security-Policy with a one-time value for every page view (section 4); proxies nothing unauthenticated. |
| `infra_vault_api` | `api` | `edge` + `data` | ✅ (`tmpfs /tmp`) | Enforces JWT/Passport/SSO authentication, 16-permission RBAC, AES-256-GCM cryptography in RAM, HMAC audit chaining, alerts & backups. |
| `infra_vault_db` | `postgres` | `data` *(internal)* | Persistent volume | PostgreSQL 18 holding encrypted ciphertexts, metadata, `system_setting`, audit log chains, and sessions. Zero external route. |
| `infra_vault_redis` | `redis` | `data` *(internal)* | ✅ (`appendonly /data`) | Redis 8.12 storing rate-limit buckets, brute-force lockouts, JWT blocklist JTIs, single-use OIDC/SSO states, and metadata cache. Password injected via `stdin`. |
| `infra_vault_db_roles` | `db-roles` | `data` *(internal)* | ✅ | Runs at startup to create least-privilege `infravault_migrator` & `infravault_app` Postgres roles (`Exited 0`). |
| `infra_vault_migrate` | `migrate` | `data` *(internal)* | ✅ (`tmpfs /tmp`) | Runs `prisma migrate deploy` across all **17 tracked migrations** as `infravault_migrator` before `api` starts (`Exited 0`). |

---

## 🔐 3. Network & Database Isolation

1. **`edge` bridge (`10.213.80.0/24`):** Connects `traefik`, `frontend`, and `api`. Traefik holds static IP `${GATEWAY_IP:-10.213.80.2}` outside the dynamic pool (`10.213.80.128/25`), so Express `TRUST_PROXY` trusts `X-Forwarded-*` headers **exclusively** from Traefik.
2. **`data` bridge (`internal: true`):** Strictly internal network with **no gateway to the internet**. PostgreSQL and Redis cannot open outbound connections or receive host traffic directly.
3. **Database Least-Privilege Split:**
   - `infravault_migrator` owns tables and runs schema DDL migrations during `migrate` only.
   - `infravault_app` (used by `api` at runtime) can only read/write rows (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) — even an injected SQL bug cannot alter tables (`CREATE TABLE` fails).

---

## 🛡️ 4. Cryptographic & Application Controls

- **Envelope Encryption (`AES-256-GCM`):**
  - Every credential gets a freshly generated random 256-bit **Data Encryption Key (DEK)**.
  - Secret plaintext and structured fields are encrypted in RAM with the DEK using authenticated `AES-256-GCM`.
  - The DEK is wrapped (encrypted) using your 256-bit `ENCRYPTION_MASTER_KEY` (**KEK**), with optional record-binding (`REQUIRE_BOUND_CIPHERTEXT=true` — AAD bound to secret ID/version to stop ciphertext swapping).
- **Tamper-Evident Audit Chain:**
  - Every read, write, login, share, export, and system mutation appends a row linked via `previousHash` + `entryHash` signed with HMAC-SHA256 (`AUDIT_HMAC_SECRET`, or a domain-separated HKDF subkey of `ENCRYPTION_MASTER_KEY`).
- **100% Air-Gapped Assets:**
  - Zero external script, font, CSS, or icon CDN requests (`@fontsource/space-grotesk`, `@fontsource/inter`, `@fontsource/roboto-mono`, `swagger-ui-dist`, and static SVGs are all bundled inside the images).
- **Planted Scripts Do Not Run (Content-Security-Policy):**
  - Every page view gets a new one-time value, and the browser runs only scripts that carry it. Text somebody managed to plant into a page (XSS) therefore stays text.
  - Pages can only talk to Infra Vault itself (`connect-src`), so even a script that did run could not send credentials to another server. Other sites cannot show Infra Vault in a frame (`frame-ancestors 'none'`).
- **Session & Cookie Hardening:**
  - Refresh tokens live strictly in `HttpOnly; SameSite=Strict; Secure` cookies (never exposed to browser JavaScript or JSON responses) and state-mutating cookie endpoints require `X-InfraVault-CSRF: 1`.
  - Every API request validates the active `UserSession` row (`user_session`), `tokenEpoch`, live `UserTenant` role, custom role, and per-user permission overrides directly against PostgreSQL.
