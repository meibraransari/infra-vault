---
layout: default
title: Machine Passports & Runtime CLI
section: Access, Identity & Workloads
description: Provision IP-bound Machine Passports (bv_...), fetch atomic ETag runtime bundles, and inject secrets directly into memory using scripts/iv-run.sh.
---

# 🤖 Machine Passports & Memory-Only Runtime CLI (`iv-run.sh`)

Never write `.env` files with production secrets onto CI runners or application servers. Infra Vault injects secrets directly into child process RAM.

---

## 🔑 1. Creating a Machine Identity Passport (`bv_...`)

1. Open **`Access & Roles → Machine Passports`** (`/access`).
2. Select the target **Project**, choose scopes using the **Scopes Dropdown (`SmoothMultiSelect`)** (e.g. `production:read`, `*:read`), and bind **Allowed IPs / CIDR Subnets** *(enforced globally by default via `REQUIRE_PASSPORT_IP_ALLOWLIST=true`)*.
3. Copy the one-time `bv_...` token immediately.
   - Any call from an unauthorized IP returns `403` and triggers a `PASSPORT_IP_DENIED` audit & alert event.
   - Requested short-lived JWT TTL via `/api/v1/auth/passport-login` is capped by **`MAX_PASSPORT_TOKEN_TTL`** (default `4h`).
   - Machine Passports can read runtime endpoints **only** — calling any admin, export, or sharing endpoint returns `403 MACHINE_NOT_ALLOWED`.

---

## 🚀 2. Memory-Only Injection with `scripts/iv-run.sh`

`scripts/iv-run.sh` mirrors Infisical-style ergonomic commands while guaranteeing secrets never touch disk or CLI `ps` process arguments (pass tokens strictly via `$INFRA_VAULT_TOKEN`, `--token-file`, or `--token-stdin` — `--token` CLI flags are refused).

### Supported Subcommands

```bash
# 1. Run any application with decrypted secrets injected directly into process environment RAM
INFRA_VAULT_TOKEN="bv_..." bash scripts/iv-run.sh run \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --folder backend/api \
  --api-login \
  --ca-file deploy/certs/infra-vault-ca.crt \
  -- node dist/server.js

# 2. Watch mode: polls atomic /runtime-bundle with ETag (304 Not Modified) and restarts process on rotation
INFRA_VAULT_TOKEN="bv_..." bash scripts/iv-run.sh run \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --api-login \
  --watch --interval 60 \
  --retry 3 \
  -- node dist/server.js

# 3. Export secrets in memory/stdout for CI steps (dotenv | json | shell)
INFRA_VAULT_TOKEN="bv_..." bash scripts/iv-run.sh export \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env staging \
  --format dotenv

# 4. Read a single credential or structured field (--field)
INFRA_VAULT_TOKEN="bv_..." bash scripts/iv-run.sh get \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --name DATABASE_PRIMARY \
  --field password
```

### `.infravault.json` Repo Config Discovery
Drop a non-secret `.infravault.json` in your app repository so developers and CI only supply `$INFRA_VAULT_TOKEN`:
```json
{
  "url": "https://vault.company.com",
  "projectId": "<PROJECT_ID>",
  "env": "production",
  "folderPath": "backend/api",
  "apiLogin": true
}
```

### Single-Call Atomic `/runtime-bundle` & 32 MB Guard
Instead of making 200 sequential calls, `iv-run.sh` fetches `GET /api/v1/vault/:projectId/runtime-bundle` (flattening structured Cloud/DB/ENV credentials into clean environment variables, resolving `${KEY}` references, supporting `If-None-Match` `ETag` caching, and capping bundle size at 32 MB). Copy-paste templates for **Docker**, **Kubernetes**, **GitHub Actions**, and **Node.js** are available directly inside **`Runtime CLI` (`/runtime-cli`)** in the UI.
