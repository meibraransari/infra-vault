---
layout: default
title: Machine Passports & Runtime CLI
section: Access, Identity & Workloads
description: Provision IP/CIDR-bound Machine Passports (bv_...), fetch atomic ETag runtime bundles, and inject decrypted secrets into process RAM using scripts/iv-run.sh.
---

# 🤖 Machine Passports & Memory-Only Runtime CLI (`iv-run.sh`)

Stop writing `.env` files containing production passwords onto CI/CD runners, Docker hosts, or VMs. **Machine Passports** paired with **`scripts/iv-run.sh`** inject decrypted secrets straight into child process memory (`RAM`) in a single audited call.

---

## 🔑 1. Provisioning a Machine Identity Passport (`bv_...`)

1. Open **`Access & Roles → Machine Passports`** (`/access`).
2. Select the single **Project** this service owns *(passports are strictly 1-project-bound; unbound legacy passports answer `PASSPORT_UNBOUND`)*.
3. Choose environment scopes with **`SmoothMultiSelect`** (e.g., `production:read`, `staging:read`, or `*:read`).
4. Bind **Allowed IPs / CIDR Subnets** (e.g. `10.42.0.0/16, 203.0.113.10/32`) — enforced globally by default via **`REQUIRE_PASSPORT_IP_ALLOWLIST=true`**.
5. Copy the one-time **`bv_...`** token immediately *(it is SHA-256 hashed in PostgreSQL and never displayed again)*.

### Security Guardrails
- **CIDR Enforcement:** Any request from an unlisted source IP fails with `403` and triggers `PASSPORT_IP_DENIED` in Audit Logs & Alerts. You can update `allowedIps` anytime via **Edit IPs**.
- **Short-Lived JWT Exchange (`/api/v1/auth/passport-login`):** TTL is strictly capped by **`MAX_PASSPORT_TOKEN_TTL`** (`15m`, `1h`, `4h` default, `12h`, `24h`; excess requests fail with `PASSPORT_TTL_DENIED`).
- **Runtime-Only Perimeter:** Machine Passports can read secrets and `/runtime-bundle` only — calling admin, sharing, or bulk file export routes always fails with `403 MACHINE_NOT_ALLOWED`.

---

## 🚀 2. Infisical-Style Runtime CLI (`scripts/iv-run.sh`)

`scripts/iv-run.sh` provides Infisical-parity subcommands (`run`, `export`, `get`, `--watch`) while refusing insecure `--token` command-line flags that leak in `ps` process listings. Provide the token **strictly** via `$INFRA_VAULT_TOKEN`, `--token-file`, or `--token-stdin`.

### Subcommand Examples

```bash
# 1. Run any command with decrypted secrets injected directly into process RAM
export INFRA_VAULT_TOKEN="bv_xxxxxxxxxxxxxxxx"
bash scripts/iv-run.sh run \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --folder backend/api \
  --api-login \
  --ca-file deploy/certs/infra-vault-ca.crt \
  -- node dist/server.js

# 2. Hot-reload Watch Mode: polls atomic /runtime-bundle via ETag (304) and restarts child on change
export INFRA_VAULT_TOKEN="bv_xxxxxxxxxxxxxxxx"
bash scripts/iv-run.sh run \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --api-login \
  --watch --interval 60 \
  --retry 3 \
  -- node dist/server.js

# 3. Export decrypted variables to stdout for ephemeral CI shells (dotenv | json | shell)
INFRA_VAULT_TOKEN="bv_xxxxxxxxxxxxxxxx" bash scripts/iv-run.sh export \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env staging \
  --format dotenv

# 4. Fetch a single credential or structured field (--field)
INFRA_VAULT_TOKEN="bv_xxxxxxxxxxxxxxxx" bash scripts/iv-run.sh get \
  --url https://vault.company.com \
  --project <PROJECT_ID> \
  --env production \
  --name DATABASE_PRIMARY \
  --field password
```

### Complete CLI Flag Reference

| Flag | Default | Purpose |
| :--- | :--- | :--- |
| `--url <HTTPS_URL>` | From `.infravault.json` | Infra Vault gateway base URL (HTTPS required) |
| `--project <UUID>` | From `.infravault.json` | Target Project UUID |
| `--env <SLUG>` | From `.infravault.json` | Environment slug (`development`, `quality`, `staging`, `production`, etc.) |
| `--folder <PATH>` | *(All folders)* | Filter injection to a folder/sub-folder path (recommended if bundle approaches 32 MB) |
| `--api-login` | `false` | Exchanges `bv_...` via `/auth/passport-login` into a short-lived Bearer JWT before bundle fetch |
| `--watch` / `--interval <SEC>` | `off` / `60` | Polls `If-None-Match` ETag and gracefully restarts managed process on secret rotation |
| `--retry <COUNT>` | `3` | Transient network retry count with exponential backoff |
| `--ca-file <PATH>` | System CA | Trust self-signed Root CA (`deploy/certs/infra-vault-ca.crt`) |
| `--token-file <PATH>` / `--token-stdin` | `$INFRA_VAULT_TOKEN` | Securely supply passport without exposing it in process arguments |

---

## 📄 3. `.infravault.json` Repository Discovery

Commit a non-secret `.infravault.json` file to your service repository so developers and CI only need `$INFRA_VAULT_TOKEN`:

```json
{
  "url": "https://vault.company.com",
  "projectId": "8f21e6c0-4a12-4c7d-9b30-1d4e5f6a7b8c",
  "env": "production",
  "folderPath": "backend/api",
  "apiLogin": true
}
```

Then start the service simply with:
```bash
INFRA_VAULT_TOKEN="bv_..." bash scripts/iv-run.sh run -- node dist/server.js
```

---

## ⚡ 4. Atomic `/runtime-bundle` Behavior & Variable Flattening

`POST /api/v1/projects/:projectId/environments/:environment/runtime-bundle` resolves an entire environment/folder in **one API round-trip**:
1. **Structured Type Flattening:** Multi-row `ENV_VAR` secrets flatten directly into individual env vars, while structured templates (`POSTGRES`, `AWS_IAM`, `REDIS`, etc.) expose clean environment keys + JSON metadata without per-secret N+1 API loops.
2. **Dynamic `${KEY}` Resolution:** Evaluates cross-secret references in RAM (`resolve: true`). When two credentials define the same variable name, the last credential sorted by folder then name wins deterministically.
3. **`ETag` / `304 Not Modified` Caching:** Repeated `--watch` polls send `If-None-Match`, avoiding redundant decryption CPU and noise (`RUNTIME_BUNDLE_FETCH` logs on initial or changed fetches).
4. **32 MB Bundle Ceiling (`422 BUNDLE_TOO_LARGE`):** Keeps container memory predictable — pass `--folder <subfolder>` to slice massive projects cleanly.
5. **In-App Code Generator (`/runtime-cli`):** Open **Runtime CLI** in the UI for ready-to-paste **Docker**, **Kubernetes**, **GitHub Actions**, and **Node.js** integration snippets pre-filled with your selected project & environment.

---

## 🏗️ 5. Secrets in CI/CD Jobs

<!-- {% raw %} -->

```yaml
# GitHub Actions: only this one step, and only the process it starts, gets the secrets
- name: Deploy
  env:
    INFRA_VAULT_TOKEN: ${{ secrets.INFRA_VAULT_TOKEN }}
  run: |
    bash scripts/iv-run.sh run \
      --url https://vault.company.com --project <PROJECT_ID> --env production --api-login \
      -- ./deploy.sh
```

<!-- {% endraw %} -->

- ⚠️ **Never write secrets to `$GITHUB_ENV` or print them.** Every later step prints that block in its log, and logs are kept for months. GitHub hides only values it knows, and it does not know these.
- 🆔 **Better without any stored token:** [Workload identities](./enterprise-identity.html) let the job prove who it is with a signed token of GitHub, GitLab or Kubernetes.
