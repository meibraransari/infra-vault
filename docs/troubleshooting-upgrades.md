---
layout: default
title: Upgrades, Admin CLI & Troubleshooting
section: Operations, Reference & Support
description: Safe upgrade procedures, server-side npm run admin CLI reference, and solutions to common TLS, Traefik, RBAC, import/export, and MFA issues.
---

# 🛠️ Upgrades, Server Admin CLI & Troubleshooting

---

## ⬆️ 1. Upgrading an Existing Installation

Always back up before upgrading (`bash scripts/backup.sh`):

```bash
bash scripts/backup.sh
docker compose images
git pull
docker compose up -d --build --wait
docker compose logs migrate   # Confirm: "All migrations have been successfully applied."
```

> ⚠️ **Never run `docker compose down -v` during a real upgrade!** `-v` destroys your PostgreSQL database volume.

### Key Upgrade Checklist
- Moving from an older `nginx` setup to **Traefik v3**? Ensure `.env` has `HTTPS_PORT`, `PUBLIC_URL`, `SITE_ORIGINS`, `TLS_CONFIG`, and `TRAEFIK_DASHBOARD_BIND`, and run `docker compose up -d --build --remove-orphans` to clean up old `gateway`/`gateway-certs` containers.
- Upgraded from legacy ciphertext formats? Run `docker compose exec api npm run crypto:upgrade` until it prints `"unreadable": 0`, then enable `REQUIRE_BOUND_CIPHERTEXT=true` in `.env`.

---

## 🧑‍💼 2. Server Admin CLI (`npm run admin`)

Run privileged maintenance tasks safely on the Docker host:

```bash
# Generate a 30-minute one-time token to register the initial Owner
docker compose exec api npm run setup:token

# List, grant, or revoke Platform Administrator status
docker compose exec api npm run admin -- list-admins
docker compose exec api npm run admin -- grant-admin colleague@company.com
docker compose exec api npm run admin -- revoke-admin colleague@company.com

# Reset locked-out MFA/TOTP & recovery codes for a user
docker compose exec api npm run admin -- reset-mfa user@company.com

# Print the active audit HMAC signing key & re-wrap secrets on key rotation
docker compose exec -T api npm run --silent admin -- audit-key
```

---

## 🩺 3. Common Troubleshooting

| Symptom | Root Cause & Fix |
| :--- | :--- |
| **Browser shows `404 page not found` on `https://<IP>:8443`** | That IP or hostname is not in `.env` `SITE_ORIGINS`. Add `https://<IP>:8443` to `SITE_ORIGINS` and run `docker compose up -d --wait traefik api`. |
| **Browser warns about self-signed certificate** | In `self-signed` mode, export and import `deploy/certs/infra-vault-ca.crt` (`docker compose cp traefik:/tls/ca.crt deploy/certs/infra-vault-ca.crt`) as a Trusted Root CA. Running `down -v` generates a new CA requiring re-import. |
| **Traefik Dashboard (`:8088`) returns `403` or connection refused** | `TRAEFIK_DASHBOARD_BIND` defaults to `127.0.0.1` and Traefik `ipAllowList` blocks non-local public IPs. Connect locally (`http://127.0.0.1:8088/dashboard/`), via SSH tunnel, or set `TRAEFIK_DASHBOARD_BIND` / `TRAEFIK_DASHBOARD_ALLOW_IPS` for trusted LAN subnets. |
| **`infra_vault_traefik` unhealthy or fails startup** | Inspect `docker compose logs traefik`. Common causes: missing/mismatched `.pem` files in `deploy/certs/`, missing `LETSENCRYPT_EMAIL` for `letsencrypt`, or invalid URL syntax in `SITE_ORIGINS`. |
| **HTTP `502` / `503` or "Infra Vault is not available"** | Traefik is healthy, but `api` or `frontend` is still starting or failed. Check `docker compose ps --all` and `docker compose logs api frontend`. |
| **HTTP `429` from Traefik** | Client exceeded `100 req/s` (`burst: 500`) or `300` concurrent requests. Use `/runtime-bundle` in `iv-run.sh` instead of per-secret loops. |
| **All users appear with the same Client IP (`192.168.x.x`)** | Running Docker Desktop on Windows or macOS NATs external connections. Deploy on native Linux Docker Engine for authentic source IPs. |
| **Export formats (CSV/JSON/env) disabled / hidden** | Platform `CREDENTIAL_EXPORT_MODE` is `encrypted_only` or `disabled`, user lacks `export_secrets`, user is on temporary JIT/Micro-Share, or Incident Freeze (`VAULT_READ_ONLY_MODE`) is active. |
| **Swagger `/api-docs` returns `401` or `404`** | Enable `ENABLE_SWAGGER=true` in **Settings → Swagger** and click **`Open /api-docs ↗`** (authenticated cookie or `Authorization: Bearer <token>` required). |
| **Wipe & Clean Slate Reset (Dev/Testing Only)** | Run `docker compose down -v && docker compose up -d --build --wait` and confirm `All migrations have been successfully applied.` in `docker compose logs migrate`. |
