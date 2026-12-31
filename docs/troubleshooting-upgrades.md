---
layout: default
title: Upgrades, Admin CLI & Troubleshooting
section: Operations, Reference & Support
description: Zero-data-loss upgrade steps, version migration guides (Traefik v3 + Hot-Block, Transfers, Project Share Management), Server Admin CLI, rollback steps, and complete troubleshooting table.
---

# 🛠️ Upgrades, Server Admin CLI & Troubleshooting

---

## ⬆️ 1. Standard Upgrade Procedure

Always back up (`bash scripts/backup.sh`) and verify on staging first:

```bash
bash scripts/backup.sh
docker compose images                      # record current image tags/digests
git pull
docker compose up -d --build --wait
docker compose ps --all
docker compose logs migrate                # confirm: "All migrations have been successfully applied."
```

> ⚠️ **Never run `docker compose down -v` in production!** `-v` permanently erases `postgres_data` and Traefik CA/ACME volumes.
>
> **Rolling Back:** Record `node scripts/check-images.mjs --release .env` per release. To roll back, restore the matching pre-upgrade `.dump` backup and pin the previous `API_IMAGE` / `WEB_IMAGE` digests.

---

## 📋 2. Version-Specific Upgrade Notes

### 🚪 Upgrading from `nginx` (`gateway` + `gateway-certs`) to Traefik v3
1. Ensure `.env` defines `HTTPS_PORT`, `PUBLIC_URL`, `SITE_ORIGINS`, `TLS_CONFIG` (`self-signed` / `letsencrypt` / `custom`), `TRAEFIK_DASHBOARD_BIND`, and `TRAEFIK_DASHBOARD_PORT` *(no spaces after commas in `SITE_ORIGINS`)*.
2. Run `docker compose up -d --build --remove-orphans` so Compose cleans up legacy `infra_vault_gateway` and `infra_vault_gateway_certs` containers.

### 🔗 Shares Managed by Project Admins
- Project `ADMIN`s manage **all** internal shares and external burn links scoped to their own projects (not only ones they created).
- Shares belonging to other projects or whole-tenant scopes return **`404`** instead of `403` to prevent cross-project probing; self-tampering logs `RBAC_DENIED`.

### 📥📤 Import & Export (`20261230000000_credential_transfers`)
- Adds `export_secrets`, export/import alert events, and transfer audit tracking. Review custom roles in **Access & Roles → Role Manager** after upgrading.
- Escapes `_` and `%` wildcards in `utils/folder-path.ts` so sharing `web_app` never leaks `web-app/db`.
- **`CREDENTIAL_EXPORT_MODE`** defaults to **`ENCRYPTED_ONLY`**; plaintext CSV/JSON/`.env` exports require Platform Admin opt-in and are always blocked on shares, JIT temporary access, Machine Passports, and Incident Freeze (`423`).
- Any upstream proxy sitting in front of Traefik must allow **12 MB** on `/api/v1/transfers/import*` and **64 MB** on `/api/v1/system-settings/backup/restore`.

### 🔒 Security-Hardened Release (Node.js 24 LTS)
1. Back up database (`bash scripts/backup.sh`) and `.env` *(keep `ENCRYPTION_MASTER_KEY` & `AUDIT_HMAC_SECRET` unchanged)*.
2. Ensure `DB_MIGRATOR_PASSWORD`, `DB_APP_PASSWORD`, `PUBLIC_URL`, `SITE_ORIGINS`, `HTTPS_PORT`, and `TLS_CONFIG` exist in `.env` with `NODE_ENV=production`, then run `docker compose up -d --build`.
3. Run `docker compose exec api npm run crypto:upgrade` until `"unreadable": 0`, then enable `REQUIRE_BOUND_CIPHERTEXT=true` in `.env` and run `docker compose up -d`.

---

## 🧑‍💼 3. Server Admin CLI (`npm run admin`)

Run privileged maintenance commands directly on the Docker host:

```bash
# Generate a 30-minute one-time token to register the initial Owner
docker compose exec api npm run setup:token

# List, grant, or revoke Platform Administrator privilege
# (`revoke-admin` refuses to remove the last platform admin and keeps normal Org/Project memberships intact)
docker compose exec api npm run admin -- list-admins
docker compose exec api npm run admin -- grant-admin colleague@company.com
docker compose exec api npm run admin -- revoke-admin colleague@company.com

# Reset locked-out MFA/TOTP & recovery codes for an operator
docker compose exec api npm run admin -- reset-mfa user@company.com

# Print active audit HMAC signing key & re-wrap secrets on key rotation
docker compose exec -T api npm run --silent admin -- audit-key
docker compose run --rm -T --no-deps api npm run --silent admin -- rotate-key < old-key.tmp

# Upgrade legacy ciphertexts to bound AES-256-GCM AAD
docker compose exec api npm run crypto:upgrade
```

---

## 🩺 4. Comprehensive Troubleshooting Guide

| Symptom | Root Cause & Resolution |
| :--- | :--- |
| **Browser shows SSL certificate warning** | In `self-signed` (`internal`) mode, export & import `deploy/certs/infra-vault-ca.crt` (`docker compose cp traefik:/tls/ca.crt deploy/certs/infra-vault-ca.crt`) as a Trusted Root CA. Running `down -v` generates a new Root CA requiring re-import. Or switch `TLS_CONFIG` to `letsencrypt` / `custom`. |
| **`infra_vault_traefik` fails to start / unhealthy** | Inspect `docker compose logs traefik`. Common causes: missing/mismatched `.pem` files under `deploy/certs/`, missing `LETSENCRYPT_EMAIL`, or malformed URLs in `SITE_ORIGINS`. |
| **Browser shows `404 page not found` on `https://<IP>:8443`** | That IP/hostname is missing from `.env` `SITE_ORIGINS`. Add `https://<IP>:8443` (comma-separated, no spaces) and run `docker compose up -d traefik api`. |
| **Traefik Dashboard (`:8088`) returns `403` or refuses connection** | `TRAEFIK_DASHBOARD_BIND` defaults to `127.0.0.1` and `ipAllowList` blocks public IPs (or non-listed IPs when `TRAEFIK_DASHBOARD_ALLOW_IPS` is set). Tunnel over SSH (`ssh -L 8088:127.0.0.1:8088 user@server`) or allow your admin CIDR in `.env`. |
| **`"Infra Vault is not available"` or `502` / `503`** | Traefik is up, but `api` or `frontend` is still booting or unhealthy. Check `docker compose ps --all` and `docker compose logs api frontend`. |
| **HTTP `429` from Traefik** | Client exceeded `100 req/s` (`burst: 500`) or `300` concurrent requests. Use single-call `/runtime-bundle` in `iv-run.sh` instead of per-secret loops. |
| **All users appear with the same Client IP** | Windows/macOS Docker Desktop hides true client IPs via VM NAT (`192.168.x.x` / `172.x.x.x`). Use native Linux Docker Engine in production. |
| **Lost authenticator and recovery codes** | Host operator runs `docker compose exec api npm run admin -- reset-mfa <email>`. |
| **Passport returns `PASSPORT_UNBOUND`** | Legacy unbound passport; assign its project under **Access & Roles → Machine Passports**. |
| **Export button missing or plaintext greyed out** | User lacks `export_secrets` + `read_secrets` (or Project `ADMIN`), access is temporary (JIT / Micro-Share), `CREDENTIAL_EXPORT_MODE` blocks plaintext, or **Incident Freeze (`VAULT_READ_ONLY_MODE`)** is enabled. |
| **"The passphrase is wrong, or the file was changed or damaged"** | Verify passphrase (`12+` chars) and ensure `.ivexport` file wasn't altered; unrecoverable if passphrase is lost. |
| **Import reports `"damaged characters"` or `"looks like a long number"`** | Excel stripped leading zeros or rounded long numbers; format columns as **Text** and save as **CSV UTF-8**. |
| **`"The folder above can hold each name only once"`** | Folder delete (`unlink`) hit a credential name collision in the parent folder; rename first or purge folder + secrets together. |
| **`BUNDLE_TOO_LARGE` (`422`)** | Runtime bundle exceeded 32 MB; pass `--folder <path>` (or set `folderPath` in `.infravault.json`). |
| **Forgot login OTP in local dev** | Confirm `NODE_ENV=development` and `PRINT_OTP_IN_LOG=true`, then inspect `docker compose logs --tail=30 api`. |
| **Swagger `/api-docs` returns `401` or `404`** | Enable `ENABLE_SWAGGER=true` under **Settings → Swagger** and launch via **Open `/api-docs` ↗** (or send `Authorization: Bearer <token>`). |
| **Full scratch reset (WIPES ALL DATA!)** | `docker compose down -v && docker compose up -d --build --wait` and verify `All migrations have been successfully applied.` in `docker compose logs migrate`. |
