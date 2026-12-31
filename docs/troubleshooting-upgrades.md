---
layout: default
title: Upgrades, Admin CLI & Troubleshooting
section: Operations, Reference & Support
description: Complete upgrade guides (including Traefik v3, Transfers, Share Management, Node 24 security hardening), Server Admin CLI, rollback, and full troubleshooting table.
---

# 🛠️ Upgrades, Server Admin CLI & Troubleshooting

---

## ⬆️ 1. Standard Upgrade Procedure

Always back up (`bash scripts/backup.sh`) and test updates on staging first:

```bash
bash scripts/backup.sh
docker compose images                      # record running image tags/digests
git pull
docker compose up -d --build --wait
docker compose ps --all
docker compose logs migrate                # confirm: "All migrations have been successfully applied."
```

> ⚠️ **Never run `docker compose down -v` during a real upgrade!** `-v` permanently deletes `postgres_data`.
>
> **Going Back / Rollback:** Keep `node scripts/check-images.mjs --release .env` output for every deployment. To roll back, restore the matching pre-upgrade `.dump` backup and checkout/pin the previous `API_IMAGE` and `WEB_IMAGE` (older binaries may not understand newer schemas without restoring the pre-upgrade dump).

---

## 📋 2. Version-Specific Upgrade Notes

### 🚪 Upgrading from `nginx` (`gateway` + `gateway-certs`) to Traefik v3
1. Ensure `.env` includes `HTTPS_PORT`, `PUBLIC_URL`, `SITE_ORIGINS`, `TLS_CONFIG` (`self-signed` / `letsencrypt` / `custom`), `TRAEFIK_DASHBOARD_BIND`, and `TRAEFIK_DASHBOARD_PORT` (with **no spaces** after commas in `SITE_ORIGINS` if sourced by POSIX shells).
2. Run `docker compose up -d --build --remove-orphans` so Docker removes the retired `infra_vault_gateway` and `infra_vault_gateway_certs` containers.

### 🔗 Shares Managed by Project Admins
- Project `ADMIN`s now manage **all** shares and external links belonging to their projects (not just ones they created).
- Shares belonging to other projects or whole organizations return **`404`** instead of `403` to prevent cross-project probing.
- Nobody can extend or edit permissions on a share **granted to themselves**; refused share attempts log `RBAC_DENIED`.

### 📥📤 Import & Export (`20261230000000_credential_transfers`)
- Migration `20261230000000_credential_transfers` adds `export_secrets`, export/import alert events, and transfer indexes without altering existing credentials. Review custom roles under **Access & Roles → Role Manager** after upgrading.
- **Security Fix for Folder Shares Containing `_`:** Previously, a folder share on `web_app` could match subfolders of sibling folders differing only at `_` (e.g. `web-app/db`). Fixed cleanly via `utils/folder-path.ts` — inspect historical `FOLDER_SHARE_ACCESS` audit events if you had paired folder names differing only at `_`.
- **`CREDENTIAL_EXPORT_MODE` Defaults to `ENCRYPTED_ONLY`:** Readable CSV/JSON/env exports require enabling `ALLOW_PLAINTEXT` under Settings plus `export_secrets` + `read_secrets` (blocked for shares, JIT temporary access, Machine Passports, and `VAULT_READ_ONLY_MODE`).
- **Reverse Proxy Note:** External proxies sitting in front of Infra Vault must permit up to **12 MB** for `/api/v1/transfers/import*` and **64 MB** for `/api/v1/system-settings/backup/restore`.

### 🔒 Security-Hardened Release (Node.js 24 LTS)
If upgrading from a legacy pre-gateway (`8081`/`8082`) installation:
1. Back up database (`bash scripts/backup.sh`) and `.env` (**keep `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` unchanged**).
2. Add `DB_MIGRATOR_PASSWORD`, `DB_APP_PASSWORD`, `PUBLIC_URL`, `SITE_ORIGINS`, `HTTPS_PORT`, `TLS_CONFIG` to `.env`, set `NODE_ENV=production` & `PRINT_OTP_IN_LOG=false`, then run `docker compose up -d --build`.
3. Run `docker compose exec api npm run crypto:upgrade` until `"unreadable": 0`, then enable `REQUIRE_BOUND_CIPHERTEXT=true` in `.env` and `docker compose up -d`.
4. Note key behavior upgrades: mandatory Authenticator 2FA (`REQUIRE_TOTP_2FA`), server-side setup token (`npm run setup:token`), appointed **Platform Administrators** (`npm run admin -- grant-admin`), 10-minute re-auth for sensitive actions, `409 EXISTING_ACCOUNT` confirmation for cross-org accounts, strict `HttpOnly` refresh cookies + `X-InfraVault-CSRF: 1`, `409 AMBIGUOUS_SECRET` on legacy tenant secret routes, and pinned project-bound Machine Passports (`PASSPORT_UNBOUND` if unbound).

---

## 🧑‍💼 3. Server Admin CLI (`npm run admin`)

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
docker compose run --rm -T --no-deps api npm run --silent admin -- rotate-key < old-key.tmp

# Upgrade legacy ciphertexts to bound AES-256-GCM AAD
docker compose exec api npm run crypto:upgrade
```

---

## 🩺 4. Common Troubleshooting

| Symptom | Root Cause & Fix |
| :--- | :--- |
| **Browser warns about the certificate** | In `self-signed` (`internal`) mode, export & import `deploy/certs/infra-vault-ca.crt` (`docker compose cp traefik:/tls/ca.crt deploy/certs/infra-vault-ca.crt`) as a Trusted Root CA. Running `down -v` creates a new CA requiring re-import. Or configure **Let's Encrypt** (`letsencrypt`) / **Custom SSL** (`custom`). |
| **`infra_vault_traefik` fails to start or is unhealthy** | Inspect `docker compose logs traefik`: common causes include missing/mismatched `.pem` files in `deploy/certs/`, missing `LETSENCRYPT_EMAIL` for `letsencrypt`, or invalid URLs in `SITE_ORIGINS`. |
| **Browser shows `404 page not found` on `https://<IP>:8443`** | That IP or hostname is not in `.env` `SITE_ORIGINS`. Add `https://<IP>:8443` to `SITE_ORIGINS` (comma-separated, no spaces) and run `docker compose up -d traefik api`. |
| **Traefik Dashboard (`:8088`) returns `403` or connection refused** | `TRAEFIK_DASHBOARD_BIND` defaults to `127.0.0.1` and Traefik `ipAllowList` blocks non-local public IPs (or non-listed IPs when `TRAEFIK_DASHBOARD_ALLOW_IPS` is set). Open `http://127.0.0.1:8088/dashboard/` locally, tunnel over SSH, or set `TRAEFIK_DASHBOARD_BIND` / `TRAEFIK_DASHBOARD_ALLOW_IPS`. |
| **`"Infra Vault is not available"` or HTTP `502` / `503`** | Traefik is healthy, but `api` or `frontend` is still starting or failed. Check `docker compose ps --all` and `docker compose logs api frontend`. |
| **HTTP `429` from Traefik** | Client exceeded `100 req/s` (`burst: 500`) or `300` concurrent connections. Use `/runtime-bundle` in `iv-run.sh` instead of per-secret loops. |
| **All users appear with the same Client IP** | Running Docker Desktop on Windows or macOS translates connections through VM NAT. Run production on a Linux host for true source IPs. |
| **Lost authenticator and recovery codes** | Host operator runs `docker compose exec api npm run admin -- reset-mfa <email>`. |
| **Passport answers `PASSPORT_UNBOUND`** | Provisioned prior to project binding; bind it under **Access & Roles → Machine Passports**. |
| **Export button missing or CSV/JSON/`.env` greyed out** | User lacks `export_secrets` + `read_secrets` (or Project `ADMIN`), access is temporary (JIT/Micro-Share), `CREDENTIAL_EXPORT_MODE` restricts plaintext, or **Incident Freeze (`VAULT_READ_ONLY_MODE`)** is enabled. |
| **"The passphrase is wrong, or the file was changed or damaged"** | Re-check passphrase and ensure the `.ivexport` file was not modified by an editor; lost passphrases cannot be recovered. |
| **Import says `"damaged characters"` or `"looks like a long number"`** | Spreadsheet reformatted numbers; format columns as **Text** and save as **CSV UTF-8**. |
| **`"The folder above can hold each name only once"`** | Deleting a folder with `unlink` collides with an existing credential name in the parent folder; rename/move first or purge folder + contents together. |
| **`"These credentials are too large to be loaded at once"` (`BUNDLE_TOO_LARGE`)** | Runtime bundle exceeds 32 MB; pass `--folder` (or `folderPath` in `.infravault.json`) to fetch one folder at a time. |
| **Forgot OTP in local dev** | Ensure `NODE_ENV=development` and `PRINT_OTP_IN_LOG=true`, then check `docker logs infra_vault_api --tail 30`. |
| **LAN access blocked by CORS** | Add `https://<LAN_IP>:8443` to `SITE_ORIGINS` in `.env` and run `docker compose up -d`, or run `bash scripts/start-lan.sh`. |
| **Swagger `/api-docs` returns `401` or `404`** | Enable `ENABLE_SWAGGER=true` under **Settings → Swagger** and open via **Open `/api-docs` ↗** (or pass `Authorization: Bearer <token>`). |
| **Clean database reset needed (Deletes ALL data!)** | Run `docker compose down -v && docker compose up -d --build --wait` and confirm `All migrations have been successfully applied.` in `docker compose logs migrate`. |
