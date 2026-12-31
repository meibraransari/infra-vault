---
layout: default
title: Settings, Backup & Key Rotation
section: Operations, Reference & Support
description: Configure 88 hot-reloaded PostgreSQL system_setting options, 7 SMTP email relays, session limits, Incident Freeze, encrypted .ivbackup snapshots, and ENCRYPTION_MASTER_KEY rotation.
---

# ⚙️ System Settings, Encrypted Backup & Master Key Rotation

All runtime governance policies live in PostgreSQL (`system_setting`) and hot-reload instantly without restarting containers via **Settings (`/settings`)** *(restricted strictly to Platform Administrators)*.

---

## 🛠️ 1. Settings Categories (with Live Count Badges & Unsaved Bar)

| Settings Card | Key Controls Managed |
| :--- | :--- |
| **🧭 General & Hub** | `APP_NAME`, `APP_BASE_URL`, `CORS_ORIGINS`, `MAINTENANCE_BANNER_TEXT`, synchronized container `LOG_LEVEL` & `ENABLE_CONSOLE_LOG` |
| **📘 Swagger OpenAPI** | `ENABLE_SWAGGER` hot toggle + authenticated **`Open /api-docs ↗`** launcher cookie minting |
| **📧 Email Delivery** | Single-active **`SMTP_PROVIDER`** preset switcher (**Custom SMTP**, **AWS SES**, **SendGrid**, **Mailgun**, **Postmark**, **Gmail**, **Microsoft 365**), encrypted `SMTP_PASS`, **`🔌 Test Connection`** & **`📧 Send Test Email`** |
| **🔐 Security & Auth** | `ALLOW_PASSWORD_LOGIN` & `ALLOW_OTP_LOGIN` (with mutual lockout protection), `REQUIRE_TOTP_2FA`, `MIN_PASSWORD_LENGTH`, `REQUIRE_STRONG_PASSWORD`, `CREDENTIAL_EXPORT_MODE`, external burn-link caps (`ALLOW_EXTERNAL_SHARE_LINKS`, `REQUIRE_EXTERNAL_SHARE_PIN`, `MAX_EXTERNAL_SHARE_VIEWS`), `OIDC_*` & `LDAP_*` |
| **💻 Session Management** | `ACCESS_TOKEN_TTL_MINUTES`, `SESSION_IDLE_TIMEOUT_MINUTES`, `SESSION_ABSOLUTE_TIMEOUT_HOURS`, `INVALIDATE_SESSIONS_ON_RESTART`, `MAX_ACTIVE_SESSIONS_PER_USER`, plus **🚨 Emergency Purge All Globally** (`"REVOKE ALL SESSIONS"`) |
| **🌐 Network & IP Access** | `TRUSTED_PROXIES`, `ENABLE_GLOBAL_IP_RESTRICTION`, `GLOBAL_ALLOWED_IPS`, `WEBHOOK_ALLOW_LOCALHOST`, `OIDC_ALLOW_INTERNAL_ISSUER` |
| **🚧 Vault Guardrails** | `DEFAULT_ROTATION_DAYS`, `MAX_INTERNAL_SHARE_DAYS`, `MAX_JIT_DURATION_HOURS`, `ALLOW_SELF_JIT_APPROVAL`, `REQUIRE_PASSPORT_IP_ALLOWLIST`, `MAX_PASSPORT_TOKEN_TTL`, `TRASH_RETENTION_DAYS`, `CLIPBOARD_CLEAR_SECONDS`, **`VAULT_READ_ONLY_MODE`** *(❄️ Incident Freeze)*, `AUDIT_AUTO_PRUNE_ENABLED`, `ENABLE_SCHEDULED_SECURITY_DIGEST` |
| **💾 Backup & KEK Recovery** | Export & restore scrypt + AES-256-GCM encrypted **`.ivbackup.json`** snapshots (`SHA-256` verified) and run **`KEK_REWRAP`** |
| **🎭 Demo Data & ☢️ Danger Zone** | Confirmation-guarded **Load Demo Data** (`LOAD DEMO DATA`, never use in prod) & 2-step **Delete All Data** (`DELETE ALL DATA`) |

---

## 💾 2. Database Backup & Disaster Recovery

### Automated Host `pg_dump` Backups (`scripts/backup.sh`)
```bash
bash scripts/backup.sh                                # saves to ./backups/, retains 30 days
bash scripts/backup.sh /srv/backup/infra-vault 90     # custom destination and retention days
```

### Full Database Restore from `.dump`
Requires the `.env` holding the matching `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET`:
```bash
docker compose stop traefik frontend api
docker compose up -d --wait postgres
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" --if-exists --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" --no-owner --no-privileges --exit-on-error -d "$POSTGRES_DB"' < backups/infravault-<timestamp>.dump
docker compose up -d
```

Then sign in, inspect a credential, and run **Audit Logs → Verify HMAC Chain**.

---

## 🔑 3. Rotating `ENCRYPTION_MASTER_KEY` Safely

Plan a brief maintenance window while re-wrapping all DEKs, secrets, TOTP secrets, and encrypted SMTP/IdP secrets:

```bash
# 1. Back up database and save current master key temporarily
bash scripts/backup.sh
(umask 077; grep '^ENCRYPTION_MASTER_KEY=' .env | cut -d= -f2- > old-key.tmp)

# 2. If AUDIT_HMAC_SECRET is blank in .env, export and lock it so audit history stays verifiable!
docker compose exec -T api npm run --silent admin -- audit-key

# 3. Generate a new 64-hex KEK and update ENCRYPTION_MASTER_KEY in .env (save off-server too!)
openssl rand -hex 32

# 4. Re-wrap every encrypted record cleanly
docker compose stop api
docker compose run --rm -T --no-deps api npm run --silent admin -- rotate-key < old-key.tmp
docker compose up -d

# 5. Shred temporary key file
shred -u old-key.tmp
```
Verify `"unreadable": 0` in step 4.
