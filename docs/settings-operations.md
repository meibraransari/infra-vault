---
layout: default
title: Settings, Profile, Backup & Key Rotation
section: Operations, Reference & Support
description: Configure 49 hot-reloaded PostgreSQL system_setting options, 7 SMTP email relays, Operator Profile & TOTP 2FA, encrypted .ivbackup snapshots, and ENCRYPTION_MASTER_KEY rotation.
---

# ⚙️ System Settings, Profile, Backups & Master Key Rotation

All runtime governance policies live in PostgreSQL (`system_setting`, **49 settings**) and hot-reload instantly without restarting containers via **Settings (`/settings`)** *(restricted strictly to Platform Administrators)*.

---

## 🛠️ 1. Settings Categories (with Live Count Badges & Floating Unsaved Bar)

| Settings Card | Key Controls Managed |
| :--- | :--- |
| **🧭 General & Hub** | `APP_NAME`, `APP_BASE_URL`, `CORS_ORIGINS`, `MAINTENANCE_BANNER_TEXT`, synchronized container `LOG_LEVEL` (`DEBUG`/`INFO`/`WARN`/`ERROR`) & `ENABLE_CONSOLE_LOG` |
| **📘 Swagger OpenAPI** | `ENABLE_SWAGGER` hot toggle + authenticated **`Open /api-docs ↗`** (`POST /api/v1/auth/swagger-session` cookie minting) |
| **📧 Email Delivery** | Single-active **`SMTP_PROVIDER`** preset switcher (**Custom SMTP**, **AWS SES** with quick region pills, **SendGrid**, **Mailgun**, **Postmark**, **Gmail**, **Microsoft 365**), AES-256-GCM encrypted `SMTP_PASS` *(with `Reveal`)*, **`🔌 Test Connection`** & **`📧 Send Test Email`** (`SMTP_TEST`) |
| **🔐 Security & Auth** | `ALLOW_PASSWORD_LOGIN` & `ALLOW_OTP_LOGIN` (with mutual lockout guard), **`REQUIRE_TOTP_2FA`** (*📱 Force TOTP 2FA for All Users*), `MIN_PASSWORD_LENGTH`, `REQUIRE_STRONG_PASSWORD`, `MAX_FAILED_LOGIN_ATTEMPTS`, `LOCKOUT_MINUTES`, `CREDENTIAL_EXPORT_MODE`, burn-link governance (`ALLOW_EXTERNAL_SHARE_LINKS`, `REQUIRE_EXTERNAL_SHARE_PIN`, `MAX_EXTERNAL_SHARE_VIEWS`, `MAX_EXTERNAL_SHARE_HOURS`), `OIDC_*` & `LDAP_*` |
| **💻 Session Management** | `ACCESS_TOKEN_TTL_MINUTES`, `SESSION_IDLE_TIMEOUT_MINUTES`, `SESSION_ABSOLUTE_TIMEOUT_HOURS`, `INVALIDATE_SESSIONS_ON_RESTART`, `MAX_ACTIVE_SESSIONS_PER_USER`, live active session inspection/kickout, plus **🚨 Emergency Purge All Globally** (`"REVOKE ALL SESSIONS"`) |
| **🌐 Network & IP Access** | `TRUSTED_PROXIES`, `ENABLE_GLOBAL_IP_RESTRICTION`, `GLOBAL_ALLOWED_IPS`, `ALLOW_INTERNAL_WEBHOOK_URLS`, `OIDC_ALLOW_INTERNAL_ISSUER` |
| **🚧 Vault Guardrails** | `DEFAULT_ROTATION_DAYS`, `MAX_INTERNAL_SHARE_DAYS`, `MAX_JIT_DURATION_HOURS`, `ALLOW_SELF_JIT_APPROVAL`, `REQUIRE_PASSPORT_IP_ALLOWLIST`, `MAX_PASSPORT_TOKEN_TTL`, `TRASH_RETENTION_DAYS`, `CLIPBOARD_CLEAR_SECONDS`, **`VAULT_READ_ONLY_MODE`** *(❄️ Incident Freeze)*, `AUDIT_AUTO_PRUNE_ENABLED`, `ENABLE_SCHEDULED_SECURITY_DIGEST`, **`🧹 Run Retention Cleanup Now`** |
| **💾 Backup & KEK Recovery** | Export & restore scrypt + AES-256-GCM encrypted **`.ivbackup.json`** snapshots (`SHA-256` verified, `"RESTORE BACKUP"` confirmation) and **`KEK_REWRAP`** |
| **🎭 Demo Data & ☢️ Danger Zone** | Confirmation-guarded **Load Demo Data** (`LOAD DEMO DATA`, seeds 5 orgs, 15 projects, 210+ typed credentials — never run in prod) & 2-step **Delete All Data** (`DELETE ALL DATA`) |

---

## 👤 2. Operator Profile, Offline TOTP 2FA & Personal Session History (`/profile`)

Every signed-in user can manage their personal account via the top-right avatar chip or **`/profile`**:
- **🖼️ Custom Air-Gapped Avatars:** Upload `PNG`, `JPEG`, or `WebP` raster images up to ~300 KB (SVG & remote external tracking URLs are blocked) or choose an Emoji/Initials badge synced across TopBar, Sidebar, and Member directories.
- **📋 Profile Metadata:** Update Display Name, Job Title, Department, Phone, Timezone, and Bio.
- **📱 Offline Authenticator App 2FA (`TOTP`):** Scan the locally generated QR code *(works 100% air-gapped)* into Google Authenticator, Aegis, 2FAS, Bitwarden, or 1Password. When an Admin enables **`REQUIRE_TOTP_2FA`**, un-enrolled users are guided through inline QR enrollment at login (`requiresTotpSetup`) and cannot disable 2FA.
- **💻 My Recent Signed-In History (Max 5 Latest) & Self-Service Kickout:** Inspect your account's latest 5 sessions (source IP, browser/OS, auth method, active/revoked status, `✓ This PC`), and click **🚫 Sign Out All Other Sessions (My Account)** to invalidate all other sessions belonging exclusively to you.
- **💾 Emergency Recovery Codes:** Regenerate 8 single-use codes and download `infravault-recovery-codes.txt` via **💾 Save Code**.

---

## 💾 3. Database Backup & Disaster Recovery

### Automated Host `pg_dump` Backups (`scripts/backup.sh`)
```bash
bash scripts/backup.sh                                # saves to ./backups/, retains 30 days
bash scripts/backup.sh /srv/backup/infra-vault 90     # custom destination and retention days
```
Schedule via cron at `2:15 AM` daily and copy dumps off-server (remember: `.env` must be backed up **separately**):
```cron
15 2 * * * cd /opt/infra-vault && bash scripts/backup.sh /srv/backup/infra-vault 90 || logger -t infra-vault "backup failed"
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
Then sign in, open a secret, and run **Audit Logs → Verify HMAC Chain**. Practise restore drills before go-live.

---

## 🔑 4. Changing Keys, Passwords & Rotating `ENCRYPTION_MASTER_KEY`

Change values in `.env` and run `docker compose up -d` after taking a backup:

| Variable | Procedure |
| :--- | :--- |
| `DB_APP_PASSWORD`, `DB_MIGRATOR_PASSWORD`, `REDIS_PASSWORD` | Update `.env` (letters & digits only) and run `docker compose up -d`. |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | Forces re-login unless `INVALIDATE_SESSIONS_ON_RESTART=false` and old keys stay in `JWT_SECRET_PREVIOUS` / `JWT_REFRESH_SECRET_PREVIOUS` for 12 hours (do **not** keep old values after a breach). |
| `POSTGRES_PASSWORD` | Change in Postgres first (`docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -c "\password"'`), then in `.env`. |
| `AUDIT_HMAC_SECRET` | **Never change on an existing vault** — changing it makes historical audit entries unverifiable. |
| `ENCRYPTION_MASTER_KEY` | Follow the `rotate-key` procedure below. |

### Rotating `ENCRYPTION_MASTER_KEY`
Until step 4 finishes, users with TOTP 2FA cannot log in, so schedule a brief maintenance window:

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
An initial log line noting `SMTP_PASS` is normal while re-wrapping settings. Confirm the command prints `"unreadable": 0`.
