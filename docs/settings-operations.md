---
layout: default
title: Settings, Profile, Backup & Key Rotation
section: Operations, Reference & Support
description: Complete guide to 90 PostgreSQL system_setting controls, 7 SMTP email relays, Session Management, Operator Profile & TOTP 2FA, .ivbackup.json snapshots, pg_dump backups, and Master Key rotation.
---

# ⚙️ System Settings, Profile, Backups & Master Key Rotation

All **90 runtime governance controls** are stored in PostgreSQL (`system_setting` table) and **hot-reload immediately in RAM** without container restarts via **Settings (`/settings`)** *(restricted strictly to appointed Platform Administrators)*.

---

## 🛠️ 1. All System Settings Cards (`/settings`)

Every category card includes live setting count badges and edits stage cleanly into a floating sticky **Save / Discard** bar before committing to PostgreSQL:

| Settings Card | Key Controls Managed |
| :--- | :--- |
| **🧭 General & Hub** | `APP_NAME`, `APP_BASE_URL`, `CORS_ORIGINS`, **`MAINTENANCE_BANNER_TEXT`** *(dismissible platform-wide top alert)*, synchronized container **`LOG_LEVEL`** (`DEBUG`/`INFO`/`WARN`/`ERROR`) & **`ENABLE_CONSOLE_LOG`** |
| **📘 Swagger OpenAPI** | **`ENABLE_SWAGGER`** toggle + authenticated **`Open /api-docs ↗`** button (`POST /api/v1/auth/swagger-session` minting a 15m `HttpOnly` docs cookie logged as `SWAGGER_DOCS_ACCESS`) |
| **📧 Email Delivery** | Single-active **`SMTP_PROVIDER`** preset switcher (**Custom SMTP**, **☁️ AWS SES** with quick regional pills, **SendGrid**, **Mailgun**, **Postmark**, **Gmail**, **Microsoft 365**), AES-256-GCM encrypted `SMTP_PASS` *(with `Reveal`)*, `OTP_CONSOLE_FALLBACK`, **`🔌 Test Connection`** & **`📧 Send Test Email`** (`SMTP_TEST`) |
| **🔐 Security & Auth** | Independent **`ALLOW_PASSWORD_LOGIN`** & **`ALLOW_OTP_LOGIN`** toggles *(both can be turned OFF once **OIDC SSO** or **LDAP/AD** is configured for **🆔 SSO-Only Mode**, while blocking disabling every method simultaneously; disabled password/OTP endpoints return `403` & log `PASSWORD_LOGIN_BLOCKED` / `OTP_LOGIN_BLOCKED`)*, **`REQUIRE_TOTP_2FA`** (*📱 Force TOTP 2FA for All Users*), `MIN_PASSWORD_LENGTH`, **`REQUIRE_STRONG_PASSWORD`**, `MAX_FAILED_LOGIN_ATTEMPTS`, `LOCKOUT_MINUTES`, **`CREDENTIAL_EXPORT_MODE`** (`ENCRYPTED_ONLY` / `ALLOW_PLAINTEXT` / `DISABLED`), burn-link governance (`ALLOW_EXTERNAL_SHARE_LINKS`, `REQUIRE_EXTERNAL_SHARE_PIN`, `MAX_EXTERNAL_SHARE_VIEWS`, `MAX_EXTERNAL_SHARE_HOURS`), plus **OIDC SSO** & **LDAP / Active Directory** configuration |
| **🆔 Single Sign-On, LDAP & SCIM** | `OIDC_*` (20 settings), `LDAP_*` (15), **`SSO_AUTO_JOIN_ORGANIZATIONS`** *(whose role mapping rules may add new people; empty = only the organization the installation was set up with)*, `SCIM_ENABLED`, `SCIM_DEPROVISION_MODE`, `FEDERATION_ENABLED`, `FEDERATION_MAX_TOKEN_TTL`. Details: [**OIDC SSO, LDAP, SCIM & Workloads**](./enterprise-identity.html) |
| **💻 Session Management** | **`ACCESS_TOKEN_TTL_MINUTES`**, **`SESSION_IDLE_TIMEOUT_MINUTES`**, **`SESSION_ABSOLUTE_TIMEOUT_HOURS`**, **`INVALIDATE_SESSIONS_ON_RESTART`** *(default `true` — revokes prior sessions automatically when the API restarts so browsers re-authenticate cleanly)*, **`MAX_ACTIVE_SESSIONS_PER_USER`**, live active session inspection/kickout, plus **🚨 Emergency Purge All Globally** (`"REVOKE ALL SESSIONS"`) |
| **🌐 Network & IP Access** | **`TRUSTED_PROXIES`** *(hot-reloaded Express proxy trust)*, **`ENABLE_GLOBAL_IP_RESTRICTION`**, **`GLOBAL_ALLOWED_IPS`** *(IPv4/IPv6 & CIDRs)*, `ALLOW_INTERNAL_WEBHOOK_URLS`, `OIDC_ALLOW_INTERNAL_ISSUER` |
| **🚧 Vault Guardrails** | `DEFAULT_ROTATION_DAYS`, `MAX_INTERNAL_SHARE_DAYS`, `MAX_JIT_DURATION_HOURS`, `ALLOW_SELF_JIT_APPROVAL`, `REQUIRE_PASSPORT_IP_ALLOWLIST`, `MAX_PASSPORT_TOKEN_TTL`, **`TRASH_RETENTION_DAYS`**, `CLIPBOARD_CLEAR_SECONDS`, **`VAULT_READ_ONLY_MODE`** (*❄️ Incident Read-Only Freeze returning `423` on writes/shares*), `AUDIT_AUTO_PRUNE_ENABLED`, `ENABLE_SCHEDULED_SECURITY_DIGEST`, **`🧹 Run Retention Cleanup Now`** |
| **💾 Backup & KEK Recovery** | Export & restore scrypt + AES-256-GCM encrypted **`.ivbackup.json`** snapshots (`SHA-256` integrity verified, `"RESTORE BACKUP"` confirmation, max 64 MB) and **`KEK_REWRAP`** |
| **🎭 Demo Data & ☢️ Danger Zone** | Confirmation-guarded **Load Demo Data** (`"LOAD DEMO DATA"`, seeds 5 orgs, 15 projects & 210+ typed credentials — never run in prod) & 2-step **Delete All Data** (`"DELETE ALL DATA"`) |

---

## 👤 2. Operator Profile, Offline TOTP 2FA & Personal History (`/profile`)

Every authenticated user manages personal security under **`/profile`**:
- **🖼️ Custom Air-Gapped Avatars:** Upload raster `PNG`, `JPEG`, or `WebP` avatars up to ~300 KB (SVG & remote external tracking URLs are blocked) or pick an Emoji/Initials badge synced across TopBar, Sidebar, and Member directories.
- **📱 Offline RFC 6238 Authenticator App 2FA:** Scan the air-gapped QR code *(generated locally via `qrcode`)* using Google Authenticator, Aegis, 2FAS, Bitwarden, or 1Password. When **`REQUIRE_TOTP_2FA`** is active, un-enrolled users complete inline QR enrollment at sign-in (`requiresTotpSetup`) and cannot disable 2FA.
- **💻 My Recent Signed-In History (Max 5 Latest) & Self-Service Kickout:** Full-width history card displaying your latest 5 sign-ins (Source IP, Device/Browser, Auth Method, `✓ This PC`) paired with **🚫 Sign Out All Other Sessions (My Account)** to invalidate all other sessions belonging strictly to your account.
- **💾 Emergency Recovery Codes:** Regenerate 8 single-use codes via a clean window and download **`infravault-recovery-codes.txt`** (`💾 Save Code`).

---

## 💾 3. Host Database Backups & Restore Drills

### Automated `pg_dump` Script (`scripts/backup.sh`)
```bash
bash scripts/backup.sh                                # writes ./backups/, keeps 30 days
bash scripts/backup.sh /srv/backup/infra-vault 90     # custom backup path & retention days
```
Schedule daily at `2:15 AM` via cron and copy dumps off-server **(store `.env` separately from database dumps!)**:
```cron
15 2 * * * cd /opt/infra-vault && bash scripts/backup.sh /srv/backup/infra-vault 90 || logger -t infra-vault "backup failed"
```

### Full PostgreSQL Restore from `.dump`
Ensure `.env` holds the exact matching **`ENCRYPTION_MASTER_KEY`** and **`AUDIT_HMAC_SECRET`**:
```bash
docker compose stop traefik frontend api
docker compose up -d --wait postgres
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" --if-exists --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" --no-owner --no-privileges --exit-on-error -d "$POSTGRES_DB"' < backups/infravault-<timestamp>.dump
docker compose up -d
```
After restoring, sign in, open any secret, and click **Audit Logs → Verify HMAC Chain**.

---

## 🔑 4. Rotating Credentials & `ENCRYPTION_MASTER_KEY`

| Variable in `.env` | How to Rotate Safely |
| :--- | :--- |
| `DB_APP_PASSWORD`, `DB_MIGRATOR_PASSWORD`, `REDIS_PASSWORD` | Update `.env` *(letters & digits only)* and run `docker compose up -d`. |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | Forces re-login unless `INVALIDATE_SESSIONS_ON_RESTART=false` and old keys stay in `JWT_SECRET_PREVIOUS` / `JWT_REFRESH_SECRET_PREVIOUS` during a 12h grace window (clear immediately after a compromise). |
| `POSTGRES_PASSWORD` | Update Postgres user first (`docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -c "\password"'`), then update `.env`. |
| `AUDIT_HMAC_SECRET` | **Never rotate on an existing vault** — changing it breaks verification of historical HMAC audit entries. |
| `ENCRYPTION_MASTER_KEY` | Use the `rotate-key` workflow below (re-wraps all DEKs, secret versions, TOTP keys & encrypted settings cleanly). |

### Step-by-Step `ENCRYPTION_MASTER_KEY` Rotation
Schedule a brief maintenance window (2FA logins pause until re-wrap completes):

```bash
# 1. Take a fresh database backup and back up the previous key temporarily
bash scripts/backup.sh
(umask 077; grep '^ENCRYPTION_MASTER_KEY=' .env | cut -d= -f2- > old-key.tmp)

# 2. If AUDIT_HMAC_SECRET was empty in .env, export & lock it so audit verification remains intact
docker compose exec -T api npm run --silent admin -- audit-key

# 3. Generate a new 64-hex KEK and write it into ENCRYPTION_MASTER_KEY inside .env (+ save off-server!)
openssl rand -hex 32

# 4. Stop API, re-wrap every encrypted record atomically, then restart stack
docker compose stop api
docker compose run --rm -T --no-deps api npm run --silent admin -- rotate-key < old-key.tmp
docker compose up -d

# 5. Shred temporary key file cleanly
shred -u old-key.tmp
```
Verify the command prints **`"unreadable": 0`** *(seeing an initial note about `SMTP_PASS` re-wrapping is normal)*.

> 🛑 **Wrong Key? The API Does Not Start.** At every start it checks whether `ENCRYPTION_MASTER_KEY` opens the stored credentials. If it opens none of them, the API stops and says so in `docker compose logs api`, because new credentials would otherwise be encrypted with a key that does not belong to this database. Put the right key back into `.env`, or finish the rotation with `rotate-key` (step 4).
