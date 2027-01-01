---
layout: default
title: Production Deployment
section: Deployment & SSL
description: Complete Linux production server hardening, environment configuration, backups, monitoring, container limits, updates, emergency playbook, and go-live checklist.
---

# 🏭 Production Deployment Guide

Everything needed to run Infra Vault for real users on a dedicated **Linux** server: from an empty host to monitoring, backups, updates, and emergency response.

> ⚠️ **CRITICAL DATA RULE:** Never run `docker compose down -v` in production! The `-v` flag deletes `postgres_data` with all accounts, secrets, and audit logs. `docker compose down` without `-v` is safe.

> 📜 **License:** Infra Vault is free for noncommercial use only (`PolyForm-Noncommercial-1.0.0`). Companies require written permission from the author before commercial or internal corporate use.

---

## 1. Prepare the Linux Host

```bash
sudo systemctl enable --now docker      # start Docker with the host
timedatectl                             # verify "System clock synchronized: yes"
git clone https://github.com/meibraransari/infra-vault.git /opt/infra-vault
cd /opt/infra-vault
```

- Whoever may use Docker on the server can inspect container memory/volumes — keep the Linux `docker` group minimal.
- Enable full-disk encryption (LUKS) on the server disk.
- **Firewall (`DOCKER-USER`):** Ports published by Docker **bypass `ufw` and `firewalld` rules**. Allow HTTPS (`443` / `8443`) only from authorized networks using your cloud Security Group, perimeter firewall, `DOCKER-USER` iptables rules, or `GATEWAY_BIND` in `.env`. Keep `TRAEFIK_DASHBOARD_BIND=127.0.0.1` so port `8088` is never exposed on public interfaces.
- Allow outbound TCP connections for your SMTP mail server and alert webhooks (not needed in strictly air-gapped deployments).

---

## 2. Generate & Configure `.env`

| Where | Command | What it does |
| :--- | :--- | :--- |
| **Production server** | `bash -c 'source scripts/lib.sh && ensure_env_file'` | Creates `.env` with strong random secrets while preserving existing values. |
| **Testing / LAN** | `bash scripts/start-lan.sh` | Same secrets + overwrites `PUBLIC_URL`/`SITE_ORIGINS` with `localhost` & LAN IP when `TLS_CONFIG` is `self-signed`/`internal`. |

> ⚠️ **Do not run `start-lan.sh` on a production server** with `self-signed` TLS, or your domain in `.env` will be overwritten with localhost/LAN IPs.

Create `.env` on your production server:
```bash
bash -c 'source scripts/lib.sh && ensure_env_file'
```

Edit `.env` for your production domain:
```ini
NODE_ENV=production
PRINT_OTP_IN_LOG=false
HTTPS_PORT=443
PUBLIC_URL=https://vault.company.com
SITE_ORIGINS=https://vault.company.com

# Choose SSL mode: self-signed | letsencrypt | custom
TLS_CONFIG=letsencrypt
LETSENCRYPT_EMAIL=security@company.com
LETSENCRYPT_CHALLENGE=http

# Keep Traefik Dashboard strictly on loopback (access via SSH tunnel)
TRAEFIK_DASHBOARD_BIND=127.0.0.1
TRAEFIK_DASHBOARD_PORT=8088
```

- `SITE_ORIGINS` lists every allowed hostname/address separated by commas; omit the port only when `HTTPS_PORT=443`.
- **Set addresses before first boot** so `PUBLIC_URL` and `SITE_ORIGINS` seed initial `system_setting` rows (`APP_BASE_URL` & `CORS_ORIGINS`).
- **🔑 Save two keys off-server immediately** (hardware vault / offline manager): **`ENCRYPTION_MASTER_KEY`** and **`AUDIT_HMAC_SECRET`**. Without the first, secrets cannot be decrypted even from database backups; without the second, historical HMAC audit chains cannot be verified.
- Restrict permissions: `chmod 600 .env`.

---

## 3. Configure SSL & Launch Stack

Configure your chosen TLS mode (**1. Self-Signed**, **2. Let's Encrypt**, or **3. Managed / Custom SSL**) in the [**Traefik v3 & 3-Way SSL Setup Guide**](./traefik-ssl.html), then launch:

```bash
# Standard, Self-Signed, Custom/Managed, or Let's Encrypt DNS-01:
docker compose up -d --build --wait

# Or Let's Encrypt HTTP-01 (opens port 80 for ACME + HTTP->HTTPS redirect):
docker compose -f docker-compose.yml -f deploy/traefik/docker-compose.letsencrypt.yml up -d --build --wait

docker compose ps --all
```

Verify `db-roles` and `migrate` show `Exited (0)` and all other services report `healthy`. Test from another workstation:
```bash
curl -fsS https://vault.company.com/health          # {"status":"OK"}
curl -fsS -I https://vault.company.com/gateway-health  # 200 OK
```

### Pre-Built Images & Deterministic Rollouts (No Build on Prod)
Pin `API_IMAGE`, `WEB_IMAGE`, and `TRAEFIK_IMAGE` by `@sha256:<digest>` in `.env` (build `frontend` with `--build-arg NEXT_PUBLIC_API_URL=same-origin`):
```bash
docker compose pull && docker compose up -d --no-build
```
Run only **one** stack per PostgreSQL database.

---

## 4. Appoint Platform Administrators & Review Settings

1. Register the initial **Owner**: `docker compose exec api npm run setup:token`, open `https://vault.company.com`, enroll Authenticator App 2FA, and store your 8 recovery codes off-server.
2. Appoint (or remove) **platform administrators** so a single lost device never causes a lockout:
   ```bash
   # Add a platform administrator (must be an existing user account)
   docker compose exec api npm run admin -- grant-admin colleague@company.com

   # List all current platform administrators
   docker compose exec api npm run admin -- list-admins

   # Revoke platform administrator access (cannot remove the last remaining platform admin; keeps regular Org/Project roles intact)
   docker compose exec api npm run admin -- revoke-admin colleague@company.com
   ```
3. Review these critical settings under **Settings (`/settings`)**:

| Setting | Default | Production Recommendation |
| :--- | :--- | :--- |
| Email delivery (`SMTP_*`) | not set | Configure SMTP provider and verify with **Send Test Email**. |
| `ENABLE_GLOBAL_IP_RESTRICTION`, `GLOBAL_ALLOWED_IPS` | off | Enable if users connect from known corporate/VPN CIDRs. Add your own IP first! |
| `ENABLE_SWAGGER` | on | Disable if API docs are not needed in production. |
| `REQUIRE_TOTP_2FA` | on | Keep enabled (`on`). |
| `ALLOW_EXTERNAL_SHARE_LINKS` | off | Keep disabled unless sharing secrets externally. |
| `CREDENTIAL_EXPORT_MODE` | encrypted files only | Keep `ENCRYPTED_ONLY` or switch to `DISABLED`. Allow plaintext only temporarily. |
| `REQUIRE_PASSPORT_IP_ALLOWLIST` | on | Keep enabled (`on`). |
| `SESSION_IDLE_TIMEOUT_MINUTES`, `SESSION_ABSOLUTE_TIMEOUT_HOURS` | 60, 12 | Tighten to match compliance policy. |
| `AUDIT_RETENTION_DAYS`, `AUDIT_AUTO_PRUNE_ENABLED` | 365, off | Align retention days with legal policy before enabling auto-prune. |
| `TRASH_RETENTION_DAYS` | 30 | Recycle Bin retention before automatic purge. |

4. Configure at least one **Alert Channel** under **Alerts**, enable the **`Import & Export`** preset, send a test alert, and never load demo data in production.
5. **Upgraded from an older database?** Run `docker compose exec api npm run crypto:upgrade`. Once it prints `"unreadable": 0`, set `REQUIRE_BOUND_CIPHERTEXT=true` in `.env` and run `docker compose up -d`.

### 📥 Onboarding Existing Credentials Safely
1. Invite colleagues and assign Project & Environment roles (`ADMIN`, `EDITOR`, `VIEWER`).
2. Use **Vault Explorer → 📥 Import** (supports downloaded templates and `.env` files — see [Import & Export](./import-export.html)).
3. **Delete plaintext import files everywhere** afterwards (including OS trash bins, cloud sync folders, and mail).
4. Rotate any legacy passwords previously shared via spreadsheets or chat.

---

## 5. Backups & Monitoring

### Host Backups
Back up PostgreSQL daily (`scripts/backup.sh`), `.env` (**stored separately from DB dumps**), and `deploy/certs` or `infra_vault_traefik_ca` / `infra_vault_traefik_acme` volumes. See [Settings, Backup & Key Rotation](./settings-operations.html) for cron & `pg_restore` instructions.

### Health & Log Monitoring

| Check | Expected Result |
| :--- | :--- |
| `https://vault.company.com/health` | `200`: Traefik and API healthy |
| `https://vault.company.com/gateway-health` | `200`: Traefik `ping@internal` healthy |
| `http://127.0.0.1:8088/dashboard/` | Local-IP Traefik Dashboard responds |
| `docker compose ps` | Every running service is `healthy` |
| Certificate expiry | At least 14 days remaining |
| Latest `.dump` backup age | Less than 26 hours |
| Free disk space | > 20% |

```bash
docker compose logs -f --since 10m traefik api
docker compose logs --no-log-prefix traefik | grep '"DownstreamStatus":5'
```
- Docker rotates up to `5 x 20 MB` log files per service; ship to central logging if longer retention is required.
- `"brokenOff":true` in API logs indicates a client closed early or a response took >10s due to server/disk overload.

### Resource & OOM Diagnostics

<!-- {% raw %} -->

```bash
docker stats --no-stream
docker inspect -f '{{.Name}} restarts={{.RestartCount}} out-of-memory={{.State.OOMKilled}}' $(docker compose ps -q)
```

<!-- {% endraw %} -->

Raise `API_MEMORY_LIMIT`, `WEB_MEMORY_LIMIT`, `DB_MEMORY_LIMIT`, `TRAEFIK_MEMORY_LIMIT`, `REDIS_MEMORY_LIMIT` (or `TRAEFIK_PIDS_LIMIT` / `REDIS_PIDS_LIMIT`) in `.env` if any container nears 80% memory or process usage.

---

## 6. Emergency Response Playbook

| Emergency | Immediate Action |
| :--- | :--- |
| **Suspected Breach** | Enable **`VAULT_READ_ONLY_MODE`** in Settings (stops writes/shares/exports), run **Emergency Purge All Globally** under Session Management, inspect **Audit Logs**, then rotate affected secrets. |
| **Leaked Plaintext Export** | Filter **Audit Logs** by `CREDENTIAL_EXPORT` → locate matching `transferId` `ACCESS_VALUE` rows → rotate every listed credential. |
| **Leaked Machine Passport** | Revoke passport immediately under **Access & Roles → Machine Passports** and rotate secrets in its scope. |
| **Lost Authenticator + Recovery Codes** | Run `docker compose exec api npm run admin -- reset-mfa <email>`. |
| **Departing Administrator** | Remove org membership + verify `docker compose exec api npm run admin -- revoke-admin <email>`. Then replace the Machine Passports, SCIM tokens and alert signing secrets they created or could see: these belong to services and keep working. |
| **Identity Provider or Directory Down** | `docker compose exec api npm run admin -- allow-password-login`, then `docker compose restart api`. |
| **Server Loss** | Provision new Linux host, restore saved `.env` + SSL, and run [PostgreSQL Restore](./settings-operations.html#full-database-restore-from-dump). |
| **Take Offline Immediately** | `docker compose stop traefik` |

---

## ✅ Go-Live Checklist

- [ ] Dedicated Linux server, encrypted disk, synchronized NTP (`timedatectl`), restricted `docker` group
- [ ] Only HTTPS (`443`/`8443`) reachable externally (plus optional `80` for Let's Encrypt HTTP-01); `TRAEFIK_DASHBOARD_BIND=127.0.0.1`; `bash scripts/check-gateway.sh` reports no problem
- [ ] `NODE_ENV=production`, `PUBLIC_URL`, and `SITE_ORIGINS` set cleanly
- [ ] TLS certificate trusted across all clients and renewal tested
- [ ] `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` saved off-server; `.env` is `-rw-------`
- [ ] Two platform administrators appointed with offline recovery codes stored securely
- [ ] SMTP test email & Alert test delivery confirmed; demo data NOT loaded
- [ ] Plaintext onboarding/import files permanently deleted
- [ ] Daily off-server database backup running and **tested with a restore**
