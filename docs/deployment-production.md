---
layout: default
title: Production Deployment
section: Deployment & SSL
description: Complete Linux production server hardening, environment configuration, backups, image digest pinning, and go-live checklist.
---

# 🏭 Production Deployment Guide

This guide covers deploying Infra Vault on a dedicated **Linux** server for production teams.

> ⚠️ **CRITICAL DATA RULE:** Never run `docker compose down -v` in production! The `-v` flag deletes `postgres_data` and all encrypted secrets, users, and audit logs. Stopping/recreating without `-v` (`docker compose down` or `docker compose up -d --build`) keeps all volumes intact.

---

## 1. Prepare the Linux Host

```bash
sudo systemctl enable --now docker
timedatectl                              # Verify "System clock synchronized: yes"
git clone https://github.com/meibraransari/infra-vault.git /opt/infra-vault
cd /opt/infra-vault
```

- Restrict membership in the Linux `docker` group strictly to trusted server administrators.
- Enable full-disk encryption (LUKS) on the server volume.
- Restrict inbound ports to **HTTPS (`443` or `8443`)** from authorized networks only (and port `80` only if using Let's Encrypt HTTP-01). Keep `TRAEFIK_DASHBOARD_BIND=127.0.0.1` so port `8088` is never exposed on public interfaces.

---

## 2. Generate & Configure `.env`

Generate `.env` with strong cryptographic random secrets:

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

# Keep Traefik Dashboard strictly on loopback (tunnel via SSH when needed)
TRAEFIK_DASHBOARD_BIND=127.0.0.1
TRAEFIK_DASHBOARD_PORT=8088
```

> 🔑 **Back Up Two Critical Keys Off-Server Immediately:** Copy `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` into a hardware vault or enterprise password manager outside the server. Losing `ENCRYPTION_MASTER_KEY` makes every stored secret unrecoverable; changing `AUDIT_HMAC_SECRET` breaks historical audit chain verification.

Confirm restrictive permissions on `.env`:
```bash
chmod 600 .env
```

---

## 3. Configure SSL & Launch Stack

Configure your chosen TLS mode (`Self-Signed`, `Let's Encrypt`, or `Managed / Custom SSL`) following the [**Traefik v3 & 3-Way SSL Setup Guide**](./traefik-ssl.html), then start the stack:

```bash
# Standard or DNS-01 / Custom / Self-Signed:
docker compose up -d --build --wait

# Or with Let's Encrypt HTTP-01 (opens port 80 for ACME + HTTP->HTTPS redirect):
docker compose -f docker-compose.yml -f deploy/traefik/docker-compose.letsencrypt.yml up -d --build --wait

docker compose ps --all
```

Verify:
- `db-roles` and `migrate` show `Exited (0)`.
- `postgres`, `redis`, `api`, `frontend`, and `traefik` all show `healthy`.
- Test externally:
  ```bash
  curl -fsS https://vault.company.com/health          # {"status":"OK"}
  curl -fsS -I https://vault.company.com/gateway-health  # 200 OK
  ```

---

## 4. Appoint Platform Administrators & Secure Defaults

1. Generate your first setup token and register the first Owner account:
   ```bash
   docker compose exec api npm run setup:token
   ```
2. Appoint a **second platform administrator** so no single lost device causes an administrative lockout:
   ```bash
   docker compose exec api npm run admin -- grant-admin colleague@company.com
   docker compose exec api npm run admin -- list-admins
   ```
3. Review **Settings (`/settings`)**:
   - Configure **Email Delivery (`SMTP_*`)** and send a test email.
   - Verify `REQUIRE_TOTP_2FA=true`, `REQUIRE_PASSPORT_IP_ALLOWLIST=true`, and `CREDENTIAL_EXPORT_MODE=encrypted_only` (or `disabled`).
   - Optionally enable **Global IP/CIDR Allowlist (`ENABLE_GLOBAL_IP_RESTRICTION`)** *(make sure your own admin IP is included first!)*.
   - Configure at least one **Alert Channel** under **Alerts (`/alerts`)** + enable Daily Security Digest (`ENABLE_SCHEDULED_SECURITY_DIGEST`).

---

## 5. Multi-Server / Prebuilt Registry Pinning

To build once in CI and deploy deterministically without compiling on production hosts:

```bash
# Inspect pinned digests across Dockerfiles and Compose
node scripts/check-images.mjs --release .env
```

Pin `API_IMAGE`, `WEB_IMAGE`, and `TRAEFIK_IMAGE` by `@sha256:...` digest in `.env`, then deploy with:
```bash
docker compose pull && docker compose up -d --no-build
```

---

## 6. Automated Backups & Restore Drills

Schedule daily PostgreSQL backups via cron (`scripts/backup.sh` keeps 30 days by default, or pass retention days as `$2`):

```cron
15 2 * * * cd /opt/infra-vault && bash scripts/backup.sh /srv/backup/infra-vault 90 || logger -t infra-vault "backup failed"
```

Store encrypted database dumps separately from your backed-up `.env`. Also back up `deploy/certs/` (if using custom certs) or `infra_vault_traefik_acme` / `infra_vault_traefik_ca` volumes.

---

## ✅ Go-Live Checklist

- [ ] Linux host with disk encryption, synchronized NTP (`timedatectl`), and restricted `docker` group
- [ ] Firewall permits only HTTPS (`443`/`8443`), plus optional `80` if using Let's Encrypt HTTP-01
- [ ] `NODE_ENV=production`, `PUBLIC_URL`, and `SITE_ORIGINS` match your production domain
- [ ] Valid TLS certificate verified (`Self-Signed`, `Let's Encrypt`, or `Managed/Custom`)
- [ ] `ENCRYPTION_MASTER_KEY` & `AUDIT_HMAC_SECRET` backed up safely off-server; `.env` is `-rw-------`
- [ ] Two platform administrators appointed with offline recovery codes stored securely
- [ ] SMTP test email & Alert test delivery verified
- [ ] Daily database backup scheduled and **tested with a restore** on staging
