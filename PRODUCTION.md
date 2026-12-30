# 🏭 Production Setup Guide

Everything needed to run Infra Vault for real users: from an empty Linux server to backups, updates and key rotation. To try it out on your own computer, use the [Quick Start](./README.md#-quick-start). To update an older installation, read [`UPGRADING.md`](./UPGRADING.md) first.

**Contents:** [1. What you need](#1-what-you-need) · [2. Prepare the server](#2-prepare-the-server) · [3. Configure](#3-configure) · [4. Certificate](#4-certificate) · [5. Start](#5-start) · [6. First administrator](#6-first-administrator) · [7. Settings to review](#7-settings-to-review) · [8. Backups](#8-backups) · [9. Monitoring](#9-monitoring) · [10. Updates](#10-updates) · [11. Changing keys and passwords](#11-changing-keys-and-passwords) · [12. Machines and CI](#12-machines-and-ci) · [13. Emergencies](#13-emergencies) · [14. Go-live checklist](#14-go-live-checklist) · [15. The containers explained](#15-the-containers-explained)

> ⚠️ **Never run `docker compose down -v` in production.** `-v` deletes the database with all accounts and secrets. `docker compose down` without `-v` is safe.

> 📜 **License:** Infra Vault is free for noncommercial use only. Companies need [written permission from the author](./README.md#-contributing-community---license) before they use it, also internally.

The examples use `vault.company.com`. Run all commands in the project folder.

---

## 1. What you need

| | |
| :--- | :--- |
| **Server** | Linux, used only for Infra Vault. Not Docker Desktop: it hides the address of clients, so IP allowlists and limits per client do not work there. |
| **Size** | 2 CPU cores, 4 GB memory and 20 GB disk are a reasonable start for a small team. Building the images on the server needs most of the memory. |
| **Software** | Docker Engine with the Compose plugin, Git and Bash. Node.js is not needed. |
| **Name** | A DNS entry for the server, for example `vault.company.com`. |
| **Certificate** | For that name, from a public authority or your company's. See [section 4](#4-certificate). |
| **Mail server** | SMTP access, for sign-in codes and security digests. |
| **Correct time** | NTP switched on. Authenticator codes depend on it. |

Only the gateway (nginx) is reachable from outside, and only over HTTPS. The web app, API, PostgreSQL and Redis have no open ports.

## 2. Prepare the server

```bash
sudo systemctl enable --now docker      # start with the server
timedatectl                             # must say "System clock synchronized: yes"
git clone https://github.com/meibraransari/infra-vault.git /opt/infra-vault
cd /opt/infra-vault
```

- Whoever may use Docker on this server can read every secret. Keep the `docker` group small.
- Encrypt the disk if somebody else could get hold of it.
- **Firewall:** allow the HTTPS port only from the networks that need it, and SSH only for administrators. Ports published by Docker **bypass `ufw` and `firewalld` rules**. Use the firewall of your network or cloud, rules in the `DOCKER-USER` chain, or bind the gateway to one internal address with `GATEWAY_BIND`.
- Allow outgoing connections for your mail server and alert webhooks. Nothing else is needed while it runs.

## 3. Configure

### Which command creates `.env`?

Use one of these, not both:

| Where | Command | What it does |
| :--- | :--- | :--- |
| **Production server** | `bash -c 'source scripts/lib.sh && ensure_env_file'` | Only creates `.env` with strong random secrets. You set the domain and certificate and start the stack yourself, as described here. |
| Your computer or a local network, for testing | `bash scripts/start-lan.sh` | Creates the same secrets, sets `localhost` and the LAN IP as addresses, builds and starts the stack, and exports the root certificate. |

> ⚠️ **Do not run `start-lan.sh` on a production server.** While `TLS_CONFIG=internal` is set (the default), every run replaces `PUBLIC_URL` and `SITE_ORIGINS` with `localhost` and the LAN IP. Your domain is then refused with `421`.

Neither command replaces secrets that are already set. If you already have a working `.env`, you need neither.

### Create it for production

```bash
bash -c 'source scripts/lib.sh && ensure_env_file'
```

Then set the addresses in `.env`:

```ini
NODE_ENV=production
PRINT_OTP_IN_LOG=false
HTTPS_PORT=443
PUBLIC_URL=https://vault.company.com
SITE_ORIGINS=https://vault.company.com
TLS_CONFIG=/certs/cert.pem /certs/key.pem
```

- `SITE_ORIGINS` lists every address people may use, separated by commas. All others are refused with `421`. Leave the port out only if it is 443.
- **Set the addresses before the first start.** `PUBLIC_URL` and `SITE_ORIGINS` are also copied to the system settings then. If you change them later, change `APP_BASE_URL` and `CORS_ORIGINS` under **Settings → General** as well.

**Now save two values from `.env` in a safe place outside this server**, for example your company's password manager or an offline copy: `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET`. Without the first, no stored secret can be recovered, not even from a backup. Without the second, the audit log can no longer be verified.

All variables are described in [`.env.example`](./.env.example).

## 4. Certificate

### Option A: a certificate your devices already trust (recommended)

Copy the certificate **with its full chain** and the key to `deploy/certs`. Use real files; links to other folders do not work inside the container. Git ignores this folder.

```bash
sudo install -m 644 fullchain.pem deploy/certs/cert.pem
sudo install -m 600 privkey.pem   deploy/certs/key.pem
```

With Let's Encrypt, `certbot` can do this after every renewal. Its standalone mode needs port 80 to be reachable from the internet; for an internal server use a DNS challenge.

```bash
sudo tee /etc/letsencrypt/renewal-hooks/deploy/infra-vault.sh > /dev/null <<'EOF'
#!/bin/sh
set -e
install -m 644 "$RENEWED_LINEAGE/fullchain.pem" /opt/infra-vault/deploy/certs/cert.pem
install -m 600 "$RENEWED_LINEAGE/privkey.pem"   /opt/infra-vault/deploy/certs/key.pem
cd /opt/infra-vault && docker compose restart gateway-certs || true
EOF
sudo chmod +x /etc/letsencrypt/renewal-hooks/deploy/infra-vault.sh
sudo certbot certonly --standalone -d vault.company.com
```

New files are checked twice a day and loaded without a restart, or within five minutes after `docker compose restart gateway-certs`. If they are broken, the gateway keeps the working certificate and `gateway-certs` becomes unhealthy.

### Option B: the built-in certificate authority

For closed networks without an authority of their own. Set `TLS_CONFIG=internal`. The certificate is renewed automatically, but every device has to trust the authority first. After the start, export its root certificate:

```bash
docker compose exec -T gateway cat /tls/ca.crt > deploy/certs/infra-vault-ca.crt
```

`infra-vault-ca.crt` is public and contains no key. Give it to your devices through your device management, or import it by hand:

| System | Command |
| :--- | :--- |
| Windows (as administrator) | `Import-Certificate -FilePath infra-vault-ca.crt -CertStoreLocation Cert:\LocalMachine\Root` |
| macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain infra-vault-ca.crt` |
| Debian, Ubuntu | `sudo cp infra-vault-ca.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates` |
| RHEL, Fedora | `sudo cp infra-vault-ca.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust` |

Firefox may need the import in its own settings. The private key of the authority stays in the volume `infra_vault_gateway_ca`. If you lose that volume, all devices need the new root certificate.

## 5. Start

```bash
docker compose up -d --build
docker compose ps --all
```

`db-roles` and `migrate` end with `Exited (0)`; all other services must be `healthy`. Then check from **another computer**:

```bash
curl https://vault.company.com/health      # {"status":"OK"}
```

If something does not start: `docker compose logs gateway-certs gateway migrate api`. The API refuses to start with weak or missing keys and names the variable.

### Several servers or no build on the server

Build once, push the images to your own registry, and pin them in `.env` by digest, so that every start uses exactly the tested version:

```ini
API_IMAGE=registry.company.com/infra-vault-api:2.0.0@sha256:<digest>
WEB_IMAGE=registry.company.com/infra-vault-web:2.0.0@sha256:<digest>
```

```bash
docker compose pull && docker compose up -d --no-build
```

The web image has to be built with `--build-arg NEXT_PUBLIC_API_URL=same-origin`, as `docker compose build` does. Run only **one** stack per database.

## 6. First administrator

```bash
docker compose exec api npm run setup:token
```

Open `https://vault.company.com`, register with that token (valid once, for 30 minutes) and connect an authenticator app. Keep the recovery codes outside Infra Vault.

Then appoint a **second platform administrator**, so that one lost phone does not lock everybody out. Invite the person in the web app, then run:

```bash
docker compose exec api npm run admin -- grant-admin colleague@company.com
docker compose exec api npm run admin -- list-admins
```

## 7. Settings to review

Under **Settings**, as a platform administrator. The defaults are strict; these depend on your company:

| Setting | Default | Recommendation |
| :--- | :--- | :--- |
| Email delivery (`SMTP_*`) | not set | Set it and use **Send Test Email**. |
| `ENABLE_GLOBAL_IP_RESTRICTION`, `GLOBAL_ALLOWED_IPS` | off | Switch on if everybody comes from known networks. Include your own address, or you lock yourself out. |
| `ENABLE_SWAGGER` | on | Switch off if nobody uses the API documentation. |
| `REQUIRE_TOTP_2FA` | on | Leave on. |
| `ALLOW_EXTERNAL_SHARE_LINKS` | off | Leave off unless you share secrets with people outside. |
| `CREDENTIAL_EXPORT_MODE` | encrypted files only | Leave it, or choose **No exports** if nobody should take credentials out as a file. Allow readable files only for as long as somebody needs them. |
| `REQUIRE_PASSPORT_IP_ALLOWLIST` | on | Leave on. |
| `SESSION_IDLE_TIMEOUT_MINUTES`, `SESSION_ABSOLUTE_TIMEOUT_HOURS` | 60, 12 | Shorten for strict requirements. |
| `AUDIT_RETENTION_DAYS`, `AUDIT_AUTO_PRUNE_ENABLED` | 365, off | Match your legal requirements before switching automatic deletion on. |
| `TRASH_RETENTION_DAYS` | 30 | How long deleted secrets can be restored. |

Also set up at least one channel under **Alerts**, add the preset **Import & Export**, and send a test alert. Do not load demo data in production.

If the database existed before this release, or you restored an old backup, run `docker compose exec api npm run crypto:upgrade`. A new installation has nothing to convert. When it reports `"unreadable": 0`, set `REQUIRE_BOUND_CIPHERTEXT=true` in `.env` and run `docker compose up -d`.

### 📥 Bring your credentials in

1. Invite your colleagues and decide who becomes `ADMIN`, `EDITOR` or `VIEWER` of which project.
2. Open **Vault Explorer → 📥 Import**, download the template, fill it in, check it and import it. Your `.env` files work as well. The [Usage Guide](./USAGE_GUIDE.md#d--import-credentials-from-a-file) shows every step.
3. **Delete the files afterwards**, also from recycle bins, synchronized folders and emails: they contain every password in readable form.
4. Change the credentials that were in many hands before, for example in a shared spreadsheet.

## 8. Backups

| What | Why | How |
| :--- | :--- | :--- |
| Database | Everything people enter | `scripts/backup.sh`, every day |
| `.env` | Keys and passwords | A copy in a safe place, **separate from the database dumps** |
| `deploy/certs` or volume `infra_vault_gateway_ca` | Certificates | After changes |

```bash
bash scripts/backup.sh                                   # to backups/, keeps 30 days
bash scripts/backup.sh /srv/backup/infra-vault 90        # another folder and time
```

Every night at 2:15, in the crontab of a user who may use Docker:

```cron
15 2 * * * cd /opt/infra-vault && bash scripts/backup.sh /srv/backup/infra-vault 90 || logger -t infra-vault "backup failed"
```

Copy the dumps to another machine. Secrets stay encrypted in them, but email addresses, names and password hashes are readable, so protect them.

A file from **📤 Export** is **not** a backup: it has no accounts, roles, shares, older versions or audit log.

### Restore

This **replaces the whole database** with the dump. `.env` must contain the `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` from the time of the backup.

```bash
docker compose stop gateway frontend api
docker compose up -d --wait postgres
docker compose exec -T postgres sh -c 'dropdb -U "$POSTGRES_USER" --if-exists --force "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" --no-owner --no-privileges --exit-on-error -d "$POSTGRES_DB"' < backups/infravault-<time>.dump
docker compose up -d
```

The last command also sets the database roles again and applies missing migrations. It works the same way on a new server after sections 2 to 4. Afterwards sign in, open a secret, and use **Audit Logs → Verify HMAC Chain**.

**Practise this on a test server before you go live, and again regularly.** A backup that was never restored is only a hope.

## 9. Monitoring

| Check | Expected |
| :--- | :--- |
| `https://vault.company.com/health` | `200`: gateway and API work |
| `https://vault.company.com/gateway-health` | `204`: the gateway itself runs |
| `docker compose ps` | Every running service is `healthy` |
| Certificate expiry | At least 14 days left |
| Age of the newest dump | Less than 26 hours |
| Free disk space | More than 20 % |

```bash
docker compose logs -f --since 10m gateway api
docker compose logs --no-log-prefix gateway | grep '"status":5'      # failed requests
```

Docker keeps at most 5 files of 20 MB per service. Send the logs to a central system if you need them longer. Requests have the same `requestId` in the logs of the gateway, web app and API. `"brokenOff":true` in the API log means that the connection ended before the answer was complete: the browser was closed, or the answer took longer than 10 seconds because the server or its disk is overloaded. Page addresses and tokens are never logged.

### Memory and process limits

Every service has a limit, so that a fault in one cannot take down the whole server. A service that needs more memory than allowed is stopped and starts again by itself.

| Service | Memory | Processes and threads | Change it in `.env` |
| :--- | :--- | :--- | :--- |
| API | 1 GB | 256 | `API_MEMORY_LIMIT` |
| PostgreSQL | 1 GB | 256 | `DB_MEMORY_LIMIT` |
| Web app | 512 MB | 128 | `WEB_MEMORY_LIMIT` |
| Gateway | 256 MB | 256 | |
| Redis | 256 MB | 64 | |
| Certificate service | 128 MB | 64 | |

```bash
docker stats --no-stream      # use and limit of every service
docker inspect -f '{{.Name}} restarts={{.RestartCount}} out-of-memory={{.State.OOMKilled}}' $(docker compose ps -q)
```

If a service often uses more than 80 % of its memory or restarts, raise its limit, for example `API_MEMORY_LIMIT=2g`, and run `docker compose up -d`. Together the limits should stay below the memory of the server. They do not apply to building the images.

## 10. Updates

Read the release notes and [`UPGRADING.md`](./UPGRADING.md), and try the update on a test server first.

```bash
bash scripts/backup.sh
docker compose images                      # note what runs now
git pull
docker compose up -d --build
docker compose ps --all
```

Users see a short "not available" page and sign in again afterwards. If a migration fails, the API does not start and your data stays as it was before that migration.

**Going back:** check out the previous version (or set the previous `API_IMAGE` and `WEB_IMAGE`) and restore the dump from before the update. The older version may not understand a newer database.

Base images (nginx, PostgreSQL, Redis, Node.js) are pinned and change only with a new version of this repository, so update regularly. **Do not change the major version of PostgreSQL** without a dump and restore. Install security updates of the operating system and Docker as well.

## 11. Changing keys and passwords

Change a value in `.env`, then run `docker compose up -d`. Make a backup first. These need more:

| Value | What to do |
| :--- | :--- |
| `DB_APP_PASSWORD`, `DB_MIGRATOR_PASSWORD`, `REDIS_PASSWORD` | Nothing more. Letters and digits only. |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | Everybody signs in again. To avoid that, set `INVALIDATE_SESSIONS_ON_RESTART` to off and move the old values to `JWT_SECRET_PREVIOUS` and `JWT_REFRESH_SECRET_PREVIOUS` for 12 hours. After a leak, do not keep the old values. |
| `POSTGRES_PASSWORD` | First change it in the database: `docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -c "\password"'`, then in `.env`. |
| `AUDIT_HMAC_SECRET` | Do not change it. Existing audit records could no longer be verified. |
| `ENCRYPTION_MASTER_KEY` | Follow the steps below. |

### Rotating `ENCRYPTION_MASTER_KEY`

Until the last step nobody can sign in, so plan a short interruption.

```bash
# 1. Back up, and save the present key in a file only you can read
bash scripts/backup.sh
(umask 077; grep '^ENCRYPTION_MASTER_KEY=' .env | cut -d= -f2- > old-key.tmp)

# 2. Only if AUDIT_HMAC_SECRET is empty in .env: print the key in use and set it there
docker compose exec -T api npm run --silent admin -- audit-key

# 3. Create a new key, set it as ENCRYPTION_MASTER_KEY in .env and save it in your safe place
openssl rand -hex 32

# 4. Convert every record, then start with the new key
docker compose stop api
docker compose run --rm -T --no-deps api npm run --silent admin -- rotate-key < old-key.tmp
docker compose up -d

# 5. Remove the old key from this server
shred -u old-key.tmp
```

An error about `SMTP_PASS` at the beginning of step 4 is normal, because it is still encrypted with the old key. The step must report `"unreadable": 0`. If it does not, keep the old key: the records in question were not changed, and the command can be repeated. Keep the old key in your safe place as long as you keep backups that need it.

## 12. Machines and CI

- Create one **machine passport** per application and environment, with an IP allowlist and an expiry date.
- Give the passport to [`scripts/iv-run.sh`](./scripts/iv-run.sh) through `INFRA_VAULT_TOKEN`, `--token-file` or `--token-stdin`. It keeps secrets in memory and writes no files.
- With the built-in certificate authority, add `--ca-file infra-vault-ca.crt`. Never switch certificate checks off.

```bash
bash scripts/iv-run.sh run --url https://vault.company.com \
  --project <PROJECT_ID> --env production --api-login -- node server.js
```

## 13. Emergencies

| Situation | What to do |
| :--- | :--- |
| **Suspected break-in** | Switch on `VAULT_READ_ONLY_MODE`, which also stops exports, end all sessions under **Settings → Session Management → Emergency Purge**, check the audit log, then change the affected secrets. |
| **An export file got into the wrong hands** | An encrypted file is safe as long as its passphrase is. Otherwise find the `CREDENTIAL_EXPORT` entry under **Audit Logs**: the `ACCESS_VALUE` entries with the same `transferId` name every credential in the file. Change all of them. |
| **A passport leaked** | Revoke it under **Access & Roles → Machine Passports** and change the secrets it could read. |
| **Authenticator and recovery codes lost** | `docker compose exec api npm run admin -- reset-mfa <email>` |
| **An administrator left** | Remove the account, then `docker compose exec api npm run admin -- revoke-admin <email>` if it is still listed. |
| **Server lost** | New server, sections 2 to 4 with the saved `.env`, then [restore](#restore). |
| **Take it offline at once** | `docker compose stop gateway` |

More symptoms and causes are listed in the [Usage Guide](./USAGE_GUIDE.md#common-troubleshooting).

## 14. Go-live checklist

- [ ] Linux server, disk encryption, correct time, small `docker` group
- [ ] Only the HTTPS port is reachable, checked from another network
- [ ] `NODE_ENV=production`, `PUBLIC_URL` and `SITE_ORIGINS` contain the final name
- [ ] Certificate trusted by all devices, renewal tested
- [ ] `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` stored safely outside the server
- [ ] `.env` readable only by its owner (`ls -l .env` shows `-rw-------`)
- [ ] Two platform administrators, recovery codes stored
- [ ] Test email and test alert received
- [ ] Settings in [section 7](#7-settings-to-review) reviewed, no demo data
- [ ] Files used for [importing credentials](#-bring-your-credentials-in) deleted everywhere
- [ ] Daily backup runs, is copied elsewhere and **was restored once as a test**
- [ ] Monitoring reports a failed health check, an expiring certificate and a missing backup
- [ ] Everybody who operates the server knows this guide, above all: no `down -v`

## 15. The containers explained

The stack has eight containers. Six run all the time, and two do one job at every start and then stop.

```text
Browser, iv-run, CI
      │  HTTPS, port 8443
      ▼
infra_vault_gateway ◄── certificate ── infra_vault_gateway_certs
      │
      ├── pages ─────────► infra_vault_web
      │
      └── /api, /health ─► infra_vault_api ──► infra_vault_db
                                          └──► infra_vault_redis
```

### Always running

| Container | Service name | What it does | If it stops |
| :--- | :--- | :--- | :--- |
| `infra_vault_gateway` | `gateway` | nginx. The only container with an open port. Handles HTTPS, limits requests and passes them to the web app or API. | Nobody can reach Infra Vault. |
| `infra_vault_gateway_certs` | `gateway-certs` | Creates the certificate or picks up yours. Checks it every 12 hours and renews the built-in one 90 days before it expires. Has no network, because it holds the private key of the built-in certificate authority. | The site keeps working, but the certificate is no longer renewed or replaced. |
| `infra_vault_web` | `frontend` | The web pages (Next.js). Stores nothing. | The pages show "not available". The API and `iv-run.sh` still work. |
| `infra_vault_api` | `api` | The application itself: sign-in, permissions, encryption, audit log, emails and alerts. The only container in normal operation that uses the master key. | Nobody can sign in or read secrets. |
| `infra_vault_db` | `postgres` | PostgreSQL. Holds all accounts, settings, audit records and the encrypted secrets. | Nothing works until it is back. |
| `infra_vault_redis` | `redis` | Counts requests and failed sign-ins for the limits. Holds no secrets of your users. | The API keeps counting in its own memory. |

### Run once at every start

| Container | Service name | What it does |
| :--- | :--- | :--- |
| `infra_vault_db_roles` | `db-roles` | Creates the two restricted database users, one for the API and one for migrations, and sets their permissions. |
| `infra_vault_migrate` | `migrate` | Brings the database tables to the current version. |

`docker compose ps --all` shows both as `Exited (0)`. **That is correct**: `0` means the job succeeded. With any other number the API does not start; read the reason with `docker compose logs db-roles migrate`.

### Start order

`postgres` → `db-roles` → `migrate` → `api` → `frontend` → `gateway`. Redis must be ready before the API, and the certificate before the gateway. If one step fails, the following ones do not start.

### Where the data is

| Volume | Content | If it is deleted |
| :--- | :--- | :--- |
| `infra_vault_postgres_data` | The whole database | **Everything is lost**, unless you have a [backup](#8-backups) |
| `infra_vault_gateway_ca` | Built-in certificate authority | All devices need a new root certificate |
| `infra_vault_gateway_tls` | Certificate the gateway uses now | Created again |
| `infra_vault_redis_data` | Counters for the limits | The counters start again at zero |

Containers can be removed and created again without losing data. Volumes cannot, which is why `docker compose down -v` is forbidden in production.

### Useful commands

Commands use the service name, not the container name:

```bash
docker compose ps --all                 # state of all containers
docker compose logs --tail 50 api       # last messages of one service
docker compose restart api              # restart one service
```

Memory and process limits are listed in [section 9](#memory-and-process-limits).
