# ⬆️ Upgrading to the security-hardened release (Node.js 24 LTS)

Read this before you update an existing installation. New installations can skip to the [README](./README.md).

## Before you start

1. **Back up the database** with `bash scripts/backup.sh`, and your `.env`. The migration cannot be undone without a backup.
2. **Keep `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` exactly as they are**, even if `AUDIT_HMAC_SECRET` is empty. Changing the first makes stored secrets unreadable; changing the second makes the existing audit records unverifiable.

## Update

1. Add the new values to `.env` (see `.env.example`): `DB_MIGRATOR_PASSWORD`, `DB_APP_PASSWORD`, `PUBLIC_URL`, `SITE_ORIGINS`, `HTTPS_PORT`, `TLS_CONFIG`. `bash scripts/start-lan.sh` adds them for you.
2. Set `NODE_ENV=production` and `PRINT_OTP_IN_LOG=false` unless this is a development machine.
3. Run `docker compose up -d --build`. **Do not leave out `--build`** until images of this release are published: older published images do not match this configuration.
4. Tie stored values to their records, then make that mandatory:
   ```bash
   docker compose exec api npm run crypto:upgrade
   # when it reports "unreadable": 0, set REQUIRE_BOUND_CIPHERTEXT=true in .env and run
   docker compose up -d
   ```

If a migration fails, the API does not start and says so in its log. Fix the cause or restore the backup.

## What behaves differently

| Area | Change |
| :--- | :--- |
| **Address** | The stack is reached through one HTTPS gateway: `https://<host>:8443` for the web app, `/api/v1/...` for the API. Ports 8081, 8082, 5432 and 6379 are no longer open. Import the gateway's root certificate on every device, or use your own certificate (`TLS_CONFIG`). |
| **Container logs** | Docker keeps at most 5 files of 20 MB per service. Collect them elsewhere if you need them for longer. |
| **Sign-in** | Everyone signs in again once. Authenticator codes are mandatory by default. An email code no longer replaces the authenticator. |
| **First administrator** | A new installation needs a setup token: `docker compose exec api npm run setup:token`. |
| **Platform administrators** | System settings, system info, backups of all organizations, demo data, key rotation and the danger zone belong to platform administrators, no longer to every organization owner. The upgrade appoints the first account. Manage them with `docker compose exec api npm run admin -- list-admins`, `grant-admin <email>` and `revoke-admin <email>`. |
| **Sensitive actions** | Ask for the password and authenticator code again if the last confirmation is older than 10 minutes. |
| **Accounts from outside** | Adding or sharing with an account that was created outside your organization needs a confirmation, because Infra Vault cannot verify who uses it. The web app asks; API clients get `409 EXISTING_ACCOUNT` and repeat the call with `confirmExistingAccount: true`. |
| **Handing out access** | Nobody can give, approve, extend or restore more access than they have, or manage a member with permissions they lack. A custom role that manages projects, shares or access requests also needs the credential permissions it hands out, for example `read_secrets` for a `VIEWER`. |
| **Machine passports** | A passport belongs to one project and works only on the runtime endpoints. The upgrade binds a passport automatically if its organization has a single project; bind the others under *Access & Roles → Machine Passports*, or they are refused. New passports need an IP allowlist by default. |
| **Refresh token** | Lives only in an `HttpOnly` cookie. It is no longer part of any JSON answer or browser storage. Calls that use the cookie need the header `X-InfraVault-CSRF: 1`. |
| **`iv-run.sh`** | `--token` is gone, because process arguments are visible to other users. Use `INFRA_VAULT_TOKEN`, `--token-file` or `--token-stdin`. |
| **Legacy secret routes** | Answer `409 AMBIGUOUS_SECRET` if several projects contain the name. |
| **Webhooks** | HTTPS only. Addresses are checked at every delivery, and stored URLs are shown masked. |
| **External share links** | Off by default, and protected by a PIN by default. Five wrong PINs lock a link. |
| **Settings** | The system settings page lists every setting below the security baseline with its owner and review date. |
| **`/health`** | Answers only `{"status":"OK"}`. |
| **Database** | The API uses a role without schema or administrator rights. A separate container applies migrations. |

## Going back

Keep the output of `node scripts/check-images.mjs --release .env` for every deployment. To roll back, set `API_IMAGE` and `WEB_IMAGE` to the previous values and restore the matching database backup as described in [`PRODUCTION.md`](./PRODUCTION.md#restore).
