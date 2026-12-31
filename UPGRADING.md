# ⬆️ Upgrading

Read this before you update an existing installation. New installations can skip to the [README](./README.md).

| You are updating from | Read |
| :--- | :--- |
| A version with **📥 Import** in the vault | [🔗 Shares managed by project admins](#-shares-managed-by-project-admins) |
| An older version that already runs behind the HTTPS gateway on port 8443 | The above, and [📥📤 Import and export of credentials](#-import-and-export-of-credentials) |
| An older version, with the web app on port 8081 | Everything on this page, starting with the [🔒 security-hardened release](#-security-hardened-release-nodejs-24-lts) |

## 🔗 Shares managed by project admins

```bash
git pull
docker compose up -d --build
```

There is no migration, and nothing to set in `.env`.

**Afterwards, check one thing:** People with the project role `ADMIN` could already give shares, but not take them back. They now manage **all** shares of their projects, also those that others gave. Look at who has this role under **Access & Roles**.

| Area | Change |
| :--- | :--- |
| **📁 Project admins** | See, extend, change and revoke every share of their projects under **Shared With Me**, and see and revoke the external links. **🔗 Share Project**, which was shown to them but refused, now works. |
| **🏢 Shares of the whole organization** | As before, only for people who may share in all projects. |
| **🔎 Shares outside your projects** | The API answers `404`, as for shares that do not exist. Trying to change one used to answer `403`. |
| **🙋 Shares given to yourself** | Somebody else has to change or extend them. Until now, organization admins could do it on their own. |
| **📜 Audit log** | Also records refused attempts to share something (`RBAC_DENIED`). Alert channels that watch this event report them. |
| **📊 Dashboard** | The number of shares of whole projects and environments covers only projects that the person can see. It used to cover the entire organization. |
| **⏱️ Sharing a project, an environment or the organization** | At most 30 times per minute, like single credentials. |
| **📏 Notes on shares** | Up to 300 characters, also when you change the share of a single credential. |

## 📥📤 Import and export of credentials

```bash
bash scripts/backup.sh
git pull
docker compose up -d --build
docker compose logs migrate          # "All migrations have been successfully applied."
```

Nothing has to be set in `.env`. The migration `20261230000000_credential_transfers` changes no credentials: it adds a permission to some roles, events to some alert channels, and two indexes.

**Afterwards, check these two things:**

1. **👥 Customized roles:** Look under **Access & Roles → Role Manager** at who has the new permission **Export Credentials to a File**. `OWNER`, `ADMIN` and members with the project role `ADMIN` may export. Roles you customized got the permission only if they could already read, manage, delete and share credentials. Take it away where nobody should export.
2. **🗂️ Folder shares with `_` in the folder name:** Until now, a share of the folder `web_app` also opened the *subfolders* of folders that differ only in that character, such as `web-app/db`. Renaming, deleting or loading `web_app` reached them as well. This is fixed. If you have such pairs of folders, look for `FOLDER_SHARE_ACCESS` in the audit log, and change credentials that were opened by mistake.

| Area | Change |
| :--- | :--- |
| **📤 "Export .env" in the credential form** | Everybody who could read credentials could use it. It now needs the right to export, opens the new dialog, and writes `.env` files only if readable files are allowed. |
| **🔒 Export files** | New setting **Credential Export Files** (`CREDENTIAL_EXPORT_MODE`): encrypted files only, unless a platform administrator changes it. |
| **📊 "Export Inventory CSV"** | Is now called **Inventory CSV (no secrets)** and works as before. |
| **⏳ Temporary access** | People with temporary (JIT) access can give roles, shares, external links and passports only until their own access ends. What exists already stays as it is. |
| **📜 Audit log** | Reading a credential whose value contains `${NAME}` references also records the referenced credentials. |
| **🔔 Alerts** | Channels that watch `ACCESS_VALUE` also report exports. Those that watch `CREATE` or `UPDATE` also report imports. Text written by users is shown without links and cannot call a whole channel. |
| **📤 Export of the audit log** | Contains what the filters on the page select, up to the newest 100,000 entries. Until now it ignored them and stopped at 1,000 entries without saying so. For **All Orgs**, your role needs **Verify Chain & Export Audit** in every organization whose log you may read. |
| **🤖 Runtime bundle** | An answer of more than 32 MB is refused (`BUNDLE_TOO_LARGE`). Load one folder at a time. |
| **📏 Requests to the API** | Have to be uncompressed UTF-8 with up to 20,000 values. A credential holds up to 16,384 characters as its value, 10,000 details as fields, and 8,192 characters with 200 details as metadata. See [Size & Format of Requests](./API_REFERENCE.md#-size--format-of-requests). |
| **🗑️ Many credentials at once** | Up to 5,000 can be moved, deleted, restored or purged together. The audit log gets one `DELETE` for each deleted credential in addition to `BULK_DELETE`. |
| **❄️ Freeze mode** | Also stops imports and exports. |
| **🌐 Gateway** | Accepts 12 MB for imports, and 64 MB for restoring a backup under **Settings**, which failed for backups above 2 MB. An upstream proxy in front of Infra Vault's **Traefik gateway** must allow the same for `/api/v1/transfers/import`, `/api/v1/transfers/import/preview`, and `/api/v1/system-settings/backup/restore`. |

## 🔒 Security-hardened release (Node.js 24 LTS)

### Before you start

1. **Back up the database** with `bash scripts/backup.sh`, and your `.env`. The migration cannot be undone without a backup.
2. **Keep `ENCRYPTION_MASTER_KEY` and `AUDIT_HMAC_SECRET` exactly as they are**, even if `AUDIT_HMAC_SECRET` is empty. Changing the first makes stored secrets unreadable; changing the second makes the existing audit records unverifiable.

### Update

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

### What behaves differently

| Area | Change |
| :--- | :--- |
| **Address** | The stack is reached through **Traefik v3** over HTTPS: `https://<host>:8443` for the web app, `/api/v1/...` for the API, plus the local-IP-only Traefik Dashboard at `http://127.0.0.1:8088/dashboard/`. Ports 8081, 8082, 5432 and 6379 are not published externally. Select **Self-Signed** (`self-signed` / `internal`), **Let's Encrypt** (`letsencrypt`), or **Managed / Custom SSL** (`custom`) via `TLS_CONFIG` — see [`PRODUCTION.md`](./PRODUCTION.md#4-certificate--ssl-setup-3-methods). |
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

## ↩️ Going back

Keep the output of `node scripts/check-images.mjs --release .env` for every deployment. To roll back, set `API_IMAGE` and `WEB_IMAGE` to the previous values and restore the matching database backup as described in [`PRODUCTION.md`](./PRODUCTION.md#restore).
