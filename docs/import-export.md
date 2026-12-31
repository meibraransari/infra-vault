---
layout: default
title: Import & Export Credentials
section: Core Vault & Sharing
description: Step-by-step guide to downloading templates, dry-run diff previewing, atomic 5,000-row CSV/JSON/.env imports, and passphrase-encrypted scrypt exports.
---

# 📥📤 Import & Export Credentials by File

Infra Vault enables fast, audited migration for up to **5,000 credentials per file**.

---

## 📥 1. Importing Credentials (`/vault` → `📥 Import`)

One file can populate multiple projects, environments, and nested folders simultaneously. Importing requires at least **`EDITOR`** access in every target project (and `manage_projects` if creating new projects).

### Template Columns Reference

| Column | Purpose |
| :--- | :--- |
| `project`, `environment` | Target location (leave blank to place into the selected UI location; use project UUID if two projects share a name) |
| `folder` | Nested folder path (e.g. `databases/main`); missing folders are created automatically |
| `name` | Credential name (`A-Z`, `0-9`, `. _ : -`) |
| `type` | Any of the **35 credential types** (`ENV_VAR`, `PASSWORD`, `POSTGRES`, etc.; existing secrets keep their type on update) |
| `description`, `owner`, `rotationDays`, `classification` | Optional metadata |
| `value` | Primary string value for `ENV_VAR`, `GENERIC`, or single-value credentials |
| `username`, `password`, `host`, `apiKey`, … | Structured fields matching the credential type |
| `otherFields`, `otherMetadata` | Extra JSON properties (e.g. `{"region":"eu-central-1"}`) |

Rows starting with `#` in downloaded templates are explanatory examples and automatically ignored during import.

### Step-by-Step Workflow
1. **Download a Template (Optional):** Pick specific types or **All types** as **CSV** *(for spreadsheets)* or **JSON** *(for scripts)* via **⬇️ Download template** — or directly select any existing **`.env`**, **CSV**, **JSON**, or **encrypted Infra Vault export (`.ivexport`)**.
2. **Placement & Conflict Policy:** Choose whether to route rows *Where each row says* or *All into the selected Vault location*, and choose conflict behavior (**`SKIP`** vs **`UPDATE`** — updates keep prior values in `SecretVersion` history).
3. **Dry-Run Preview (`/api/v1/transfers/import/preview`):** Inspect every row before anything mutates:
   - Statuses: **✨ New**, **✏️ Update**, **⏭️ Exists, skipped**, **☑️ Already the same**, or **⛔ To correct**.
   - Explicit approval checkboxes appear for creating new projects/environments or modifying **`🔒 Protected`** environments.
   - **Share Visibility Notice:** Shows how many existing share recipients will immediately be able to read newly imported credentials.
   - **Yellow Warnings:** Highlights runtime variables, `${KEY}` reference dependencies, and colliding variable names.
4. **Fresh Sign-In Check & Atomic Commit:** Confirms password/2FA if > 10 minutes since last verification (`REAUTH_REQUIRED`), then runs inside one atomic transaction (**all rows succeed or none**).

### Limits & Spreadsheet Warnings
- **Hard Limits:** Up to **5,000 credentials**, **7 MB** import file, **50 new projects** per file, **12 new environments** per project, **32 MB** cumulative modified secret payload, **110,000** flattened variables per import, and 1 concurrent transfer per user (`429 TRANSFER_BUSY`).
- **Excel Formatting Warning:** Spreadsheets convert leading-zero strings like `0012` to `12` and truncate >15-digit numbers. Format columns as **Text** before editing and export as **CSV UTF-8** (`.xlsx` workbooks are not accepted directly).
- **Clean Up:** Permanently shred/delete plaintext `.csv`, `.json`, and `.env` import files after importing.
- ❄️ **Incident Freeze Guard:** Both imports and exports stop automatically during **`VAULT_READ_ONLY_MODE`** (HTTP `423`).

---

## 📤 2. Exporting Credentials (`/vault` & `/projects` → `📤 Export`)

### Export Access Matrix

| Actor / Role | Allowed to Export? | Notes |
| :--- | :---: | :--- |
| **`OWNER` & `ADMIN`** (Org) | ✅ | All projects |
| **Project `ADMIN`** | ✅ | Only projects they administer |
| **Custom Role (`export_secrets` + `read_secrets`)** | ✅ | Only accessible projects & matching Environment Roles |
| **`EDITOR`, `VIEWER`, `AUDITOR`** | ❌ | Must be granted `export_secrets` |
| **Micro-Share Recipients, JIT Temporary Access, Machine Passports** | ❌ | Permanently blocked (`EXPORT_TEMPORARY_ACCESS` / `MACHINE_NOT_ALLOWED`) so downloaded files cannot outlive temporary access |

### Encryption Formats & `CREDENTIAL_EXPORT_MODE`

| Format | Compatibility | Security Safeguards |
| :--- | :--- | :--- |
| **🔒 Encrypted (`.ivexport`, Default)** | Re-import into Infra Vault | Protected with user-supplied passphrase (`12–256` chars, `scrypt` + **AES-256-GCM**). Passphrase is never stored — losing it makes the file unrecoverable. |
| **📄 JSON / 📊 CSV / 🧩 `.env`** | Scripts, spreadsheets, apps | Available **only** when a Platform Admin sets `CREDENTIAL_EXPORT_MODE=ALLOW_PLAINTEXT`. Requires a typed audit **Reason** (`5–240` chars). Values starting with `=`, `+`, `-`, `@` are neutralized against spreadsheet formula injection on CSV export and restored cleanly on re-import. |

*(Note: For `GENERIC` credentials storing structured form fields, `Encrypted` and `JSON` preserve exact structured fields, whereas `CSV` flattens fields cleanly; `.env` export targets a single environment of one project and resolves `${KEY}` references automatically.)*

- **Pre-Download Audit Guarantee:** Up to **5,000 credentials / 5 MB** per export. Infra Vault writes `CREDENTIAL_EXPORT` and individual `ACCESS_VALUE` audit entries (sharing one `transferId`) **before** streaming the file; if logging fails, no file leaves the server.
- **Not a Backup:** Credential exports do not include users, roles, shares, historical versions, or audit chains — use `scripts/backup.sh` or encrypted `.ivbackup.json` for backups.
