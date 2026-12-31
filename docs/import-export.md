---
layout: default
title: Import & Export Credentials
section: Core Vault & Sharing
description: Step-by-step guide to downloading templates, dry-run diff previewing, atomic 5,000-row CSV/JSON/.env imports, and passphrase-encrypted scrypt exports.
---

# 📥📤 Import & Export Credentials by File

Infra Vault supports rapid onboarding and portable encrypted migration for up to **5,000 credentials per file**.

---

## 📥 1. Importing Credentials (`/vault` → `📥 Import`)

### Step-by-Step Workflow
1. **Download a Template (Optional):** Pick any of the **35 credential types** in **📥 Import** to download a pre-formatted **CSV** *(with Excel headers & hints)* or **JSON** template — or directly upload an existing **`.env`**, **CSV**, **JSON**, or **encrypted Infra Vault export (`.ivenc`)** file!
2. **Dry-Run Verification Preview (`/api/v1/transfers/import/preview`):** Before changing a single record, Infra Vault parses and inspects every row:
   - Shows exact status per row: **`NEW`**, **`UPDATE`**, **`UNCHANGED`**, **`SKIPPED`**, or **`ERROR`** (with clear reason).
   - Flags new Projects or Environments that will be auto-created and requires explicit approval checkboxes when writing into **`🔒 Protected`** environments (e.g. `production`).
   - Displays a **Visibility Warning** if target scopes already have active shares (showing how many external recipients will be able to read the imported credentials).
   - Highlights `${KEY}` variable references and naming collisions.
3. **Fresh Re-Authentication & Atomic Commit:** Re-confirm your password/2FA if your last verification is > 10 minutes old (`REAUTH_REQUIRED`). The import runs inside a single database transaction — **every row succeeds or none do**. Updates preserve prior secret values in `SecretVersion` history.

> ❄️ **Incident Freeze Guard:** Both imports and exports are automatically blocked during **`VAULT_READ_ONLY_MODE`** (HTTP `423`).

---

## 📤 2. Exporting Credentials (`/vault` & `/projects` → `📤 Export`)

Export exactly the scope you select:
- **Checked Credentials** (from Vault Explorer multi-select, up to 5,000 items)
- **A Folder** (with or without sub-folders)
- **An Environment**, **a Single Project**, or **All Exportable Projects in the Organization**

### Encryption & Output Modes (`CREDENTIAL_EXPORT_MODE`)
Controlled strictly by Platform Administrators under **Settings → Security & Auth**:

| Setting Value | Allowed Formats | Security Safeguards |
| :--- | :--- | :--- |
| **`encrypted_only`** *(Default)* | **Passphrase-Encrypted `.ivenc` (`scrypt` + AES-256-GCM)** | Strong passphrase entered by exporter; never stored on server. Tampering or wrong passphrase fails GCM tag check. |
| **`allow_plaintext`** | Encrypted `.ivenc` **plus** readable **CSV**, **JSON**, or **`.env`** | Readable exports require a typed **Export Reason** logged in the audit trail. Spreadsheets values starting with `=`, `+`, `-`, `@` are neutralized against CSV formula injection on export and restored cleanly on re-import. |
| **`disabled`** | None | All credential file exports are disabled across the platform (`CREDENTIAL_EXPORT_DENIED`). |

---

## 🛡️ 3. Strict Export RBAC & Pre-Download Auditing

- Exporting requires **Project `ADMIN`** OR explicit **`export_secrets` + `read_secrets`** permissions (plus matching **Environment Role** access).
- **Recipients of Micro-Shares, JIT Temporary Access users, and Machine Passports (`bv_...`) can NEVER export credentials to files**, preventing time-bound secrets from leaking into permanent offline files.
- **Pre-Download Audit Guarantee:** Infra Vault records `CREDENTIAL_EXPORT` and individual `ACCESS_VALUE` audit entries (sharing one `transferId`) **before** streaming the file to your browser. If the audit log fails to commit, no file is transmitted.
- **Clean Up Plaintext Files:** Always shred/delete unencrypted CSV, JSON, and `.env` import/export files after use!
