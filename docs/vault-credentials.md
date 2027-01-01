---
layout: default
title: Credentials, Versioning & Recycle Bin
section: Core Vault & Sharing
description: Deep dive into all 35 typed credentials, AES-256-GCM envelope encryption, sequential versioning, Ed25519 SSH keygen, env diffing, and unified Recycle Bin recovery.
---

# 🔑 Vault Explorer: 35 Typed Credentials, Versioning & Recycle Bin

**Vault Explorer (`/vault`)** guides teams through a predictable **① Select Environment → ② Select or Create Folder → ③ Add or Manage Credentials** flow, pairing zero-trust RAM encryption with structured DevOps templates.

---

## 🛡️ 1. How Secrets Are Encrypted (Envelope KMS)

Plaintext values never touch PostgreSQL or application logs:

```text
User / CLI Secret Plaintext + Structured Fields
   │
   ▼  (In API RAM only)
Generate fresh 256-bit Data Encryption Key (DEK)
   ├── Encrypt secret payload with DEK using AES-256-GCM (+ random 96-bit IV + AAD binding)
   └── Wrap (encrypt) DEK with ENCRYPTION_MASTER_KEY (KEK) using AES-256-GCM
   │
   ▼  (Persisted in PostgreSQL)
SecretVersion stores: encryptedPayload + wrappedDek + iv + authTag + keyVersion
```

- When `REQUIRE_BOUND_CIPHERTEXT=true` is enabled, Additional Authenticated Data (AAD) cryptographically binds every ciphertext to its exact `secretId` and `version`, defeating database row-swap attacks.

---

## 🗂️ 2. All 35 Typed Credential Templates

Instead of stuffing multi-field credentials into unstructured strings, choose from **35 strongly typed schemas across 5 categories**:

| Category | Count | Credential Types | Key Structured Fields Captured |
| :--- | :---: | :--- | :--- |
| **☁️ Cloud** | 6 | `AWS_IAM`, `GCP`, `AZURE`, `CLOUDFLARE`, `DIGITALOCEAN`, `VAULT_KMS` | Access Key / Secret Key, Role ARN, Account / Project / Tenant ID, Zone ID, Token, Vault Namespace |
| **🗄️ Database & Storage** | 10 | `POSTGRES`, `MYSQL`, `MONGODB`, `REDIS`, `MSSQL`, `ORACLE`, `ELASTICSEARCH`, `KAFKA`, `RABBITMQ`, `MINIO_S3` | Host, Port, Database / Bucket, Username, Password, SSL Mode, Replica Set / Brokers, Region |
| **⚙️ DevOps & Infra** | 9 | `GRAFANA`, `KUBERNETES`, `DOCKER_REGISTRY`, `TLS_CERT`, `GITHUB`, `GITLAB`, `TERRAFORM`, `JENKINS`, `GENERIC` | Endpoint / Cluster URL, Kubeconfig / PEM Chain & Private Key, Personal Access Token, Organization / Workspace |
| **🔑 Access & Network** | 4 | `SSH_KEY`, `LOGIN`, `VPN`, `NETWORK_DEVICE` | Host/Port, Username, Password, Private/Public Keypair *(Ed25519 keygen)*, Passphrase, Enable Secret / SNMPv3 |
| **🧩 Application** | 6 | `ENV_VAR`, `API_KEY`, `SMTP`, `WEBHOOK`, `OAUTH`, `LICENSE` | Multi-row `KEY=VALUE` `.env` editor, Client ID & Secret, Header Name, SMTP Host/Port, Webhook Signing Secret, License Key |

### 🧩 Fields and the Value for Programs
Programs that ask for the *value* of a credential with several fields get its main field (password, secret key, API key, token, private key or URI), or all fields as JSON if there is none. A credential can also have a **Value for programs** of its own next to the fields, such as a complete connection address from an imported file. The edit form shows it as a separate field.

| What You Change | What Happens to the Rest |
| :--- | :--- |
| **Rotate** with a new value | Goes into the main field. Host, user name, notes and all other fields stay |
| One field in the form | All other fields stay. A value that only repeats this field follows it |
| The value for programs | The fields stay, so change them together with it |

### 🖥️ Connection Commands
**Reveal** shows a ready-made `psql`, `mysql`, `redis-cli` or `ssh` command. All values are quoted, so that a password or host name with special characters cannot start another command in your terminal. If a value cannot be quoted safely, the command asks for the password instead, or is left out.

### Built-In Security & Productivity Utilities
- **🗝️ Server-Side Ed25519 SSH Keypair Generator:** Generates 256-bit Ed25519 public/private keys directly inside API RAM without spawning temporary disk files.
- **🎲 CSPRNG Password Generator & Auto-Clearing Clipboard:** Creates high-entropy passwords client-side and empties the clipboard after `CLIPBOARD_CLEAR_SECONDS` (default `30s`), wherever a secret was copied: vault, shared credentials, burn links, passport tokens, SCIM tokens and signing secrets, also after leaving the page.
- **🔗 Dynamic `${KEY}` Secret Reference Resolution:** Reference sibling keys safely (e.g. `DATABASE_URL=postgresql://admin:${DB_PASS}@${DB_HOST}:5432/prod`). Passing `?resolve=true` (or running `iv-run.sh`) resolves references in RAM and writes an `ACCESS_VALUE` audit log entry for **each referenced secret**.
- **⏳ Rotation Cadence Tracking (`rotationDays`):** Set expected rotation windows per secret; overdue credentials automatically appear on the **Executive Dashboard**, **Vault Dashboard**, and **Security Digest** alerts.
- **⚖️ Compare Envs (`Diff Matrix`):** Inspect side-by-side diffs across any two environments (e.g. `Staging` vs `Production`) to spot missing keys or drifted values, and promote secrets cleanly with one click.
- **☑️ Bulk Multi-Select Actions:** Select multiple credentials across a page or folder to **Move Folder**, **Export** (encrypted or controlled plaintext), or **Move to Trash** in a single audited action.
- **📊 Metadata-Only Inventory CSV (`📊 Export Inventory CSV`):** Downloads credential names, types, folder paths, owners, version numbers, and rotation status with **zero plaintext secrets**, audited as `VAULT_INVENTORY_EXPORT`.
- **❄️ Incident Freeze Awareness:** When `VAULT_READ_ONLY_MODE` is enabled under Settings, a top red banner warns operators across Vault Explorer while all write/rotate/import/export/share mutations return `423 Locked`.

---

## 🔄 3. Sequential Versioning & Instant Rollback

Every edit encrypts a brand-new immutable **`SecretVersion`** (`v1 → v2 → v3`) alongside an optional **Change Note** and automatically promotes it as active:

1. Click **`History`** (or the **`vN Active`** badge) on any credential row.
2. Inspect decrypted snapshots (`v1`, `v2`, ...) directly inside RAM to verify what changed, when, and by whom.
3. Click **`Reactivate`** on any historical snapshot to immediately restore it as the active secret (`VERSION_ACTIVATE` audit event). Historical versions are never overwritten.

---

## ♻️ 4. Unified Sidebar Recycle Bin (`/recycle-bin`)

Whenever a protected item is deleted, Infra Vault **soft-deletes** it cleanly into the unified **🗑️ Recycle Bin** in the left sidebar (with live badge counts) instead of permanently destroying history immediately.

### Supported Resource Categories (7 Types)

| Item Kind | What Is Preserved Until Purge | Restore Behavior |
| :--- | :--- | :--- |
| **🔐 Credentials** | Encrypted version chain (`v1..vN`), metadata & notes | Restores back to original project/environment/folder (appends `_restored_...` cleanly on bulk name collision). |
| **📁 Projects** | All child environments, folders, secrets, versions & shares *(completely hidden from active lists & micro-shares while in trash)* | Reactivates the entire project hierarchy intact. |
| **🌿 Environments** | Environment slug, icon, lock setting & child structure | Restores environment slot (or flags conflict if slug was recreated). |
| **📂 Folders / Sub-Folders** | Folder metadata (`serverHost`, `serviceType`, `notes`) & hierarchy path | Restores folder cleanly into parent environment without clobbering existing credentials. |
| **👤 Deleted Org Members** | Original org role, custom role link, per-user micro-permissions & active project bindings *(keeps revoked micro-shares revoked)* | Restores membership without forcing user re-creation; permanently purging an account with zero remaining org memberships deletes the orphan user cleanly. |
| **🎭 Custom RBAC Roles** | Role name, color, base tier & permission array | Restores custom role cleanly into `Access & Roles → Role Manager`. |
| **🔔 Alert Channels** | Provider type, event subscriptions & webhook endpoint *(requires `manage_webhooks`)* | Restores channel ready for dispatch/testing. |

### Safeguards & Retention Cleanup
- **👁️ Snapshot Inspector Modal:** Inspect deleted item metadata safely before deciding to restore or purge.
- **☑️ Batch Operations:** Multi-select up to 5,000 credentials (and up to 100 structural resources) for **♻️ Bulk Restore** (`RECYCLE_BIN_BULK_RESTORE`) or **🗑️ Bulk Purge** (`RECYCLE_BIN_BULK_PURGE`).
- **💥 Empty Recycle Bin:** Owner/Admin wipe requires typing **`EMPTY RECYCLE BIN`** (`RECYCLE_BIN_EMPTY`).
- **🕒 Automatic Purge Scheduler:** Background job honors **`TRASH_RETENTION_DAYS`** (default `30` days), emitting `SECRET_TRASH_AUTO_PURGE` logs as expired items are permanently erased.
- **🛡️ Strict RBAC Enforcement:** Unauthorized `USER` roles and external micro-share recipients never see or access organization Recycle Bin items (`403` blocked).
