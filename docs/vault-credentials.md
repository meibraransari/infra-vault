---
layout: default
title: Credentials, Versioning & Recycle Bin
section: Core Vault & Sharing
description: Complete reference to all 35 typed infrastructure credentials, AES-256-GCM envelope encryption, sequential versioning, Ed25519 SSH keygen, env diffing, and Recycle Bin recovery.
---

# 🔑 Vault Explorer: 35 Typed Credentials, Versioning & Recycle Bin

**Vault Explorer (`/vault`)** provides a guided **① Select Environment → ② Select or Create Folder → ③ Add or Manage Credentials** workflow.

---

## 🗂️ 1. All 35 Typed Credential Templates

Instead of stuffing every secret into flat plain strings, choose structured schemas across **5 categories**:

| Category | Count | Supported Credential Templates |
| :--- | :---: | :--- |
| **☁️ Cloud** | 6 | AWS IAM, Google Cloud (GCP), Microsoft Azure, Cloudflare DNS/Workers, DigitalOcean, HashiCorp Vault / KMS |
| **🗄️ Database & Storage** | 10 | PostgreSQL, MySQL / MariaDB, MongoDB, Redis, SQL Server, Oracle DB, Elasticsearch / OpenSearch, Apache Kafka, RabbitMQ, MinIO / S3 |
| **⚙️ DevOps & Infra** | 9 | Grafana, Kubernetes Cluster / Kubeconfig, Container Registry, TLS / SSL Cert, GitHub PAT / App, GitLab Token / Runner, Terraform Cloud / State, Jenkins / CI, Generic Infra Secret |
| **🔑 Access & Network** | 4 | SSH / Server Keypair *(includes RAM-only Ed25519 generator)*, Login / Password, VPN / WireGuard Tunnel, Network Device / SNMPv3 |
| **🧩 Application** | 6 | Environment Variable *(multi-row `KEY=VALUE` batch editor + inline `.env` tools)*, API Key / Token, SMTP Mail Relay, Slack / Webhook, OAuth 2.0 / OIDC, Software License |

### Built-In Vault Security Utilities
- **🗝️ Server-Side Ed25519 SSH Keypair Generator:** Generates 256-bit Ed25519 keypairs strictly in API RAM without temporary files.
- **🎲 CSPRNG Password Generator & Auto-Clearing Clipboard:** Generates cryptographically random passwords and automatically wipes clipboard contents after `CLIPBOARD_CLEAR_SECONDS`.
- **🔗 Dynamic `${KEY}` Secret Reference Resolution:** Append `?resolve=true` (or use `scripts/iv-run.sh`) to interpolate values referencing sibling credentials (`DATABASE_URL=postgres://...@${DB_HOST}`). Referenced credentials are recorded individually in the Audit Log.
- **⏳ Rotation Cadence Warnings (`rotationDays`):** Tracks credential age (`v1 Active`) and surfaces overdue rotation alerts on the Dashboard and Security Digest.
- **⚖️ Compare Envs (`Diff Matrix`):** Side-by-side comparison of credential presence and values across environments (e.g. `Staging` vs `Production`) with one-click promotion.
- **📊 Non-Secret Inventory CSV Export:** Exports metadata-only inventory tables (names, types, folders, owners, rotation ages — **zero secret values**) audited as `VAULT_INVENTORY_EXPORT`.

---

## 🔄 2. Sequential Versioning & One-Click Reactivate

Every credential update encrypts a new immutable snapshot **`v1 → v2 → v3`** with an optional **Change Note** and automatically promotes the newest version:

1. Click **History** (or the `vN Active` badge) on any credential.
2. Inspect decrypted historical versions in RAM side-by-side (or compare fields).
3. Click **Reactivate** on any previous version (`VERSION_ACTIVATE` audit event) to roll back cleanly without losing newer audit history.

---

## ♻️ 3. Unified Sidebar Recycle Bin (`/recycle-bin`)

Deleted items never vanish immediately without an admin recovery window — open **🗑️ Recycle Bin** directly from the left sidebar (with live badge counts) to inspect, restore, or permanently purge:

- **🔐 Credentials** (with encrypted version history & folder path preserved)
- **📁 Projects** *(hiding active secrets/shares cleanly until restored)*
- **🌿 Environments**
- **📂 Folders / Sub-Folders** *(preventing name conflicts cleanly on restore)*
- **👤 Deleted Organization Members** *(restores org role, custom role, per-user micro-permissions & active project bindings while keeping revoked micro-shares revoked)*
- **🎭 Custom RBAC Roles**
- **🔔 Alert Channels / Webhooks**

### Recycle Bin Controls & Safeguards
- Toggle **Card View** & **Row View**, filter by category or project, or open **👁️ Snapshot Inspector** to audit metadata safely.
- **Multi-Select Batch Actions:** Batch **♻️ Restore** (`RECYCLE_BIN_BULK_RESTORE`) or **🗑️ Purge Permanently** (`RECYCLE_BIN_BULK_PURGE`).
- **Owner/Admin Empty Recycle Bin:** Protected by an irreversible **`EMPTY RECYCLE BIN`** typed confirmation safeguard (`RECYCLE_BIN_EMPTY`).
- **Automated Expiration Cleanup:** Background worker enforces **`TRASH_RETENTION_DAYS`** (default `30` days), automatically purging expired trash entries (`SECRET_TRASH_AUTO_PURGE`) and orphan user records.
- **Zero-Leak RBAC:** Micro-share recipients and unauthorized `USER` roles never see or restore organization Recycle Bin records.
