---
layout: default
title: 6-Tier Micro-Sharing & Burn Links
section: Core Vault & Sharing
description: Share secrets at Tenant, Project, Environment, Folder, Sub-Folder, or Single Credential level with searchable recipients, Project Admin governance, inline WRITE editing, and Burn-After-Reading PIN drops.
---

# 🔗 6-Tier Time-Bound Micro-Sharing & Burn-After-Reading Links

Instead of adding temporary contractors, auditors, or external teams into permanent Organization or Project roles, Infra Vault provides **time-bound, strictly scoped micro-sharing** across six granular boundaries — plus expiring **Burn-After-Reading** external drops.

---

## 🎯 1. The 6 Micro-Sharing Levels Explained (`/shares`, `/vault`, `/projects`)

Grants **never** elevate permanent Organization membership or reveal sibling resources outside the selected boundary:

| Tier | Scope Level | Exact Scope Granted | What Remains Strictly Hidden | Typical Use Case |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **🏢 Tenant (Organization)** | All projects, environments, folders & secrets inside *Org A* | All other organizations | External compliance auditor reviewing one subsidiary for 7 days |
| **2** | **📁 Project** | All environments, folders & secrets inside *Payment Gateway Core* | All other projects in *Org A* | Temporary senior consultant onboarding onto one microservice project |
| **3** | **🌿 Environment** | All folders & secrets inside *Staging* only | *Development*, *Quality* & *Production* | QA contractor testing staging integrations for 48 hours |
| **4** | **📂 Folder** | `server-9` and every nested sub-folder inside it (`server-9/*`) | Root secrets and `server-10/*` | Linux sysadmin troubleshooting host cluster `server-9` |
| **5** | **🗂️ Sub-Folder** | Strictly `server-9/db` and its children (`server-9/db/*`) | Sibling `server-9/cache` and parent `server-9` root keys | DBA inspecting database credentials without touching app API keys |
| **6** | **🔑 Single Credential** | One exact secret (e.g. `PG_REPLICA_RO` inside `server-9/db`) | Every other credential even in the same folder | Sharing a single API key with a partner engineer for 24 hours |

> 🛡️ **Prefix Wildcard Protection:** Folder boundaries use escaped prefix checks (`utils/folder-path.ts`), guaranteeing a share on `web_app` never matches `web-app/db` (where `_` in SQL `LIKE` could otherwise act as a single-character wildcard). Empty folder wildcards are likewise rejected.

---

## 🔍 2. Searchable Recipients, Preview & Inline `WRITE` Editing

### Smart Recipient Picker (`RecipientSelect` & `/shares/recipients`)
Every share dialog across **Vault Explorer** (Credential & Folder shares), **Manage Orgs** (Tenant & Project shares), and **Shared With Me** (`+ Grant Share`) uses an interactive keyword-searchable dropdown filtering by **email, display name, job title, department, or role**:
- Groups **🏢 Active Organization Members** above **🌐 Other Platform Users (Micro-Share)**.
- **Zero User Enumeration:** Platform accounts outside your organization only resolve when searched by **exact email match** (`SHARE_RECIPIENTS_QUERY` audit logged).
- **Cross-Org Confirmation (`409 EXISTING_ACCOUNT`):** Granting access to an account outside your active org triggers an explicit confirmation prompt before completing.

### Governance Features Inside `+ Grant Share` & `/shares`
- **👁️ Live Effective Access Preview:** Preview exact covered projects, environments, folders, and secrets **before** granting the share, bounded automatically by `MAX_INTERNAL_SHARE_DAYS`.
- **🔄 Cascading Environment & Folder Consistency:** Renaming an environment or moving a folder automatically updates all Folder and Scope shares; soft-deleted projects disappear cleanly from both Granted and Received share views until restored.
- **✏️ Inline `WRITE` Editing:** Recipients holding `WRITE` permission can update plaintext or structured JSON credentials directly from **Shared With Me (`/shares`)**, creating an active `SecretVersion` and recording mirrored `ACCESS_VALUE` / `UPDATE` audit rows in **both** the owning organization and the accessor's active organization.
- **🔗 Vault Explorer Share Badges:** Credentials covered by active internal shares show a `🔗` badge directly inside Vault Explorer so owners know at a glance what is shared.

### 👥 Who Manages Shares (`findShareReach`)
- **Organization Admins (`share_secrets`):** List, filter, extend, edit (`READ` ↔ `WRITE`), and revoke **every** share across the organization (`TENANT`, `PROJECT`, `ENVIRONMENT`, `FOLDER`, `SUBFOLDER`, `CREDENTIAL`).
- **Project `ADMIN`s:** Manage **all** shares and external burn links scoped to **their own projects** (shares belonging to other projects or whole-tenant shares remain strictly hidden and return `404` to block probing).
- **Self-Tamper Guard:** Recipients can inspect or voluntarily revoke shares granted to themselves, **never** extend their own expiry or upgrade `READ` to `WRITE` (`RBAC_DENIED` audited).
- **Instant Offboarding Wipe:** Removing an org member automatically revokes all active shares held by that user (`OFFBOARD_SHARES_REVOKED`).

---

## 🔥 3. Burn-After-Reading External Links (`/shares?tab=external`, `/share/[token]`)

Deliver a single credential one time to an external partner, vendor, or responder **who has no Infra Vault account**:

### Creating & Managing Burn Links (Sender Side)
1. Ensure **`ALLOW_EXTERNAL_SHARE_LINKS`** is enabled under **Settings → Security & Auth** *(disabled by default for zero-trust safety)*.
2. From **Vault Explorer → Share → External Burn Link**, configure:
   - **Expiration Window** (capped by `MAX_EXTERNAL_SHARE_HOURS`)
   - **Max Views (`1` = Burn After Reading)** (capped by `MAX_EXTERNAL_SHARE_VIEWS`)
   - **Optional / Required PIN Code** (`REQUIRE_EXTERNAL_SHARE_PIN` — stored bcrypt-hashed; **5 wrong PIN attempts permanently burn the link**)
3. Track, filter, and revoke any active link inside **Shared With Me → External Burn Links (`/shares?tab=external`)**.

### Recipient Viewing & Receipt Flow (`/share/[token]`)
1. Recipient opens the secret URL (with `Cache-Control: no-store` and real-time `5s` + window-focus status polling).
2. If a PIN is configured, entering the PIN unlocks and consumes 1 view atomically; exhausted or revoked links display a burned screen and log any replay probe as `EXTERNAL_LINK_BLOCKED`.
3. Inside the credential view, the recipient gets:
   - **Reveal / Mask** secret toggle and **30-second auto-clear Copy** buttons.
   - Mandatory **`I confirm I have copied and saved this credential securely`** acknowledgment checkbox.
   - **✅ Done & Close Credential View** *(plus top-right close button)* which records `EXTERNAL_LINK_ACKNOWLEDGED` and transitions cleanly to a **Thank You** confirmation screen showing exact real-time remaining **Pending Views (`X of Y`)** (or `0` when burned).
