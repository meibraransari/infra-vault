---
layout: default
title: 6-Tier Micro-Sharing & Burn Links
section: Core Vault & Sharing
description: Share secrets across Tenant, Project, Environment, Folder, Sub-Folder, or Single Credential boundaries with expiry, inline WRITE editing, and Burn-After-Reading PIN links.
---

# 🔗 6-Tier Time-Bound Micro-Sharing & Burn-After-Reading Links

Instead of adding temporary contractors, auditors, or cross-team engineers into permanent Organization or Project roles, Infra Vault provides **strictly scoped, expiring `READ` or `WRITE` micro-sharing**.

---

## 🎯 1. All 6 Micro-Sharing Levels (`/shares`, `/vault`, `/projects`)

Shares grant access **strictly** to the chosen tier without elevating organization or project membership:

| Tier | Scope Key | Example Access Granted | Strictly Excluded |
| :---: | :--- | :--- | :--- |
| **1** | **🏢 Tenant (Org)** | All projects, environments, and folders inside *Organization A* | Other organizations |
| **2** | **📁 Project** | All environments & folders inside *Payment Gateway Core* | Other projects in the org |
| **3** | **🌿 Environment** | All folders & secrets inside *Staging* only | *Production*, *Development*, *Quality* |
| **4** | **📂 Folder** | `server-9` and nested subfolders (`server-9/*`) | Root secrets and `server-10` |
| **5** | **🗂️ Sub-Folder** | Strictly `server-9/db` and its children | Sibling `server-9/cache` and parent `server-9` |
| **6** | **🔑 Single Credential** | Exactly `DB_READONLY` inside `server-9/db` | Every other credential in the same folder |

> 🛡️ **Prefix Isolation:** Folder matching escapes `_` and `%` wildcards via `utils/folder-path.ts`, so sharing `web_app` never leaks `web-app`.

---

## 🔍 2. Searchable Recipients & Live Access Preview

- **Searchable Recipient Dropdown (`RecipientSelect`):** Every share dialog (`/vault`, `/projects`, `/shares`) uses an instant keyword dropdown filtering by email, display name, job title, or org role, grouping **🏢 Active Organization Members** above **🌐 Other Platform Users (Micro-Share)** while respecting privacy (`outside` platform users only resolve on exact email match) and auditing `SHARE_RECIPIENTS_QUERY`.
- **Cross-Org Confirmation (`409 EXISTING_ACCOUNT`):** Sharing with an account registered outside your organization prompts explicit confirmation before granting access.
- **Live Effective Access Preview:** Inside `+ Grant Share`, preview every covered project/folder/credential before saving, bounded by `MAX_INTERNAL_SHARE_DAYS`.
- **Inline `WRITE` Editing:** Recipients granted `WRITE` permission can edit secret values or JSON payloads directly inside **Shared With Me (`/shares`)**, creating a new active `SecretVersion` and mirrored audit entry in **both** the owning org and recipient's org!

### 👥 Who Manages Shares (`findShareReach`)
- **Organization Admins (`share_secrets`):** Manage every share across the organization (credential, folder, project, environment, and whole-tenant shares).
- **Project `ADMIN`s:** View, extend, change, and revoke all shares and external burn links belonging to **their own projects** (shares of other projects or the whole organization remain hidden, returning `404`).
- **Self-Tampering Block:** Nobody can extend or edit permissions on a share **granted to themselves**; they can only view/use or voluntarily revoke it.

---

## 🔥 3. Burn-After-Reading External Links (`/shares?tab=external`, `/share/[token]`)

Share a single credential once with external partners, vendors, or on-call responders **without creating an account**:

1. Ensure **`ALLOW_EXTERNAL_SHARE_LINKS`** is enabled under **Settings** (disabled by default for zero-trust safety).
2. Configure **Expiry Time**, **Max Views** (`1` = Burn after read, capped by `MAX_EXTERNAL_SHARE_VIEWS`), and optional/mandatory **PIN Protection** (`REQUIRE_EXTERNAL_SHARE_PIN`, bcrypt-hashed; **5 failed PINs permanently lock the link**).
3. On the recipient page (`/share/<token>`):
   - Live `5s` polling & tab-focus checks reflect real-time remaining **Pending Views (`X of Y`)** and immediately block exhausted or revoked links (`EXTERNAL_LINK_BLOCKED`).
   - Includes **Reveal / Mask**, 30-second auto-clear copy buttons, a mandatory **`I confirm I have copied and saved this credential securely`** checkbox, and **✅ Done & Close Credential View** (`EXTERNAL_LINK_ACKNOWLEDGED` audit log + Thank You confirmation screen).
