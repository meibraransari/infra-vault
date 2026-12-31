---
layout: default
title: Organizations, Projects & Folders
section: Core Vault & Sharing
description: Master Infra Vault's 5-layer tree (Organization -> Project -> Environment -> Nested Folders -> Credentials), A-to-Z sorting, protection locks, and Folder Best Practices.
---

# 🏢 Organizations, Projects, Environments & Nested Folders

Infra Vault organizes infrastructure secrets into a clean **5-layer hierarchical tree** so teams, servers, databases, and cloud accounts never mix:

```text
Organization (Tenant)
 └── Project (e.g. Payment Gateway Core)
      └── Environment (Development / Quality / Staging / Production / Custom)
           └── Nested Folder / Sub-Folder (e.g. database/postgres, servers/bastion)
                └── Typed Credential (v1 → vN)
```

All organization and project lists across the **TopBar**, **Org & Project Workspace**, **Manage Orgs**, **Access & Roles**, **Shares**, and **Dashboard Analytics** are sorted automatically in ascending **`A → Z`** natural alphabetical order.

---

## 🧭 1. Switching Workspaces (`TopBar`, `Org & Project` & `Ctrl+K`)

1. **TopBar Switcher:** Dynamically expands/shrinks cleanly to show full organization and project names at a glance from any protected page.
2. **Org & Project Workspace (`/workspace`):** Guided **① Select Organization → ② Select Project → ③ Open Vault** strip plus a searchable multi-org directory with both **Card View** and **Row View**.
3. **Command Palette (`Ctrl+K` / `Cmd+K`):** Jump instantly between organizations, projects, credentials, and pages permitted by your effective role.

---

## 🏛️ 2. Managing Organizations & Projects (`/projects`)

Authorized operators (`manage_tenant` / `manage_projects`) can:
- Create unlimited **Organizations** (e.g. *Acme FinTech*, *Client Alpha*, *Internal Platform*) with custom emoji or uploaded raster icons (`OrgAvatar`), and transfer/delete organizations safely.
- Create unlimited **Projects** with rich operational metadata (`ownerTeam`, `stack`, `region`, `criticality`, `repoUrl`), inline sharing (`🔗 Share Org` / `🔗 Share Project`), or deletion into the Recycle Bin.

---

## 🌿 3. Environments & Production Protection Locks (`/vault`)

Every project automatically includes four standard lifecycle environments plus support for unlimited custom environments (`+ Add Env`):

| Environment | Default Slug | Lock Guard | Recommended Purpose |
| :--- | :--- | :--- | :--- |
| **Development** | `development` | Unlocked | Local sandbox & test credentials only |
| **Quality (QA)** | `quality` | Unlocked | Automated CI/E2E suites & synthetic test credentials |
| **Staging** | `staging` | Review Recommended | Pre-production parity checks (`Compare Envs` against Production) |
| **Production** | `production` | **`🔒 Protected Lock ON`** | Live customer secrets requiring confirmation guardrails |

- Customize environment icons/emojis, colors, protection lock status, rename slugs cleanly (cascading across secrets, folders, and folder/scope shares), or soft-delete empty/non-critical environments.

---

## 📂 4. Nested Folders & Best Practices Blueprint (`/vault`)

Create Linux/Windows-style nested paths (`api`, `database/postgres`, `database/redis`, `cloud/aws`, `kubernetes/ingress`, `servers/server-9`) displayed in a unified resizable vector tree (`<VaultFolderIcon />` + vertical hierarchy guide rails):

- Attach infrastructure context to any folder: **`serverHost`**, **`serviceType`**, **`ownerTeam`**, and **`notes`**.
- **Rename or Move Folders:** Updates all child folders, credentials, and active folder/subfolder shares consistently (preventing partial wildcard bugs with `_` in folder names).
- **📘 Environments & Folder Hierarchy Best Practices Button:** Inside **Vault Explorer**, click **📘 Folder Best Practices** to view the multi-service architecture blueprint and use **1-click folder templates** (`api`, `database/postgres`, `database/redis`, `cloud/aws`, `cloud/cloudflare`, `kubernetes/ingress`, `monitoring/observability`, `servers/bastion`, `ci-cd/pipelines`) to scaffold your environment instantly.
