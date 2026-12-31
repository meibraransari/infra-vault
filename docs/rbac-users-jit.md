---
layout: default
title: Users, Micro-RBAC, Env Roles & JIT
section: Access, Identity & Workloads
description: Complete guide to 16-permission Role Matrix, Custom Roles, Per-User Micro-Permission Overrides, Permission-Driven GUI, Environment Roles, JIT approvals, and Sessions.
---

# 🛡️ Users, Micro-RBAC, Environment Roles & JIT Elevation

**Access & Roles (`/access`)** gives administrators surgical control over **what every user sees in the UI** and **every endpoint they can call**.

---

## 👥 1. Organization Members & Searchable Provisioning (`/access?tab=org`)

- **Searchable `User Email *` Dropdown (`member-candidates`):** Select existing users from organizations you manage (`invite_users`, sorted `A → Z`) or type a new email to provision an account on the fly (enforcing `mustChangePassword=true` for temporary passwords).
- **One-Click Member Offboarding (`OFFBOARD_SHARES_REVOKED`):** Removing an org member (or resetting their password) immediately revokes all active Credential, Folder, and Scope shares held by them and terminates active sessions (`Soft-deleted` members can be restored via **Recycle Bin**, keeping revoked micro-shares revoked).

---

## 🎭 2. 16 Granular Permissions, Role Matrix & Custom Roles (`/access?tab=roles`)

Infra Vault models authorization across **16 fine-grained permissions** organized in 5 domains:

| Domain | Permissions |
| :--- | :--- |
| **Projects** | `access_all_projects`, `manage_projects` |
| **Vault** | `read_secrets`, `manage_secrets`, `rotate_secrets`, `export_secrets` *(requires `read_secrets`)*, `delete_secrets` |
| **Sharing** | `share_secrets` |
| **Audit** | `read_audit`, `verify_audit` |
| **Administration** | `manage_identities`, `invite_users`, `manage_roles`, `manage_webhooks`, `manage_tenant`, `manage_system_settings` *(Platform Admin only)* |

- **Role Permission & GUI Access Matrix:** Compare `OWNER`, `ADMIN`, `AUDITOR`, `USER`, and Custom Roles side-by-side. Click **View** on any role to inspect both permissions and unlocked pages/tabs.
- **Customize Built-In Roles (`builtin_role_override`) & Create Custom Roles (`custom_role`):** Rename, recolor, or tailor permissions per organization (or reset built-in overrides anytime).

---

## 🛡️ 3. Per-User Micro-Permission Overrides & Permission-Driven GUI

Need one developer to export backups or view audit logs **without** creating another custom role?

1. Under **Organization Members**, click **🛡️ Micro Perms** on any non-`OWNER` member.
2. Toggle individual **+ Grant** or **- Revoke** overrides across any permission (`PUT /api/v1/organizations/:tenantId/members/:userId/permissions`).
3. Inspect the **live GUI Visibility Preview** showing the exact Sidebar items and Access tabs unlocked for that specific user.
4. **Non-Escalation Guard:** Admins cannot grant permissions they lack or tamper with `OWNER` / higher-tier / self accounts (`403` / `400`).

### 🎯 Strict Permission-Driven UI (`RoutePermissionGuard`)
- Sidebar links, `Ctrl+K` Command Palette items, Dashboard action cards, Settings categories, and Access tabs appear **only** when the user holds the required effective permissions.
- Plain `USER` (`VIEWER`) accounts never see **Settings**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, or unauthorized **Recycle Bin** controls. Direct URL entry shows **Access Restricted** without firing unauthorized API calls, backed by server-side `403` enforcement.

---

## 📁🌿 4. Per-Project Roles & Environment Roles (`/access?tab=project`)

Pair a Project Role (`ADMIN`, `EDITOR`, `VIEWER`) with an **Environment Role** (`allowedEnvironments`):

- Search and pick any org member from the **Searchable `User Email *` Dropdown**.
- Leave **Environment Role** unset for **🌐 All Environments**, OR pick specific environments dynamically fetched from the project (e.g., give developers **`development`** only, and QA engineers **`quality`** only).
- Server-side guards enforce environment boundaries across Vault Summary, Folders, Secrets CRUD, ID decryption, Compare Envs Diff, Runtime Bundles, Transfers Import/Export, Shares, and Recycle Bin (`ENV_SCOPE_DENIED`). Restricted Project Admins cannot create new environments or grant outside access.

---

## 🙋 5. Just-In-Time (JIT) Temporary Elevation (`/access?tab=jit`)

Grant temporary elevated Project access without permanent privilege creep:
1. **Request:** Member picks Project, Requested Role, Duration (`1`–`MAX_JIT_DURATION_HOURS`), and Reason → generates a shareable **JIT Review URL**.
2. **Approve / Deny:** Admin reviews and approves (optionally enforcing dual control with `ALLOW_SELF_JIT_APPROVAL=false` so admins cannot approve their own requests).
3. **Auto-Expiry:** Every API call validates `ProjectMember.jit_expires_at` live and downgrades expired grants (`JIT_EXPIRE` audit log). Temporary access never includes credential file exports.

---

## 🖥️ 6. Live Session Manager & Role-Hierarchy Kickout (`/access?tab=sessions`)

- Inspect logged-in operators across the organization with **Source IP**, **Device/Browser**, **Auth Method** (`PASSWORD`, `PASSWORD_TOTP`, `OIDC`, `LDAP`), and timestamps (**Row View** & **Card View**).
- **Kickout Hierarchy:** `OWNER` can kick anyone; `ADMIN` can kick `USER`/`AUDITOR`/`ADMIN` *(never `OWNER`)* via confirmation modal (`SESSION_KICK` / `SESSION_KICK_USER_ALL`); `AUDITOR` has read-only view; `USER` sees only their own sessions and can sign out other devices.
