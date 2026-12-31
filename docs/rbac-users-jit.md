---
layout: default
title: Users, Micro-RBAC, Env Roles & JIT
section: Access, Identity & Workloads
description: Complete guide to 16-permission Role Matrix, Built-In Role Overrides, Custom Roles, Per-User Micro-Permission Overrides, Permission-Driven GUI, Environment Roles, JIT Elevation, and Session Management.
---

# 🛡️ Users, Micro-RBAC, Environment Roles & JIT Elevation

**Access & Roles (`/access`)** enforces zero-trust authorization down to individual permissions, environments, UI sidebar items, and live browser sessions.

---

## 👥 1. Organization Members & Searchable Provisioning (`/access?tab=org`)

- **Searchable `User Email *` Combobox (`member-candidates`):** Select existing accounts managed across your organizations (`invite_users`, sorted `A → Z`) or enter any new email to provision an operator directly *(temporary passwords enforce `mustChangePassword=true` on first login)*.
- **Instant Offboarding Kill-Switch (`OFFBOARD_SHARES_REVOKED`):** Removing an org member or forcing a password reset immediately terminates active sessions and revokes **every** Credential, Folder, and Scope share held by that user. *(Removed org members sit in **♻️ Recycle Bin**, allowing restoration of org role, custom role, per-user micro-permissions & active project bindings while keeping revoked micro-shares permanently revoked.)*

---

## 🎭 2. 16 Granular Permissions, Built-In Overrides & Custom Roles (`/access?tab=roles`)

Infra Vault evaluates authorization using **16 permissions grouped across 5 domains**:

| Domain | Permission Key | Controls & Unlocks |
| :--- | :--- | :--- |
| **Projects** | `access_all_projects` | Access every project inside the organization without explicit per-project binding |
| | `manage_projects` | Create, edit, and soft-delete projects in Manage Orgs (`DELETE` restores via Recycle Bin) |
| **Vault** | `read_secrets` | Browse Vault Explorer and decrypt secret payloads |
| | `manage_secrets` | Create/update secrets, manage environments/folders, and run credential imports |
| | `rotate_secrets` | Execute secret rotation & reactivate historical versions |
| | `export_secrets` | Export credential files (`.ivexport` / authorized CSV/JSON/`.env`; requires `read_secrets`) |
| | `delete_secrets` | Soft-delete secrets into Recycle Bin |
| **Sharing** | `share_secrets` | Grant, manage, extend, and revoke org/project/folder/credential shares & burn links |
| **Audit** | `read_audit` | View **Audit Logs (`/audit`)** for accessible scopes |
| | `verify_audit` | Run cryptographic **HMAC Chain Verification** & global `All Orgs` audit exports |
| **Administration** | `manage_identities` | Create & manage IP-bound Machine Passports, SCIM tokens & Workload policies |
| | `invite_users` | Invite or provision organization members |
| | `manage_roles` | Create Custom Roles, edit Built-In overrides, configure Role Mapping & Session kicks |
| | `manage_webhooks` | Configure **Alert Channels & Webhooks (`/alerts`)** and trigger Security Digests |
| | `manage_tenant` | Manage Organization metadata, avatars, settings & offboarding |
| | `manage_system_settings` | Platform-wide **System Info** & **Settings** *(restricted strictly to Platform Administrators)* |

### Custom Roles & Built-In Role Overrides
- Open **Access & Roles → Role Manager** to inspect the interactive **Micro-Level Role Permission & GUI Access Matrix** (`OWNER`, `ADMIN`, `AUDITOR`, `USER`, and all custom roles).
- Customize built-in roles per organization (`builtin_role_override` — label, color, and permissions, with 1-click reset) or create bespoke **Custom Roles** inheriting from `USER`, `AUDITOR`, or `ADMIN`.

---

## 🛡️ 3. Per-User Micro-Permission Overrides & Permission-Driven GUI

Grant one specific user an extra capability (or revoke one inherited capability) **without** inventing dozens of one-off roles:

1. In **Organization Members**, click **`🛡️ Micro Perms`** beside any non-`OWNER` member.
2. Toggle individual **`+ Grant`** or **`- Revoke`** pills across any of the 16 permissions (`PUT /api/v1/organizations/:tenantId/members/:userId/permissions`).
3. Review the real-time **GUI Visibility Preview** showing the exact Sidebar items and Access tabs unlocked for that specific user.
4. **Non-Escalation Safeguards:** Administrators cannot grant permissions they do not personally hold, nor override `OWNER` / higher-tier / their own accounts. Every change logs `MEMBER_PERMISSIONS_UPDATE` and survives Recycle Bin member restoration.

### 🎯 Strict Permission-Driven UI (`RoutePermissionGuard`)
- Sidebar links, `Ctrl+K` Command Palette commands, Dashboard quick-actions, Settings panels, and Access tabs render **exclusively** for permissions held by the active user.
- Standard `USER` (`VIEWER`) accounts never see **Settings**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, or unauthorized **Recycle Bin** items. Direct URL access renders an isolated **Access Restricted** view without firing unauthorized API calls, paired with backend HTTP `403` enforcement across every endpoint.

---

## 📁🌿 4. Per-Project & Per-Environment Roles (`/access?tab=project`)

Give developers access **only to `development`**, QA engineers **only to `quality`**, and SREs **full access including `production`**:

1. Open **Access & Roles → Project Roles**.
2. Pick the target member from the **Searchable `User Email *` Dropdown** *(sorted `A → Z`, showing org members first)*.
3. Choose their **Project Role**:
   - **`VIEWER`** (read/decrypt within permitted environments)
   - **`EDITOR`** (read, create, rotate, edit within permitted environments)
   - **`ADMIN`** (full project governance including project-level shares & burn links within permitted environments)
4. Under **Environment Role (`allowedEnvironments`)**:
   - Leave unset for **🌐 All Environments**, OR select one or more specific environments dynamically fetched from the project (`development`, `quality`, etc.).
5. **Enforced Everywhere:** Backend guards validate `allowedEnvironments` across Vault Explorer, Folders, Secrets CRUD, ID decryption, Compare Envs Diff Matrix, Runtime Bundles, Credential Exports/Imports, Shares, and Recycle Bin (`ENV_SCOPE_DENIED`). Restricted Project Admins cannot create new environments or delegate environments they do not possess.

---

## 🙋 5. Just-In-Time (JIT) Temporary Elevation (`/access?tab=jit`)

Avoid standing `ADMIN` privileges in production with time-limited **JIT Requests**:

1. **Request:** Operator selects Project, Requested Role, Duration (`1` to `MAX_JIT_DURATION_HOURS` — excesses log `JIT_DURATION_EXCEEDED`), and Reason → receives a shareable **JIT Review URL**.
2. **Approve / Deny:** Project/Org Admin reviews and approves. Enabling **`ALLOW_SELF_JIT_APPROVAL=false`** enforces Dual-Control (blocks admins from approving their own requests and audits `JIT_SELF_APPROVAL_DENIED`).
3. **Live Auto-Expiry:** Every API call checks `ProjectMember.jit_expires_at` and automatically downgrades expired grants (`JIT_EXPIRE`). Temporary JIT grants never unlock credential file exports (`EXPORT_TEMPORARY_ACCESS`).

---

## 🖥️ 6. Active Session Manager & Kickout Hierarchy (`/access?tab=sessions`)

- Track every logged-in operator with **🌐 Source IP**, **Device / User-Agent**, **Auth Method** (`PASSWORD`, `PASSWORD_TOTP`, `OIDC`, `LDAP`), and last activity (**Card View** & **Row View**).
- **Strict Kickout Hierarchy:**
  - **`OWNER`** → Can kick out any operator or revoke all sessions for a user (`SESSION_KICK` / `SESSION_KICK_USER_ALL`).
  - **`ADMIN`** → Can kick out `USER`, `AUDITOR`, and peer `ADMIN` sessions *(cannot kick `OWNER`)*.
  - **`AUDITOR`** → Read-only visibility across org sessions.
  - **`USER`** → Sees only their own sessions with self-service **🚪 Sign Out Other Devices**.
- Confirmed via professional modal dialogs (`ConfirmActionModal`), immediately adding JWT `jti` entries to Redis revocation blocklists so kicked browsers drop back to Login within seconds.
