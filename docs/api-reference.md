---
layout: default
title: Complete REST API Reference
section: Operations, Reference & Support
description: Complete REST API endpoint reference, permission matrices, schemas, headers, Traefik gateway limits, Machine Passport workflows, and 90 System Settings keys.
---

# 🔌 Complete REST API Reference

**Base URL (Local):** `https://localhost:8443`  
**Base URL (LAN Example):** `https://192.168.1.11:8443`  
**Interactive Swagger OpenAPI UI:** `https://<HOST>:8443/api-docs/` *(or `/docs`; hot-toggled via `ENABLE_SWAGGER` in `system_setting`)*  
**OpenAPI JSON Spec:** `https://<HOST>:8443/api-docs/swagger.json`

---

## 🔑 Authentication & Authorization

Infra Vault supports **two authentication mechanisms** across `/api/v1/*`:

| Method | Header | Intended Actor | Notes |
| :--- | :--- | :--- | :--- |
| **Human Operator JWT** | `Authorization: Bearer <accessToken>` | Web UI / Operators | Live-validated against PostgreSQL `User`, `UserTenant`, `CustomRole`, and `BuiltinRoleOverride` on every request |
| **Machine Identity Passport** | `X-Passport-Token: bv_<token>` | CI/CD, Docker, `scripts/iv-run.sh` | Bound to **one project** and to `environment:action` scopes (e.g. `production:read`). Works only on the runtime endpoints in section 8; every other route answers `403 MACHINE_NOT_ALLOWED` |

Calls that use the refresh cookie need the header `X-InfraVault-CSRF: 1` (`403 CSRF_HEADER_REQUIRED`). Sensitive actions answer `403 REAUTH_REQUIRED` if the last sign-in or confirmation is older than 10 minutes. Adding, inviting or sharing with an account created outside the organization answers `409 EXISTING_ACCOUNT` until the call is repeated with `confirmExistingAccount: true`. **Platform administrator** below means an account appointed on the server (`npm run admin -- grant-admin`); being `OWNER` of an organization is not enough.

### 🛡️ Role Hierarchy & Permission Keys

- **Built-in Organization Roles** *(customizable per org in Role Manager)*: `OWNER` > `ADMIN` > `AUDITOR` > `USER`
- **Custom Organization Roles** (`custom_role`): inherit a base tier (`USER`, `AUDITOR`, or `ADMIN`) with granular permission keys:
  - `access_all_projects`, `manage_projects`
  - `read_secrets`, `manage_secrets`, `rotate_secrets`, `export_secrets` *(files with credentials, together with `read_secrets`)*, `delete_secrets`
  - `share_secrets`
  - `read_audit`, `verify_audit`
  - `manage_identities`, `invite_users`, `manage_roles`, `manage_webhooks`, `manage_tenant`, `manage_system_settings`
- **Project-Level Roles:** `ADMIN`, `EDITOR`, `VIEWER`

### 🔒 Security Response Headers

Every API response includes strict zero-trust headers:
- `Cache-Control: no-store, no-cache, must-revalidate, private`
- `Pragma: no-cache`
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- Rate limit headers when active: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`

### 📏 Size & Format of Requests

| Rule | Answer otherwise |
| :--- | :---: |
| JSON in UTF-8, not compressed (no `Content-Encoding`) | `415` |
| Up to 1 MB and 20,000 values. Every text, number, list and object counts. Only imports (12 MB) and restoring a backup (64 MB) may be larger | `413` |
| Nothing that the database cannot store: NUL characters, halves of an emoji, more than 100 levels | `400` |

One credential holds a `value` of up to 16,384 characters, a `payload` with up to 10,000 details, and `metadata` of up to 8,192 characters and 200 details.

Long lists of credentials arrive in pieces and without `Content-Length`. If the connection ends early, the JSON is incomplete: request the list again.

### 🚪 Answers of the Traefik HTTPS Gateway
Traefik can answer before a request reaches the API (or when limits trigger):

| Status | Meaning |
| :---: | :--- |
| `431` | The headers are larger than 32 KB, usually because of too many cookies |
| `404` | The `Host` header is not listed in `SITE_ORIGINS` (rejected by Traefik router rules before touching the API or web app). An address that the API does not have gives `404` with `{ "error": "Not found" }` |
| `429` | More than 100 requests per second (`burst: 500`) or 300 concurrent in-flight requests from one client (IPv6: one `/64` network). The API answers `429` as well while a client has more than 16 MB of unfinished requests |
| `502` / `503` / `504` | The upstream API or web server is starting or temporarily unreachable |

The API and web server assign a unique `X-Request-Id` UUID to every request and response. It is `metadata.requestId` in the audit log and is also in Traefik's JSON access logs, which otherwise drop `RequestPath`, query strings, and headers so share and session tokens are never logged. An id sent by the client is ignored. `GET /gateway-health` answers `200 OK` (`ping@internal`) while Traefik runs, without checking the API.

---

## ❤️ 1. Health & Documentation

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` | Public | Returns `{ status: "OK" }` |
| `GET` | `/api/v1/health` | Public | Same answer |
| `GET` | `/gateway-health` | Public | Traefik `ping@internal` check (`200 OK`) |
| `GET` | `/api-docs/` | Bearer / Passport / Docs Cookie *(gated by `ENABLE_SWAGGER`)* | Auth-protected interactive Swagger UI (`401` if unauthenticated) |
| `GET` | `/docs` | Bearer / Passport / Docs Cookie *(gated by `ENABLE_SWAGGER`)* | Auth-protected alias redirecting to `/api-docs/` (`401` if unauthenticated) |
| `GET` | `/api-docs/swagger.json` | Bearer / Passport / Docs Cookie *(gated by `ENABLE_SWAGGER`)* | Generated OpenAPI 3.0 JSON specification (`401` if unauthenticated) |

---

## 🔐 2. Authentication & Session Context (`/api/v1/auth`)

| Method | Path | Auth | Rate Limit | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/auth/setup-status` | Public | — | Returns `{ initialized: boolean }` (`true` once first Owner account exists) |
| `POST` | `/api/v1/auth/register` | Public *(locks after 1st user)* | 5 / 300s | Registers the initial Owner and platform administrator (`{ email, password, setupToken }`; create the token with `npm run setup:token` on the server, valid once for 30 minutes), creates default **Organization A** & **Project A** with `development`, `quality`, `staging`, `production`, returns 8 one-time recovery codes |
| `POST` | `/api/v1/auth/otp/send` | Public | 5 / 300s | Generates 6-digit login OTP (blocked `403` + `OTP_LOGIN_BLOCKED` audit event when `ALLOW_OTP_LOGIN=false`). In `production`, sends **via SMTP mail only** (returns `400` if SMTP is unconfigured and never logs the code); in `development`, prints OTP in API logs (and emails if SMTP is configured) |
| `POST` | `/api/v1/auth/login` | Public | 10 / 300s | Sign in via `{ email, password, totpCode? }` or `{ email, otp }` (blocked `403` if corresponding `ALLOW_PASSWORD_LOGIN` or `ALLOW_OTP_LOGIN` policy is disabled); returns `{ requiresTotp: true }` when 2FA is active or `{ requiresTotpSetup: true, totpSetup }` when `REQUIRE_TOTP_2FA=true` on an un-enrolled user |
| `POST` | `/api/v1/auth/totp/enroll-complete` | Public | 15 / 300s | Completes forced offline QR enrollment `{ enrollToken, code }` during login, sets `totpEnabled=true`, logs `TOTP_ENABLED` + `LOGIN` with IP, and returns session JWTs |
| `POST` | `/api/v1/auth/passport-login` | Public *(via Passport token)* | 20 / 60s | Exchanges Machine Identity Passport (`body.token` or `X-Passport-Token`) for a short-lived `Bearer` JWT (`expiresIn`: `15m`–`24h`) scoped to the machine's org & environments |
| `GET` | `/api/v1/auth/oidc/login` | Public | 30 / 60s | Initiates Authorization Code + PKCE S256 SSO redirect to configured OpenID Provider and sets HttpOnly Login-CSRF state binding cookie |
| `GET` | `/api/v1/auth/oidc/callback` | Public | 30 / 60s | Validates OIDC `state`, browser CSRF cookie, `nonce`, ID token JWKS signature, `email_verified`, pre-hijack rules, syncs Role Mappings, and mints single-use `sso_code` |
| `POST` | `/api/v1/auth/oidc/exchange` | Public *(via `sso_code`)* | 30 / 60s | Exchanges one-time `sso_code` for Vault `accessToken` + HttpOnly `iv_refresh_token` cookie (enforces `REQUIRE_TOTP_2FA` if applicable) |
| `POST` | `/api/v1/auth/ldap/login` | Public | 15 / 300s | Authenticates `{ username, password }` directly against enterprise LDAP / Active Directory (LDAPS/StartTLS), syncs group Role Mappings, and opens Vault session |
| `POST` | `/api/v1/auth/federated-login` | Public *(via OIDC Workload JWT)* | 60 / 60s | Exchanges external CI/Kubernetes signed OIDC JWT (`{ token, policyId \| projectId }`) verified via live JWKS + `sub` glob + `claimConditions` for ephemeral Vault Bearer JWT |
| `POST` | `/api/v1/auth/refresh` | `iv_refresh_token` cookie + CSRF header | 20 / 300s | Rotates the refresh token once and returns a new `accessToken`. `401 NO_SESSION` / `SESSION_ENDED`; `409 REFRESH_SUPERSEDED` if another tab was faster (try again) |
| `POST` | `/api/v1/auth/logout` | Bearer or cookie + CSRF header | — | Ends the session in the database, clears the cookie, and logs a `LOGOUT` audit event |
| `GET` | `/api/v1/auth/me` | Bearer | — | Returns authenticated user profile (`displayName`, `jobTitle`, `department`, `phone`, `timezone`, `bio`, `avatarIcon`, `avatarUrl`, `totpEnabled`), organizations, visible projects, and live effective permissions. Each project says what the person may do there: `canReveal`, `canEdit`, `canRotate`, `canDelete`, `canExport`, `canShare`, `canManageFolders`, `canManageEnvironments`, `canDeleteEnvironments`, and `allowedEnvironments` (`[]` = all) |
| `GET` | `/api/v1/auth/profile` | Bearer | — | Fetches full operator profile, `totpEnabled` status, and remaining recovery codes count |
| `PATCH` | `/api/v1/auth/profile` | Bearer | 20 / 60s | Updates `displayName`, `jobTitle`, `department`, `phone`, `timezone`, `bio`, `avatarIcon` (emoji), or `avatarUrl` (raster PNG/JPEG/WebP base64 only, ~300KB max; SVG & remote URLs blocked); audit logged `USER_PROFILE_UPDATE` |
| `POST` | `/api/v1/auth/change-password` | Bearer | 10 / 300s | Updates `{ currentPassword, newPassword }`, clears `mustChangePassword`, bumps `token_epoch` (invalidating old JWTs), and returns fresh tokens |
| `POST` | `/api/v1/auth/recovery-codes/regenerate` | Bearer | 5 / 300s | Generates 8 new backup recovery codes (invalidates unused previous codes) |
| `POST` | `/api/v1/auth/totp/setup` | Bearer | 10 / 300s | Generates offline RFC 6238 secret & local PNG DataURL QR code (`TOTP_SETUP_INITIATED`) |
| `POST` | `/api/v1/auth/totp/enable` | Bearer | 15 / 300s | Verifies 6-digit `{ code }` and activates Authenticator 2FA (`TOTP_ENABLED`) |
| `POST` | `/api/v1/auth/totp/disable` | Bearer | 10 / 300s | Verifies `{ password, code }` (both), disables TOTP (blocked `400` if `REQUIRE_TOTP_2FA=true`), bumps `token_epoch`, and logs `TOTP_DISABLED` |
| `GET` | `/api/v1/auth/my-sessions` | Bearer | — | Returns the authenticated user's own latest sessions (`?limit=5`, max 5) with IP, client, auth method, timestamps, and `isCurrent` |
| `POST` | `/api/v1/auth/sessions/revoke-all` | Bearer | 10 / 300s | Revokes all OTHER active sessions belonging exclusively to the signed-in user, increments `token_epoch`, and rotates current session (`SESSIONS_REVOKED_ALL`) |
| `POST` | `/api/v1/auth/switch-tenant` | Bearer | 30 / 300s | Switches active organization context `{ tenantId }` and issues freshly scoped JWTs |
| `POST` | `/api/v1/auth/invite` | Bearer (`ADMIN` / `invite_users`) | 20 / 300s | Invites/assigns an existing registered user `{ email, role }` to active organization |
| `POST` | `/api/v1/auth/swagger-session` | Bearer (`USER`) | 30 / 60s | Exchanges a verified Bearer JWT for a 15-minute `HttpOnly` browser cookie (`infra_vault_docs_token`) to open `/api-docs/` and logs `SWAGGER_DOCS_ACCESS` |

---

## 🏢 3. Organizations, Members & Role Manager (`/api/v1/organizations`)

### Organizations

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations` | Bearer | Lists all organizations the caller belongs to with role, icon/image, and project summaries |
| `POST` | `/api/v1/organizations` | Bearer (20 / 300s) | Creates a new organization `{ name, description?, icon?, imageUrl? }` and provisions initial project |
| `GET` | `/api/v1/organizations/:tenantId` | Bearer (`VIEWER`) | Returns organization details & entity counts (`projects`, `memberships`, `secrets`, shares) |
| `GET` | `/api/v1/organizations/:tenantId/analytics` | Bearer (`VIEWER`) | Aggregates cross-org portfolio counts, project/env/credential-type distributions, version & rotation cadence counts (`rotationOverdueCount`, `rotationDueSoonCount`), active/expiring micro-shares (including `scopeSharesActive`, `receivedScopeCount`), RBAC/JIT/Passport stats, **live sessions & TOTP 2FA adoption** (`activeSessionsCount`, `uniqueActiveIpsCount`, `sessionsByAuthMethod`, `totpEnrolledCount`, `requireTotp2fa`), alert webhook health, **🌐 Top Source IPs** (`uniqueSourceIpsCount`, `topSourceIps`), credential files of the last 30 days (`transfers`, only with `read_audit`), and 14-day daily activity trends (`?projectId=<uuid>` optional scope filter) for the Executive Dashboard & page-level Dashboard tabs |
| `PATCH` | `/api/v1/organizations/:tenantId` | Bearer (`ADMIN` / `manage_tenant`) | Renames or updates `{ name, description, icon, imageUrl }` (supports emoji or base64/HTTP logo URL) |
| `DELETE` | `/api/v1/organizations/:tenantId` | Bearer (`OWNER`) | Permanently deletes organization and cascades projects/secrets (blocked if only remaining org) |
| `GET` | `/api/v1/organizations/:tenantId/settings` | Bearer (`VIEWER`) | Fetches organization guardrails & security settings |
| `PUT` | `/api/v1/organizations/:tenantId/settings` | Bearer (`ADMIN` / `manage_tenant`) | Updates organization guardrails (e.g. production confirmation rules, required metadata) |
| `GET` | `/api/v1/:tenantId/secrets` | Bearer (`VIEWER`) | Lists organization-wide secret metadata |

### Organization Members & Password Governance

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/members` | Bearer (`invite_users`, `manage_roles`, `manage_projects`, or `manage_tenant`) | Lists all organization members with built-in/custom role details, `basePermissions`, `grantedPermissions`, `revokedPermissions`, and `effectivePermissions` |
| `GET` | `/api/v1/organizations/:tenantId/member-candidates` | Bearer (`ADMIN` / `invite_users`) | Lists A → Z searchable non-member candidate users strictly from organizations the caller manages (`invite_users`), or platform-wide for `isPlatformAdmin` (supports `?q=` filter) |
| `POST` | `/api/v1/organizations/:tenantId/members` | Bearer (`ADMIN` / `invite_users`) | Adds existing user OR provisions brand-new user account `{ email, role, customRoleId?, grantedPermissions?, revokedPermissions?, password? }` (sets `mustChangePassword=true` for provisioned passwords) |
| `PATCH` | `/api/v1/organizations/:tenantId/members/:userId` | Bearer (`ADMIN` / `invite_users`) | Updates member role `{ role, customRoleId, clearPermissionOverrides? }` (only `OWNER` can assign/modify `OWNER`; clears previous per-user overrides on role change unless retained) |
| `PUT` | `/api/v1/organizations/:tenantId/members/:userId/permissions` | Bearer (`ADMIN` / `invite_users`) | Assigns per-user granular overrides `{ grantedPermissions[], revokedPermissions[] }` (`403` on non-escalation or higher-tier targets, `400` on self/OWNER/unknown keys; records `MEMBER_PERMISSIONS_UPDATE`) |
| `POST` | `/api/v1/organizations/:tenantId/members/:userId/reset-password` | Bearer (`ADMIN` / `invite_users`) | Sets temporary password `{ password }` and enforces `mustChangePassword=true` on next login |
| `DELETE` | `/api/v1/organizations/:tenantId/members/:userId` | Bearer (`ADMIN` / `invite_users`) | Removes member from organization, revokes active sessions, and revokes access |

### 🖥️ Organization Session Manager (`/api/v1/organizations/:tenantId/sessions`)

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/sessions` | Bearer (`invite_users` or `manage_tenant`) | Lists active `user_session` entries with `ipAddress`, `userAgent`, `authMethod`, `lastActiveAt`, `isCurrent`, and `canKick` |
| `DELETE` | `/api/v1/organizations/:tenantId/sessions/:sessionId` | Bearer (`ADMIN` / `invite_users`) | Terminates a specific session (`SESSION_KICK`), revoking both access & refresh `jti` (`ADMIN` blocked from kicking `OWNER` -> `403`) |
| `POST` | `/api/v1/organizations/:tenantId/sessions/user/:userId/kick-all` | Bearer (`ADMIN` / `invite_users`) | Terminates all active sessions for `{userId}` (`SESSION_KICK_USER_ALL`) and increments `token_epoch` (`403` for least roles or `ADMIN` targeting `OWNER`) |

### Built-In & Custom Role Manager

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/roles` | Bearer (`manage_roles`, `invite_users`, `manage_tenant`, or `manage_identities`) | Returns `builtinRoles` (merged with `builtin_role_override`), `customRoles`, and `permissionCatalog` (16 permission definitions) |
| `POST` | `/api/v1/organizations/:tenantId/roles` | Bearer (`ADMIN` / `manage_roles`) | Creates a custom RBAC role `{ name, description?, baseRole, color?, permissions[] }` |
| `PATCH` | `/api/v1/organizations/:tenantId/roles/:roleId` | Bearer (`ADMIN` / `manage_roles`) | Updates a custom role (`name`, `description`, `baseRole`, `color`, `permissions`) |
| `DELETE` | `/api/v1/organizations/:tenantId/roles/:roleId` | Bearer (`ADMIN` / `manage_roles`) | Deletes custom role and resets assigned members back to `USER` |
| `PATCH` | `/api/v1/organizations/:tenantId/builtin-roles/:roleKey` | Bearer (`ADMIN` / `manage_roles`; `OWNER` required for `OWNER`) | Customizes a built-in role (`OWNER`, `ADMIN`, `AUDITOR`, `USER`) in `builtin_role_override` (`name`, `description`, `color`, `permissions`) |
| `DELETE` | `/api/v1/organizations/:tenantId/builtin-roles/:roleKey` | Bearer (`ADMIN` / `manage_roles`; `OWNER` required for `OWNER`) | Resets a customized built-in role back to platform defaults |

---

## 📁 4. Projects & Project Members (`/api/v1/organizations/:tenantId/projects`)

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/projects` | Bearer (`VIEWER`) | Lists projects visible to caller with secret count, member count, metadata, and role |
| `POST` | `/api/v1/organizations/:tenantId/projects` | Bearer (`ADMIN` / `manage_projects`) | Creates project `{ name, description?, environmentDefaults?, metadata? }` (`metadata`: `ownerTeam`, `stack`, `region`, `criticality`, `repoUrl`) and initializes default environments (`development`, `quality`, `staging`, `production`) |
| `GET` | `/api/v1/organizations/:tenantId/projects/:projectId` | Bearer (`VIEWER`) | Returns full project details, metadata, counts, and memberships |
| `PATCH` | `/api/v1/organizations/:tenantId/projects/:projectId` | Bearer (`ADMIN` / `manage_projects`) | Renames/updates project name, description, `environmentDefaults`, or `metadata` |
| `DELETE` | `/api/v1/organizations/:tenantId/projects/:projectId` | Bearer (`ADMIN` / `manage_projects`) | Deletes project and cascades its secrets, environments, folders, and shares |
| `GET` | `/api/v1/organizations/:tenantId/projects/:projectId/members` | Bearer (`VIEWER`) | Lists members assigned directly to the project including `role` and `allowedEnvironments` (`[]` = all environments) |
| `POST` | `/api/v1/organizations/:tenantId/projects/:projectId/members` | Bearer (`ADMIN` / `manage_projects`) | Assigns `{ email, role: 'ADMIN' \| 'EDITOR' \| 'VIEWER', allowedEnvironments?: string[] }` (`allowedEnvironments` defaults to `[]` = all; non-empty restricts strictly to listed envs) |
| `PATCH` | `/api/v1/organizations/:tenantId/projects/:projectId/members/:userId` | Bearer (`ADMIN` / `manage_projects`) | Updates member's per-project `{ role?, allowedEnvironments? }` (enforces `assertCanGrantProjectRole` environment delegation check) |
| `DELETE` | `/api/v1/organizations/:tenantId/projects/:projectId/members/:userId` | Bearer (`ADMIN` / `manage_projects`) | Removes member from the project |

---

## 🔐 5. Vault Explorer: Environments, Folders, Credentials & Versioning (`/api/v1/vault`)

### Tools & Summary Matrix

| Method | Path | Auth / Scope | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/vault/tools/generate-ssh` | Bearer | Generates an ephemeral Ed25519 SSH keypair (`{ algorithm, publicKey, privateKey }`) in RAM |
| `GET` | `/api/v1/vault/:projectId/summary` | Bearer (`VIEWER`) | Returns project environments, nested folders, and credential counts by environment and type |
| `GET` | `/api/v1/vault/:projectId/diff` | Bearer (`VIEWER`) | Returns side-by-side credential & version drift matrix across environments (`?envs=development,quality,staging,production`) |
| `GET` | `/api/v1/vault/:projectId/inventory` | Bearer (`VIEWER`) | Exports metadata-only credential inventory (`?format=json\|csv`, optional `?environment=`) with zero plaintext/ciphertext, respecting Machine Passport scopes and auditing `VAULT_INVENTORY_EXPORT` |
| `GET` | `/api/v1/vault/:projectId/trash` | Bearer (`EDITOR`) | Lists soft-deleted credentials (`originalName`, `credentialType`, `environment`, `folderPath`, `version`, `deletedAt`) in Vault Trash bin |
| `POST` | `/api/v1/vault/:projectId/secrets/:secretId/restore` | Bearer (`EDITOR`) | Restores a soft-deleted credential cleanly (auto-disambiguates collisions) and logs `SECRET_RESTORE` |
| `DELETE` | `/api/v1/vault/:projectId/secrets/:secretId/purge` | Bearer (`ADMIN`) | Permanently purges a soft-deleted credential and cascades versions/shares, logging `SECRET_PURGE` |

### Environment Manager

| Method | Path | Auth / Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vault/:projectId/environments` | Bearer (`VIEWER`) | Lists all `VaultEnvironment` records with icon, color, protection flag, metadata, secret/folder counts |
| `POST` | `/api/v1/vault/:projectId/environments` | Bearer (`EDITOR`) | Creates environment `{ name, slug?, description?, icon?, color?, isProtected?, metadata? }` |
| `GET` | `/api/v1/vault/:projectId/environments/:environment/details` | Bearer (`VIEWER`) | Returns detailed metadata (`region`, `cluster`, `url`, `ownerTeam`), folder count, and credential count |
| `PATCH` | `/api/v1/vault/:projectId/environments/:environment` | Bearer (`EDITOR`) | Edits/renames environment (`name`, `newSlug`, `description`, `icon`, `color`, `isProtected`, `metadata`) and cascades slug renames across secrets, folders, and folder shares |
| `DELETE` | `/api/v1/vault/:projectId/environments/:environment` | Bearer (`ADMIN`) | Deletes environment (requires `{ confirmProtected: true }` or unlocking if `isProtected`) |

### Nested Folder Manager (e.g. `server-9/db/read-only`)

| Method | Path | Auth / Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vault/:projectId/environments/:environment/folders` | Bearer (`VIEWER`) | Lists folders and subfolders with credential counts and active folder share counts |
| `GET` | `/api/v1/vault/:projectId/environments/:environment/folders/details?path=<path>` | Bearer (`VIEWER`) | Inspects folder metadata (`serverHost`, `serviceType`, `ownerTeam`, `notes`) and counts |
| `POST` | `/api/v1/vault/:projectId/environments/:environment/folders` | Bearer (`EDITOR`) | Creates folder/subfolder path `{ path, description?, metadata? }` |
| `PATCH` | `/api/v1/vault/:projectId/environments/:environment/folders` | Bearer (`EDITOR`) | Renames/moves folder `{ path, newPath?, description?, metadata? }` and cascades to child subfolders, secrets, and folder shares |
| `DELETE` | `/api/v1/vault/:projectId/environments/:environment/folders?path=<path>&mode=unlink\|purge` | Bearer (`ADMIN`) | Deletes the folder. Its content moves into the folder above (`unlink`) or into the Recycle Bin (`purge`). `409 NAME_CONFLICT`: with `unlink`, the folder above would have a name twice, so nothing was changed |

### Encrypted Credentials CRUD & Bulk `.env` Import

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vault/:projectId/environments/:environment/secrets` | Bearer (`VIEWER`, 120/60s) | Lists credential metadata (optional `?folderPath=`). **Never returns encrypted blobs or plaintext** |
| `POST` | `/api/v1/vault/:projectId/environments/:environment/secrets` | Bearer (`EDITOR`, 30/60s) | Encrypts credential in RAM with unique AES-256-GCM DEK (`{ name, credentialType, folderPath?, description?, value?, payload?, metadata? }`) and creates `v1` (`isActive: true`) |
| `POST` | `/api/v1/vault/:projectId/environments/:environment/import` | Bearer (`EDITOR`, 20/60s) | Bulk imports parsed `.env` key=value entries (`entries[]`, up to 100 per batch) into optional `folderPath` |
| `POST` | `/api/v1/vault/:projectId/secrets/bulk-move` | Bearer (`EDITOR`, 20/60s) | Moves up to 5,000 credentials `{ secretIds[], folderPath }` at once (`BULK_MOVE`). Those whose name is taken in the new folder stay where they are and are named in `skipped` |
| `POST` | `/api/v1/vault/:projectId/secrets/bulk-delete` | Bearer (`ADMIN`, 20/60s) | Moves up to 5,000 credentials `{ secretIds[] }` into the Recycle Bin (`BULK_DELETE`, and one `DELETE` per credential). `404` if one of them does not exist (any more): nothing was changed |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/value` | Bearer (`VIEWER` + `read_secrets`, 60/60s) | Decrypts active credential value/payload in RAM (`?resolve=true` substitutes `${VAR}` placeholders; `AUDITOR` blocked unless `read_secrets` overridden) and logs `ACCESS_VALUE` for it and for every credential a placeholder refers to (`via: "REFERENCE"`) |
| `PUT` | `/api/v1/vault/:projectId/secrets/:secretId` | Bearer (`EDITOR`, 30/60s) | Edits credential value/payload/location/description/note (`changeNote?`), creates next sequential `SecretVersion`, **activates it by default**, and logs `UPDATE`. See *What a change keeps* below |
| `DELETE` | `/api/v1/vault/:projectId/secrets/:secretId` | Bearer (`ADMIN` / `delete_secrets`, 30/60s) | Soft-deletes credential (`isDeleted=true`, renames slug cleanly to free namespace) and logs `DELETE` |

**What a change keeps** (`PUT …/secrets/:secretId`, rotation, and changes through `WRITE` shares):

| Sent | Result |
| :--- | :--- |
| `value` only | A text is replaced. In a credential with fields, the value goes into the main field (`password`, `secretAccessKey`, `apiKey`, `token`, `privateKey`, `uri`), and all other fields stay. `400` if there is no such field |
| `payload` only | The fields are replaced completely, so a missing one is removed. A separate value for programs stays, one that only repeats a field follows it. A text is replaced by the fields |
| Both | Exactly this is stored |

### 📥📤 Import & Export of Credentials as Files (`/api/v1/transfers`)

Only for signed-in people; Machine Passports get `403 MACHINE_NOT_ALLOWED`. Programs use the [runtime bundle](#runtime-secret--credential-endpoints-apiv1projects--apiv1vault) instead.

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/transfers/template` | Bearer (60/60s) | Template to fill in (`?format=csv\|json&types=ENV_VAR,POSTGRES` or `types=ALL`) with one ignored example per type |
| `POST` | `/api/v1/transfers/export/preview` | Bearer (export right, 60/60s) | What `{ scope }` contains, without values: `{ total, limit, projects, environments, types, leftOut, formats: [{ format, allowed, reason }] }` |
| `POST` | `/api/v1/transfers/export` | Bearer (export right, fresh sign-in, 20/300s) | `{ scope, format: 'encrypted' \| 'json' \| 'csv' \| 'env', passphrase?, reason? }` answers with the file. `encrypted` needs a `passphrase` (12–256 characters), the others a `reason` (5–240) and `CREDENTIAL_EXPORT_MODE=ALLOW_PLAINTEXT` |
| `POST` | `/api/v1/transfers/import/preview` | Bearer (30/60s) | Checks a file and changes nothing: `{ format, totals, newProjects, newEnvironments, protectedEnvironments, newReaders, notes, rows, planDigest }`. Never returns values |
| `POST` | `/api/v1/transfers/import` | Bearer (`EDITOR` in every project of the file, fresh sign-in, 30/300s) | The same body plus `planDigest`, and `createProjects`, `createEnvironments`, `changeProtected` as far as the check asks for them. Everything or nothing: `201 { transferId, totals, newProjects, newEnvironments }` |

**Export right:** `read_secrets` with `export_secrets` in the organization role, or the project role `ADMIN`. Never through shares or temporary (JIT) access.

**`scope`** is one of:

```jsonc
{ "kind": "CREDENTIALS", "projectId": "<uuid>", "secretIds": ["<uuid>"] }
{ "kind": "FOLDER", "projectId": "<uuid>", "environment": "production", "folderPath": "databases/main", "includeSubfolders": true }
{ "kind": "ENVIRONMENT", "projectId": "<uuid>", "environment": "production" }
{ "kind": "PROJECT", "projectId": "<uuid>" }
{ "kind": "ORGANIZATION" }   // every project you may export
```

**Body of the import:** `content` is the text of the file (CSV, JSON, `.env` or `.ivexport`).

```jsonc
{
  "fileName": "credentials.csv",   // optional, for the audit log
  "content": "name,type,value\r\nAPI_URL,ENV_VAR,https://…",
  "passphrase": "…",               // only for encrypted exports
  "placement": "FILE",             // or "TARGET": everything into the place below
  "projectId": "<uuid>",           // optional with "FILE": for rows that name no project
  "environment": "production",
  "folderPath": "",
  "onConflict": "SKIP"             // or "UPDATE"
}
```

**Updates** (`onConflict: "UPDATE"`) change only what the row contains. The type stays: a row with another one is refused. A `.env` file can only change credentials that programs get as one single value.

**Limits:** 5,000 credentials per file, 5 MB per export, 7 MB per import, 50 new projects per import and 12 new environments per project. All credentials that one import changes may have up to 32 MB together, counted before and after the change, and programs may get up to 110,000 variables from one file. Every user can have one file in progress.

| Status | `code` | Meaning |
| :---: | :--- | :--- |
| `403` | `EXPORT_NOT_ALLOWED`, `EXPORT_TEMPORARY_ACCESS`, `IMPORT_NOT_ALLOWED` | The right is missing, or the access is only temporary |
| `403` | `EXPORT_DISABLED`, `EXPORT_ENCRYPTED_ONLY` | Not allowed by `CREDENTIAL_EXPORT_MODE` |
| `403` | `REAUTH_REQUIRED` | Confirm the sign-in, then repeat the request |
| `404` | `NOT_FOUND` | The project or a chosen credential does not exist (any more) |
| `409` | `PLAN_CHANGED` | The vault has changed since the check. Check the file again |
| `409` | `CONFIRMATION_REQUIRED` | `createProjects`, `createEnvironments` or `changeProtected` is missing |
| `422` | `FILE_NOT_READABLE`, `FILE_TOO_LARGE`, `PASSPHRASE_REQUIRED`, `WRONG_PASSPHRASE` | The file cannot be used as it is, or changes too much at once |
| `422` | `ROWS_NOT_VALID`, `NOTHING_TO_IMPORT`, `TOO_MANY_PROJECTS`, `TOO_MANY_ENVIRONMENTS`, `TOO_MANY_FOLDERS` | Nothing was imported |
| `422` | `NOTHING_TO_EXPORT`, `EXPORT_TOO_LARGE`, `EXPORT_NOT_POSSIBLE` | No file was created. The message says why |
| `423` | `VAULT_READ_ONLY_MODE` | The freeze mode stops imports and exports |
| `429` | `TRANSFER_BUSY` | Another file is in progress. Wait for `Retry-After` |
| `503` | `IMPORT_TOO_SLOW` | The import took too long and was undone. Split the file |

**Audit log:** `CREDENTIAL_EXPORT` with one `ACCESS_VALUE` per credential (`via: "EXPORT"`), `CREDENTIAL_IMPORT` with one `CREATE` or `UPDATE` per credential (`via: "IMPORT"`), all with the same `transferId`, as well as `CREDENTIAL_IMPORT_PREVIEW`, `CREDENTIAL_EXPORT_DENIED` and `CREDENTIAL_IMPORT_DENIED`.

### Credential Version History & Reactivation

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/versions` | Bearer (`VIEWER`) | Lists all `SecretVersion` snapshots ordered newest-first with `version`, `isActive`, `changeNote`, author email, and timestamp |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/versions/:version/value` | Bearer (`VIEWER`) | Decrypts any historical version snapshot in RAM for inspection (audit logged) |
| `POST` | `/api/v1/vault/:projectId/secrets/:secretId/versions/:version/activate` | Bearer (`EDITOR`) | Reactivates an older version (`Secret.version = targetVersion`, updates active DEK cipher & `isActive` flags, logs `VERSION_ACTIVATE`) |
| `POST` | `/api/v1/vault/:projectId/secrets/:secretId/versions/:version/rollback` | Bearer (`EDITOR`) | Alias for version reactivation (`/activate`) |

---

## 🔗 6. Micro-Level Sharing, Folder Sharing & Burn-After-Reading Links

### 👥 Who May Share

In the tables of this section, **may share** stands for:

| Person | Gives, lists, changes and revokes |
| :--- | :--- |
| `OWNER`, `ADMIN`, or another role with `share_secrets` that reaches every project | Every share of the organization, including those of the level `TENANT` |
| Custom role with `share_secrets` that reaches only its own projects | The shares of the projects this person is a member of |
| `USER` with the project role `ADMIN` | The shares of these projects |
| Everyone else, roles without `share_secrets`, and machine passports | Nothing (`403`) |

- **🔎 Limited to some projects:** The lists contain only the shares of these projects. For any other share the answer is `404`, as for one that does not exist.
- **⏳ Temporary project `ADMIN`:** Has the same rights until the access ends. No share can last longer than that.
- **⚖️ Nobody gives more than they have:** Giving or changing a share also needs the right to read the credentials, and for `WRITE` the right to change them. A project `ADMIN` limited to some environments shares only what is in these, never the whole project. Nobody can share with themselves, or extend a share they received or raise its permission (`403`).
- **❄️ Freeze mode:** Stops giving and changing shares (`423`). Listing and revoking keep working.
- **📜 Audit log:** Records every share that is given, changed or revoked, and refused attempts as `RBAC_DENIED`.
- **🖥️ For your own client:** `GET /api/v1/auth/me` and `GET /api/v1/organizations` contain `canShare` for each organization (the whole of it at once) and for each project. Offer giving a share only together with `canReveal`, `WRITE` only with `canEdit`, and a whole project only if `allowedEnvironments` is empty.

### Granting & Managing Shares (`/api/v1/vault/:projectId`)

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/shares` | Bearer (may share) | Lists micro-shares granted for a specific credential |
| `POST` | `/api/v1/vault/:projectId/secrets/:secretId/shares` | Bearer (may share, 30/60s) | Shares single credential with user `{ email, permission: 'READ' \| 'WRITE', expiresAt, note? }` without exposing org/project |
| `POST` | `/api/v1/vault/:projectId/folders/shares` | Bearer (may share, 20/60s) | Grants time-bound folder share `{ environment, folderPath, email, permission, expiresAt, note? }` |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/external-links` | Bearer (may share) | Lists active/revoked external burn-after-reading links for a credential |
| `POST` | `/api/v1/vault/:projectId/secrets/:secretId/external-links` | Bearer (may share, 20/60s) | Creates one-time/view-capped public link `{ maxViews, expiresAt, pin?, note? }` (PIN hashed via bcrypt) |

### Recipient & Multi-Level Share Endpoints (`/api/v1/shares`)

Covers **Tenant (`TENANT`)**, **Project (`PROJECT`)**, **Environment (`ENVIRONMENT`)**, **Folder / Sub-Folder**, and **Single Credential** micro-shares (`READ` / `WRITE`, time-bound, zero privilege escalation):

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/shares/recipients` | Bearer (may share, 60/60s) | Keyword-searchable user directory (`?q=<keyword>&limit=150`) sorted with active organization members first and cross-org users below (excludes caller, logs `SHARE_RECIPIENTS_QUERY`) |
| `GET` | `/api/v1/shares/received` | Bearer (any authenticated user) | Lists active, unexpired individual credentials shared with caller (no org/project membership required) |
| `GET` | `/api/v1/shares/received/:shareId/value` | Bearer (60/60s) | Decrypts shared credential value (`lastAccessedAt` updated, audit logged `SHARE_ACCESS`) |
| `PUT` | `/api/v1/shares/received/:shareId/value` | Bearer (30/60s) | Updates shared credential value/payload if share permission is `WRITE` (creates new active version, audit logged `SHARE_UPDATE`) |
| `GET` | `/api/v1/shares/folders/received` | Bearer | Lists active folder & nested sub-folder shares granted to caller along with contained credential metadata |
| `GET` | `/api/v1/shares/folders/received/:folderShareId/secrets/:secretId/value` | Bearer (60/60s) | Decrypts a credential inside a shared folder/sub-folder (`FOLDER_SHARE_ACCESS`) |
| `PUT` | `/api/v1/shares/folders/received/:folderShareId/secrets/:secretId/value` | Bearer (30/60s) | Updates a credential inside a `WRITE` folder/sub-folder share (creates active version, logs `FOLDER_SHARE_WRITE`) |
| `POST` | `/api/v1/shares/scopes` | Bearer (may share, 30/60s) | Grants time-bound `TENANT`, `PROJECT`, or `ENVIRONMENT` scope share `{ scopeLevel, projectId?, environment?, email, permission, expiresAt, note? }` (`SCOPE_SHARE_CREATE`). `TENANT` needs the right for the whole organization |
| `GET` | `/api/v1/shares/scopes/received` | Bearer | Lists active Tenant, Project & Environment scope shares received by caller along with scoped credentials |
| `GET` | `/api/v1/shares/scopes/received/:scopeShareId/secrets/:secretId/value` | Bearer (60/60s) | Decrypts a credential inside a received scope share (`SCOPE_SHARE_ACCESS`) |
| `PUT` | `/api/v1/shares/scopes/received/:scopeShareId/secrets/:secretId/value` | Bearer (30/60s) | Updates a credential inside a `WRITE` scope share (creates active version, logs `SCOPE_SHARE_WRITE`) |
| `GET` | `/api/v1/shares/granted` | Bearer (may share) | Lists single credential micro-shares granted in the organization or in your projects (`?projectId=<optional>`) |
| `PATCH` | `/api/v1/shares/:shareId` | Bearer (may share) | Updates active micro-share (`permission`, `expiresAt`, `note`) and logs `SHARE_UPDATE` |
| `GET` | `/api/v1/shares/folders/granted` | Bearer (may share) | Lists folder & sub-folder shares granted in the organization or in your projects (`?projectId=<optional>`) |
| `PATCH` | `/api/v1/shares/folders/:folderShareId` | Bearer (may share) | Updates active folder/sub-folder share (`permission`, `expiresAt`, `note`) (`FOLDER_SHARE_UPDATE`) |
| `GET` | `/api/v1/shares/scopes/granted` | Bearer (may share) | Lists Tenant, Project & Environment scope shares granted in the organization, or the Project & Environment shares of your projects (`?projectId=<optional>`) |
| `PATCH` | `/api/v1/shares/scopes/:scopeShareId` | Bearer (may share) | Updates active scope share (`permission`, `expiresAt`, `note`) (`SCOPE_SHARE_UPDATE`) |
| `GET` | `/api/v1/shares/external/granted` | Bearer (may share) | Lists the external burn-after-reading links of the organization or of your projects (`?projectId=<optional>`) with `viewCount`, `maxViews`, `pinProtected`, `expiresAt` and `revokedAt` |
| `DELETE` | `/api/v1/shares/:shareId` | Bearer (may share) | Revokes individual micro-share |
| `DELETE` | `/api/v1/shares/folders/:folderShareId` | Bearer (may share) | Revokes folder / sub-folder share |
| `DELETE` | `/api/v1/shares/scopes/:scopeShareId` | Bearer (may share) | Revokes Tenant / Project / Environment scope share |
| `DELETE` | `/api/v1/shares/external/:linkId` | Bearer (may share) | Revokes external burn-after-reading share link |
| `POST` | `/api/v1/shares/revoke-user` | Bearer (may share) | Offboarding kill-switch revoking all Credential, Folder, and Scope shares for `{ userId \| email, reason? }` (`OFFBOARD_SHARES_REVOKED`). For somebody limited to some projects, it revokes only the shares there, and the audit entry names these projects as `onlyInProjects` |

### Public External Burn-After-Reading Drops (`/api/v1/public`)

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/public/share/:token` | Public (60/60s) | Returns real-time non-cached (`no-store`) share metadata (`credentialName`, `requiresPin`, `usedViews`, `remainingViews`, `maxViews`, `expiresAt`) without revealing secret |
| `POST` | `/api/v1/public/share/:token/reveal` | Public (15/60s) | Validates optional `{ pin }` (logging `EXTERNAL_LINK_PIN_FAILED` / `EXTERNAL_LINK_BLOCKED` on invalid PIN or exhausted/revoked links), atomically increments `viewCount`, decrypts value once (returning `viewNumber`, `maxViews`, `remainingViews`, `note`), and logs `EXTERNAL_LINK_ACCESS` |
| `POST` | `/api/v1/public/share/:token/acknowledge-close` | Public (30/60s) | Validates `{ copiedConfirmed: true }`, records `EXTERNAL_LINK_ACKNOWLEDGED` in the HMAC audit trail, and returns `{ viewCount, maxViews, remainingViews, expiresAt }` for the recipient Thank You receipt |

---

## 📜 7. Tamper-Evident Audit Trail, JIT Access & Webhooks (`/api/v1/organizations/:tenantId`)

### Audit Logs & Cryptographic Verification

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/audit` | Bearer (`AUDITOR` / `read_audit`) | Queries paginated audit logs (`?page=1&limit=25&scope=all\|org&projectId=&action=&actorType=&resourceType=&from=&to=`) — `scope=all` unifies accessible organizations + global (`tenantId: null`) security events — returning `data`, `pagination`, `hmacHash`, `tenant`, `actorName` (person, `Passport: …`, `Workload: …` or `Directory: …`), `actorEmail` (people only), and `chainStatus` |
| `GET` | `/api/v1/organizations/:tenantId/audit/verify` | Bearer (`AUDITOR` / `verify_audit`) | Recomputes canonical SHA-256 HMAC chain from genesis entry to validate zero tampering and logs `AUDIT_VERIFY` |
| `GET` | `/api/v1/organizations/:tenantId/audit/export` | Bearer (`AUDITOR` / `verify_audit`) | Downloads the entries that match the same filters as the list, newest first, as `.csv` or `.json` (`?format=csv\|json&limit=&scope=all\|org&projectId=&action=&actorType=&resourceType=&from=&to=`, 10/60s) and logs `AUDIT_EXPORT`. `limit` is at most, and by default, 100,000. The header `X-Left-Out` (in JSON also `leftOut`) says how many older entries did not fit. If the connection breaks off, the file is incomplete. With `scope=all`, `verify_audit` is needed in every organization whose log you may read, otherwise `403 AUDIT_EXPORT_NOT_ALLOWED` names the others |

### Just-In-Time (JIT) Access Requests

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/access-requests` | Bearer (`VIEWER`) | Lists JIT elevation requests in the organization |
| `POST` | `/api/v1/organizations/:tenantId/projects/:projectId/access-requests` | Bearer (`VIEWER`) | Requests temporary project role `{ requestedRole, durationHours, reason }` |
| `POST` | `/api/v1/organizations/:tenantId/access-requests/:requestId/review` | Bearer (`ADMIN` / `invite_users`) | Approves or denies request `{ decision: 'APPROVED' \| 'DENIED' }` |

### 🔔 Multi-Channel Security Alert Webhooks (`/api/v1/organizations/:tenantId/webhooks`)

Supports **9 native alert providers** — **Slack** (`SLACK`), **Google Chat** (`GOOGLE_CHAT`), **Discord** (`DISCORD`), **Microsoft Teams** (`MICROSOFT_TEAMS`), **PagerDuty** (`PAGERDUTY`), **Datadog** (`DATADOG`), **Mattermost** (`MATTERMOST`), **Telegram** (`TELEGRAM`), and **Custom Webhooks / SIEM** (`CUSTOM`). Auto-dispatches asynchronously on matching audit events:

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/organizations/:tenantId/webhooks` | Bearer (`ADMIN` / `manage_webhooks`) | Lists configured alert channels (`channelType`, `events`, `isActive`, `lastStatus`, `lastError`, `lastTriggeredAt`) |
| `POST` | `/api/v1/organizations/:tenantId/webhooks` | Bearer (`ADMIN` / `manage_webhooks`) | Creates alert channel `{ name, url, channelType?: "SLACK" \| "GOOGLE_CHAT" \| "DISCORD" \| "MICROSOFT_TEAMS" \| "PAGERDUTY" \| "DATADOG" \| "MATTERMOST" \| "TELEGRAM" \| "CUSTOM", events[], isActive? }` with SSRF validation and returns one-time `signingSecret` |
| `PATCH` | `/api/v1/organizations/:tenantId/webhooks/:webhookId` | Bearer (`ADMIN` / `manage_webhooks`) | Updates alert channel `name`, `url`, `channelType`, subscribed `events[]`, or `isActive` state (`WEBHOOK_UPDATE`) |
| `POST` | `/api/v1/organizations/:tenantId/webhooks/:webhookId/ping` | Bearer (`ADMIN` / `manage_webhooks`) | Sends channel-formatted test alert, records HTTP status / `lastError`, and audits `WEBHOOK_PING` (`name`, `channelType`) |
| `POST` | `/api/v1/organizations/:tenantId/webhooks/digest` | Bearer (`ADMIN` / `manage_webhooks`) | Scans overdue secret rotations + shares expiring `<48h`, dispatches `SECURITY_DIGEST` to active channels, and logs `SECURITY_DIGEST_SENT` |
| `POST` | `/api/v1/organizations/:tenantId/webhooks/preview` | Bearer (`ADMIN` / `manage_webhooks`) | Generates formatted sample payload & `X-InfraVault-*` headers without outbound HTTP dispatch (`WEBHOOK_PREVIEW`) |
| `DELETE` | `/api/v1/organizations/:tenantId/webhooks/:webhookId` | Bearer (`ADMIN` / `manage_webhooks`) | Deletes alert channel and audits `WEBHOOK_DELETE` (`name`, `channelType`) |

---

## 🤖 8. Machine Identities & Runtime Secret Injection

### Machine Identity Passports (`/api/v1/identities`)

| Method | Path | Auth / Rate Limit | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/identities/:tenantId/passports` | Bearer (`ADMIN` / `manage_identities`, 5/60s) | Provisions `{ name, projectId, scopes[], allowedIps[], expiresAt? }` for one project and returns raw `bv_...` token **ONCE** (`allowedIps` is mandatory while `REQUIRE_PASSPORT_IP_ALLOWLIST=true`) |
| `GET` | `/api/v1/identities/:tenantId/passports` | Bearer (`ADMIN` / `manage_identities`) | Lists active/revoked Machine Identities, scopes, and bound `allowedIps` |
| `GET` | `/api/v1/identities/:tenantId/passports/:identityId` | Bearer (`ADMIN` / `manage_identities`) | Fetches single Machine Identity metadata including `allowedIps` |
| `PATCH` | `/api/v1/identities/:tenantId/passports/:identityId` | Bearer (`ADMIN` / `manage_identities`) | Updates `allowedIps`, `scopes` or `name`, or binds an older passport to its `projectId` |
| `DELETE` | `/api/v1/identities/:tenantId/passports/:identityId` | Bearer (`ADMIN` / `manage_identities`) | Instant kill-switch revoking passport |

### Runtime Secret & Credential Endpoints (`/api/v1/projects` & `/api/v1/vault`)

Used by `scripts/iv-run.sh` and external apps via **either** `Authorization: Bearer <passportLoginJwt>` (from `POST /api/v1/auth/passport-login`) **or** `X-Passport-Token: bv_<token>`:

| Method | Path | Auth / Scope | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/projects/:projectId/environments/:environment/secrets` | Bearer / Passport (`read` scope, 120/60s) | Lists credentials in target project & environment (optional `?folderPath=`) |
| `GET` | `/api/v1/projects/:projectId/environments/:environment/secrets/:secretName/value` | Bearer / Passport (`read` scope, 60/60s) | Decrypts any credential (`value` + structured `payload`) in target project & environment (`?folderPath=&resolve=true`, `Cache-Control: no-store`) |
| `POST` | `/api/v1/projects/:projectId/environments/:environment/runtime-bundle` | Bearer / Passport (`read` scope, 30/60s) | Atomically decrypts & resolves all environment credentials in RAM in a single request (`{ folderPath?, resolve?, etag? }`), returns `{ projectId, environment, folderPath, etag, count, variables, credentials }` with `ETag` header, and supports `If-None-Match` (`304 Not Modified`, logs `RUNTIME_BUNDLE_FETCH` on initial/changed fetches). If two credentials give the same variable, the one that comes last by name, then by folder, counts. An answer of more than 32 MB is refused with `422 BUNDLE_TOO_LARGE`: load one folder at a time |
| `GET` | `/api/v1/vault/:projectId/secrets/:secretId/value` | Bearer / Passport (`read` scope, 60/60s) | Decrypts any credential by exact `secretId` (supports all 35 types & `?resolve=true`) |
| `POST` | `/api/v1/projects/:projectId/environments/:environment/secrets` | Bearer / Passport (`write` scope, 10/60s) | Creates credential in target project & environment |
| `PUT` | `/api/v1/projects/:projectId/environments/:environment/secrets/:secretName/rotate` | Bearer (project `EDITOR` with `rotate_secrets` or `manage_secrets`, 30/60s) | `{ newValue? }`: without it, encrypts the content again with a fresh DEK. With it, changes the value or the main field and keeps all others; `400` if the credential has no main field. No passports (`403 MACHINE_NOT_ALLOWED`) |
| `DELETE` | `/api/v1/projects/:projectId/environments/:environment/secrets/:secretName` | Bearer (project `ADMIN` with `delete_secrets`, 30/60s) | Soft-deletes secret. No passports (`403 MACHINE_NOT_ALLOWED`) |
| `GET` | `/api/v1/secrets/:tenantId/envs/:environment/secrets` | Bearer / Passport (`VIEWER`, 120/60s) | Legacy tenant-scoped list |
| `GET` | `/api/v1/secrets/:tenantId/envs/:environment/secrets/:secretName/value` | Bearer / Passport (`read` scope, 60/60s) | Legacy tenant-scoped plaintext retrieval with the same project checks; `409 AMBIGUOUS_SECRET` if the name exists in several projects you can read |

---

## ⚙️ 9. System Settings Engine & Telemetry (`/api/v1/system-settings`)

All runtime flags below live in PostgreSQL (`system_setting` table) and **hot-reload immediately in RAM** with zero container restarts:

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/system-settings/public` | Public *(expanded with DB-verified Bearer)* | Returns minimal pre-auth flags unauthenticated; full runtime policy flags + `clientIp` require a live DB-verified Bearer JWT |
| `GET` | `/api/v1/system-settings/info` | Platform administrator | Live diagnostics of the API, web app, PostgreSQL and Redis with table counts and security posture |
| `GET` | `/api/v1/system-settings` | Platform administrator | Lists all 90 `system_setting` rows grouped by `general`, `swagger`, `smtp`, `security`, `sessions`, `network`, `oidc`, `ldap`, `federation` (secrets masked) |
| `PUT` | `/api/v1/system-settings` | Platform administrator (30/60s) | Saves `{ settings: { KEY: value } }` to PostgreSQL (validating CIDR/IP & proxy rules, encrypting secrets with AES-256-GCM) and hot-reloads RAM. One invalid value or a `KEY` that does not exist gives `400`, and nothing is saved |
| `POST` | `/api/v1/system-settings/:key/reveal` | Platform administrator (20/60s) | Decrypts and reveals an encrypted system setting (audit logged `SYSTEM_SETTING_REVEAL`) |
| `POST` | `/api/v1/system-settings/test-smtp` | Platform administrator | Verifies active `SMTP_PROVIDER` connection (or dispatches a live test email when `{ to }` is provided) with full `SMTP_TEST` audit logging |
| `POST` | `/api/v1/system-settings/sessions/revoke-all-global` | Platform administrator (5/60s) | Emergency global session kill-switch requiring `{ confirmPhrase: "REVOKE ALL SESSIONS", keepCurrentSession?: boolean }`; revokes all active operator sessions, blacklists JTIs, increments `tokenEpoch`, and logs `SESSIONS_REVOKED_GLOBAL` |
| `POST` | `/api/v1/system-settings/maintenance/run` | Platform administrator (5/60s) | Executes Vault Trash auto-purge (`TRASH_RETENTION_DAYS`) and Audit Log retention pruning (`AUDIT_AUTO_PRUNE_ENABLED`) on demand (`MAINTENANCE_RUN_MANUAL`) |
| `POST` | `/api/v1/system-settings/backup/export` | Platform administrator, or `OWNER` for the own organization only (5/60s) | Exports scrypt + AES-256-GCM encrypted `.ivbackup.json` snapshot `{ passphrase }` (`>= 12` chars) and logs `SYSTEM_BACKUP_EXPORT` |
| `POST` | `/api/v1/system-settings/backup/restore` | Platform administrator (5/60s) | Decrypts & restores `{ passphrase, confirmPhrase: "RESTORE BACKUP", bundle }` of up to 64 MB onto live Master KEK (`SYSTEM_BACKUP_RESTORE`) |
| `POST` | `/api/v1/system-settings/kek/rewrap` | Platform administrator (5/60s) | Re-wraps DB secrets, versions, TOTP keys & settings from `{ previousMasterKeyHex }` onto live `ENCRYPTION_MASTER_KEY` (`KEK_REWRAP`) |
| `POST` | `/api/v1/system-settings/demo-data` | Platform administrator (5/60s) | Requires `{ confirmDemoLoad: true, confirmPhrase: "LOAD DEMO DATA" }` to prevent accidental seeding in production; creates 5 demo orgs, 15 projects, and 210+ typed credentials |
| `POST` | `/api/v1/system-settings/danger/clean-all-data` | Platform administrator (5/60s) | Requires 2-step confirmation `{ confirmStepOne: true, confirmPhrase: "DELETE ALL DATA", resetToFactory?: boolean }` to permanently wipe all org/vault/audit data |

### Managed `system_setting` Keys (90 Total)

- **General (`general`):** `APP_NAME`, `APP_BASE_URL`, `CORS_ORIGINS`, `ENABLE_CONSOLE_LOG`, `LOG_LEVEL`, `MAINTENANCE_BANNER_TEXT`
- **Swagger (`swagger`):** `ENABLE_SWAGGER`
- **SMTP (`smtp`):** `SMTP_PROVIDER` (`CUSTOM` | `AWS_SES` | `SENDGRID` | `MAILGUN` | `POSTMARK` | `GMAIL` | `MICROSOFT_365`), `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASS` *(encrypted)*, `SMTP_FROM`, `OTP_CONSOLE_FALLBACK`
- **Security (`security`):** `ALLOW_PASSWORD_LOGIN`, `ALLOW_OTP_LOGIN`, `REQUIRE_TOTP_2FA`, `OTP_EXPIRY_MINUTES`, `CLIPBOARD_CLEAR_SECONDS`, `AUDIT_RETENTION_DAYS`, `AUDIT_AUTO_PRUNE_ENABLED`, `TRASH_RETENTION_DAYS`, `DEFAULT_ROTATION_DAYS`, `ALLOW_EXTERNAL_SHARE_LINKS`, `REQUIRE_EXTERNAL_SHARE_PIN`, `MAX_EXTERNAL_SHARE_VIEWS`, `CREDENTIAL_EXPORT_MODE` (`ENCRYPTED_ONLY` | `ALLOW_PLAINTEXT` | `DISABLED`), `MAX_EXTERNAL_SHARE_HOURS`, `MAX_INTERNAL_SHARE_DAYS`, `MIN_PASSWORD_LENGTH`, `REQUIRE_STRONG_PASSWORD`, `MAX_FAILED_LOGIN_ATTEMPTS`, `LOCKOUT_MINUTES`, `ALLOW_SELF_JIT_APPROVAL`, `MAX_JIT_DURATION_HOURS`, `REQUIRE_PASSPORT_IP_ALLOWLIST`, `MAX_PASSPORT_TOKEN_TTL` (`15m` | `1h` | `4h` | `12h` | `24h`), `VAULT_READ_ONLY_MODE`, `ENABLE_SCHEDULED_SECURITY_DIGEST`
- **Session Management (`sessions`):** `ACCESS_TOKEN_TTL_MINUTES`, `SESSION_IDLE_TIMEOUT_MINUTES`, `SESSION_ABSOLUTE_TIMEOUT_HOURS`, `INVALIDATE_SESSIONS_ON_RESTART`, `MAX_ACTIVE_SESSIONS_PER_USER`
- **Network & IP Access (`network`):** `ENABLE_GLOBAL_IP_RESTRICTION`, `GLOBAL_ALLOWED_IPS` *(IPv4/IPv6 addresses & CIDR subnets)*, `TRUSTED_PROXIES`, `ALLOW_INTERNAL_WEBHOOK_URLS`
- **OIDC Single Sign-On (`oidc`):** `OIDC_ENABLED`, `OIDC_PROVIDER_NAME`, `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` *(encrypted)*, `OIDC_SCOPES`, `OIDC_PKCE_ENABLED`, `OIDC_GROUPS_CLAIM`, `OIDC_EMAIL_CLAIM`, `OIDC_NAME_CLAIM`, `OIDC_REQUIRE_VERIFIED_EMAIL`, `OIDC_AUTO_PROVISION`, `OIDC_AUTO_MERGE_EXISTING`, `OIDC_SKIP_LOCAL_TOTP`, `OIDC_ALLOWED_DOMAINS`, `OIDC_ALLOW_INTERNAL_ISSUER`, `OIDC_AUTH_ENDPOINT_OVERRIDE`, `OIDC_TOKEN_ENDPOINT_OVERRIDE`, `OIDC_JWKS_URI_OVERRIDE`, `OIDC_USERINFO_ENDPOINT_OVERRIDE`
- **LDAP / Active Directory (`ldap`):** `LDAP_ENABLED`, `LDAP_SERVER_URL`, `LDAP_STARTTLS`, `LDAP_TLS_REJECT_UNAUTHORIZED`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` *(encrypted)*, `LDAP_BASE_DN`, `LDAP_USER_FILTER`, `LDAP_EMAIL_ATTR`, `LDAP_NAME_ATTR`, `LDAP_GROUP_ATTR`, `LDAP_GROUP_BASE_DN`, `LDAP_AUTO_PROVISION`, `LDAP_AUTO_MERGE_EXISTING`, `LDAP_SYNC_GROUPS_ON_LOGIN`
- **Provisioning & Workloads (`federation`):** `SSO_AUTO_JOIN_ORGANIZATIONS`, `SCIM_ENABLED`, `SCIM_DEPROVISION_MODE` (`DISABLE` | `REMOVE_FROM_ORG`), `FEDERATION_ENABLED`, `FEDERATION_ALLOW_INTERNAL_JWKS`, `FEDERATION_MAX_TOKEN_TTL`

---

## 🗑️ 10. Unified Sidebar Recycle Bin (`/api/v1/recycle-bin`)

Centralized soft-delete recovery & irreversible purge endpoints enforcing strict component/category permissions (`OWNER` > `ADMIN` > `CustomRole` > `Project ADMIN/EDITOR`, with `AUDITOR` strictly read-only):

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/recycle-bin` | Bearer (60/60s, RBAC-filtered) | Lists deleted **Credentials**, **Projects**, **Environments**, **Folders**, **Org Members**, **Custom Roles**, and **Webhooks** within active org + category counts (`?type=&projectId=&search=`) |
| `POST` | `/api/v1/recycle-bin/:itemKind/:id/restore` | Bearer (`canRestore`, 30/60s) | Restores `{itemKind}` (`SECRET \| PROJECT \| VAULT_ENVIRONMENT \| VAULT_FOLDER \| ORG_MEMBER \| CUSTOM_ROLE \| WEBHOOK`), checks collisions, and logs `*_RESTORE` |
| `DELETE` | `/api/v1/recycle-bin/:itemKind/:id/purge` | Bearer (`canPurge`, 30/60s) | Permanently erases deleted entry (including orphan User accounts when no org memberships remain) and logs `*_PURGE` |
| `POST` | `/api/v1/recycle-bin/bulk-restore` | Bearer (20/60s) | Restores up to 5,000 `{ items: [{ itemKind, id }] }`, at most 100 of them other than credentials (`RECYCLE_BIN_BULK_RESTORE`, and one entry per item). A credential whose name is taken by now gets the ending `_restored_…` |
| `POST` | `/api/v1/recycle-bin/bulk-purge` | Bearer (20/60s) | Deletes the same number of items for good (`RECYCLE_BIN_BULK_PURGE`, and one entry per item) |
| `POST` | `/api/v1/recycle-bin/empty` | Bearer (5/60s, `canPurge` items) | Permanently purges all permitted items (optionally filtered by `{ itemKind }`) and logs `RECYCLE_BIN_EMPTY` |

---

## 🆔 11. Enterprise Federation, Role Mapping & SCIM 2.0 (`/api/v1/federation`, `/api/v1/scim/v2`)

### Identity Federation Management (`/api/v1/federation`)

| Method | Path | Auth / Permission | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/federation/presets` | Bearer | Returns OIDC presets (Arcane, Keycloak, Okta, Entra ID, Google, Pocket ID) & Workload Federation templates (GitHub Actions, GitLab CI, Kubernetes) |
| `POST` | `/api/v1/federation/oidc/test` | Bearer (Platform Admin) | Tests OIDC `.well-known/openid-configuration` discovery and fetches live JWKS key count |
| `POST` | `/api/v1/federation/ldap/test` | Bearer (Platform Admin) | Tests LDAP/AD service bind over LDAPS/StartTLS and optional user lookup |
| `GET` | `/api/v1/federation/:tenantId/role-mappings` | Bearer (`ADMIN` / `manage_roles`) | Lists claim/group → Role Mapping rules for an organization |
| `POST` | `/api/v1/federation/:tenantId/role-mappings` | Bearer (`ADMIN` / `manage_roles`, and the right to give the roles of the rule by hand), recent sign-in | Creates rule (`ANY \| OIDC \| LDAP \| SCIM`, `EXACT \| PREFIX \| CONTAINS \| REGEX`); logged `ROLE_MAPPING_CREATE` |
| `PATCH` / `DELETE` | `/api/v1/federation/:tenantId/role-mappings/:ruleId` | The same | Updates or deletes a Role Mapping rule. `PATCH` changes only what is sent |
| `POST` | `/api/v1/federation/:tenantId/role-mappings/simulate` | Bearer (`ADMIN` / `manage_roles`) | Dry-run claim & group evaluator returning matched rules and resolved Org/Custom/Project roles |
| `GET` / `POST` / `DELETE` | `/api/v1/federation/:tenantId/scim-tokens` | Bearer (`ADMIN` / `manage_identities`); issuing also needs a recent sign-in and the right to give the roles of all SCIM rules by hand | Lists, issues (with optional CIDR allowlist & expiry), or revokes org-scoped SHA-256 SCIM 2.0 Bearer tokens |
| `GET` / `POST` / `PATCH` / `DELETE` | `/api/v1/federation/:tenantId/policies` | Bearer (`ADMIN` / `manage_identities` + project scope delegation) | Manages Federated Workload Credential Policies (blocks temporary JIT users from minting permanent workload policies). In the list, `problem` says why a policy lets nobody in, for example because it is older than a rule; otherwise it is `null` |

### SCIM 2.0 Directory Provisioning (`/api/v1/scim/v2`)

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | SCIM Bearer (`scim_...`) | SCIM 2.0 RFC 7643/7644 capability discovery |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/api/v1/scim/v2/Users` *(and `/:id`)* | SCIM Bearer (`scim_...`) + CIDR allowlist | Tenant-isolated user lifecycle; `active: false` or `DELETE` immediately ends the sessions in this organization & all shares (`OFFBOARD_SHARES_REVOKED`). `GET /Users` can be filtered by `userName`, `externalId`, `emails.value` or `displayName`, `GET /Groups` by `displayName` or `externalId`, with `eq` |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/api/v1/scim/v2/Groups` *(and `/:id`)* | SCIM Bearer (`scim_...`) + CIDR allowlist | Groups of this organization with their members. Every change applies the rules with the source `SCIM` or `ANY` again, for joining and for leaving a group |
