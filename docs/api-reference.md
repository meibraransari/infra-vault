---
layout: default
title: Complete REST API Reference
section: Operations, Reference & Support
description: Full REST API endpoint reference, authentication vectors, Traefik gateway limits, headers, status codes, and payload contracts for Infra Vault v2.
---

# 🔌 Complete REST API Reference

- **Base URL (Local):** `https://localhost:8443/api/v1`
- **Base URL (Production):** `https://<your-domain>/api/v1`
- **Interactive Swagger UI:** `/api-docs/` or `/docs` *(authentication required; `401` if unauthenticated)*
- **OpenAPI Spec JSON:** `/api-docs/swagger.json`

---

## 🔑 Authentication, Headers & Limits

| Method | Header | Scope |
| :--- | :--- | :--- |
| **Human Operator JWT** | `Authorization: Bearer <token>` | Validated against PostgreSQL `User`, `UserSession`, `UserTenant`, `CustomRole`, and `BuiltinRoleOverride` |
| **Machine Passport** | `X-Passport-Token: bv_<token>` | Restricted exclusively to runtime endpoints (`403 MACHINE_NOT_ALLOWED` elsewhere) |
| **Refresh Cookie CSRF** | `X-InfraVault-CSRF: 1` | Required on cookie-authenticated session endpoints (`/auth/refresh`, `/auth/logout`) |

- **Sensitive Re-Auth Guard:** High-risk actions return `403 REAUTH_REQUIRED` if last password/TOTP check is > 10 minutes old (`/auth/reauthenticate`).
- **Gateway & API Payload Caps:** JSON requests max **1 MB** / **20,000 values** (`413`), uncompressed UTF-8 (`415`); Traefik enforces **2 MB** default (`12 MB` imports, **64 MB** backup restore), `100 req/s` (`burst: 500`), `300` concurrent requests (`429`), and **`404`** for unlisted `Host` headers.

---

## 📚 Endpoint Groups

### 1. Health & Docs
| Method | Endpoint | Auth | Notes |
| :--- | :--- | :--- | :--- |
| `GET` | `/health` / `/api/v1/health` | Public | Returns `{"status":"OK"}` |
| `GET` | `/gateway-health` | Public | Traefik `ping@internal` check (`200 OK`) |
| `GET` | `/api-docs/`, `/docs`, `/api-docs/swagger.json` | Bearer / Passport / Docs Cookie | Auth-protected OpenAPI docs |

### 2. Auth, MFA, Federation & Sessions (`/api/v1/auth`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/setup-status` | Checks whether initial Owner exists |
| `POST` | `/register` | Registers first Owner with one-time `setupToken` |
| `POST` | `/otp/send`, `/login`, `/totp/enroll-complete` | Email OTP / Password + TOTP / forced QR enrollment |
| `GET` / `POST` | `/oidc/login`, `/oidc/callback`, `/oidc/exchange`, `/ldap/login` | Enterprise OIDC PKCE SSO & LDAP/AD sign-in |
| `POST` | `/passport-login`, `/workload-login` | Exchange `bv_...` Passport or external CI OIDC JWT for scoped bearer token |
| `GET` / `PATCH` | `/me`, `/profile`, `/profile/avatar` | Active orgs/permissions (`A → Z`), profile & raster avatar upload |
| `POST` | `/switch-tenant`, `/refresh`, `/logout`, `/sessions/revoke-all` | Org switch, HttpOnly refresh rotation, and self-session management |
| `POST` | `/change-password`, `/reauthenticate`, `/recovery-codes/regenerate`, `/totp/setup` | Password rotation, 10m re-auth, recovery codes & TOTP setup |

### 3. Organizations, Members, Roles & Sessions (`/api/v1/organizations`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `POST` / `PATCH` / `DELETE` | `/`, `/:tenantId`, `/:tenantId/avatar` | Org CRUD sorted `A → Z` + avatar upload |
| `GET` | `/:tenantId/analytics` | Org Analytics Dashboard metrics |
| `GET` / `POST` / `PATCH` / `DELETE` | `/:tenantId/members`, `/:tenantId/members/:userId` | Member management + `mustChangePassword` provisioning |
| `GET` | `/:tenantId/member-candidates` | Searchable `A → Z` non-member candidates scoped strictly to caller-managed orgs |
| `PUT` | `/:tenantId/members/:userId/permissions` | Assign per-user `{ grantedPermissions, revokedPermissions }` |
| `POST` | `/:tenantId/members/:userId/reset-password` | Force password reset + revoke prior sessions |
| `GET` / `DELETE` / `POST` | `/:tenantId/sessions`, `/:tenantId/sessions/:sessionId`, `/:tenantId/sessions/user/:userId/kick-all` | Live session visibility & RBAC hierarchy kickout |
| `GET` / `POST` / `PATCH` / `DELETE` | `/:tenantId/roles`, `/:tenantId/builtin-roles/:roleKey` | Custom roles & built-in role customization |

### 4. Projects, Environment Roles, JIT & Passports (`/api/v1/organizations/:tenantId/projects`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `POST` / `PATCH` / `DELETE` | `/` & `/:projectId` | Project lifecycle (`A → Z` sorted) |
| `GET` / `PUT` / `PATCH` / `DELETE` | `/:projectId/members`, `/:projectId/members/:userId` | Project roles + `allowedEnvironments` (`Environment Role`) |
| `GET` / `POST` | `/:projectId/jit`, `/jit/:requestId/approve`, `/jit/:requestId/deny` | JIT temporary access requests & dual-control review |
| `GET` / `POST` / `PATCH` / `DELETE` | `/:projectId/passports`, `/:projectId/passports/:passportId` | Machine Identity Passports + IP/CIDR allowlist binding |

### 5. Vault Explorer, Versioning & Transfers (`/api/v1/vault`, `/api/v1/transfers`)
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `POST` / `PATCH` / `DELETE` | `/:projectId/environments`, `/:projectId/folders`, `/:projectId/folders/rename` | Environments, protection locks & nested folder hierarchy |
| `GET` / `POST` / `PUT` / `DELETE` | `/:projectId/secrets`, `/:projectId/secrets/:id`, `/:projectId/secrets/:id/value` | Encrypted CRUD + RAM decryption (`?resolve=true`) + bulk actions |
| `GET` / `POST` | `/:projectId/secrets/:id/versions`, `/:projectId/secrets/:id/versions/:v/activate`, `/:projectId/secrets/ssh-keygen` | Sequential version inspection/rollback & Ed25519 keygen |
| `GET` | `/:projectId/diff`, `/:projectId/inventory`, `/:projectId/runtime-bundle` | Env Diff Matrix, Metadata CSV & `ETag`-cached runtime bundle |
| `POST` | `/transfers/import/preview`, `/transfers/import`, `/transfers/export` | Dry-run preview, atomic 5,000-row import & passphrase `.ivenc` / CSV / JSON / `.env` export |

### 6. Micro-Sharing, External Burn Links & Recycle Bin
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/shares/recipients`, `/shares/overview`, `/shares/preview` | Keyword user picker, active shares & effective scope preview |
| `POST` / `PATCH` / `DELETE` | `/vault/:projectId/secrets/:id/shares`, `/vault/:projectId/folders/shares`, `/shares/scopes` | Grant/edit/revoke 6-tier shares + inline `WRITE` updates |
| `POST` / `GET` / `DELETE` | `/vault/:projectId/secrets/:id/external-links`, `/public/share/:token` | Create, revoke & consume PIN-protected Burn-After-Reading drops |
| `GET` / `POST` / `DELETE` | `/recycle-bin`, `/recycle-bin/restore`, `/recycle-bin/purge`, `/recycle-bin/empty` | Unified Recycle Bin list, restore, batch purge & empty |

### 7. Federation, SCIM 2.0, Audit, Webhooks, Settings & System Info
| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` / `POST` / `PATCH` / `DELETE` | `/federation/:tenantId/rules`, `/federation/:tenantId/scim-tokens`, `/federation/:tenantId/workloads`, `/scim/v2/*` | Role mappings, SCIM 2.0 provisioning & Workload Federation |
| `GET` / `POST` | `/audit`, `/audit/verify`, `/audit/export` | HMAC audit queries, cryptographic chain check & filtered exports |
| `GET` / `POST` / `PATCH` / `DELETE` | `/webhooks`, `/webhooks/:id/test`, `/alerts/security-digest` | 9-provider alert channels, testing & Security Digest |
| `GET` / `PUT` / `POST` | `/system-settings`, `/system-settings/smtp/test`, `/system-settings/sessions/revoke-all-global`, `/system-settings/backup/export`, `/system-settings/backup/restore`, `/system-info` | Hot-reloaded DB settings, global session purge, `.ivbackup.json` snapshots & live telemetry |
