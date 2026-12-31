---
layout: default
title: OIDC SSO, LDAP, SCIM & Workloads
section: Access, Identity & Workloads
description: Configure OpenID Connect SSO (PKCE S256), LDAP/Active Directory, SCIM 2.0 provisioning, claim Role Mapping, and Secretless CI/CD Workload Identity.
---

# 🪪 Enterprise Identity Federation: OIDC, LDAP, SCIM & Workloads

Configure enterprise single sign-on, directory sync, group-to-role mapping, and secretless CI/CD workload federation under **Settings (`/settings`)** and **Access & Roles → Federation & SCIM (`/access?tab=federation`)**.

---

## 🪪 1. OpenID Connect (OIDC SSO with PKCE `S256`)

Supports **Authentik**, **Keycloak**, **Okta**, **Microsoft Entra ID**, **Google Workspace**, **Pocket ID**, and any standards-compliant OpenID Provider:

1. Open **Settings → OIDC / SSO**.
2. Copy the **Redirect URI** (`https://<your-host>:8443/api/v1/auth/oidc/callback`) into your IdP with **Authorization Code + PKCE (`S256`)** enabled.
3. Configure `OIDC_ISSUER_URL`, `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET`, click **🔍 Test OIDC Discovery**, toggle **`OIDC_ENABLED=true`**, and Save.
4. The Sign-In screen now shows **🪪 Sign in with `<Provider>`**.

### Security Hardening Defaults
- Single-use Redis `state`, constant-time `nonce` binding, and HttpOnly `SameSite=Lax` Login-CSRF cookie.
- Asymmetric-only JWKS verification (`RS*`/`ES*`/`PS*` — rejects `alg: none` and symmetric `HS*` downgrade attacks).
- Anti-account-pre-hijacking: `OIDC_REQUIRE_VERIFIED_EMAIL=true` and `OIDC_AUTO_MERGE_EXISTING=false` block silent takeover by unverified or colliding third-party emails, plus optional `OIDC_ALLOWED_DOMAINS` restrictions.

---

## 🗂️ 2. Enterprise LDAP / Active Directory (LDAPS & StartTLS)

Zero-dependency ASN.1 BER LDAPv3 client built into Infra Vault API:

1. Open **Settings → LDAP / Active Directory**.
2. Configure `LDAP_SERVER_URL` (`ldaps://ad.company.com:636` or StartTLS `ldap://...`), `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD` *(encrypted at rest)*, `LDAP_BASE_DN`, and `LDAP_USER_FILTER`.
3. Click **🔌 Test LDAP Bind & Search** to validate connectivity and group lookup before enabling `LDAP_ENABLED`.
4. **Hardening:** RFC 4515 filter escaping prevents LDAP injection, empty-password anonymous binds are rejected, and Active Directory `userAccountControl` disabled flags are blocked automatically.

---

## 🎭 3. Claim / Group Role Mapping Rules & Live Simulator

Map incoming `OIDC`, `LDAP`, or `SCIM` attributes (`groups`, `department`, nested paths) cleanly to Infra Vault RBAC:

- **Operators:** `EXACT`, `PREFIX`, `CONTAINS`, or ReDoS-safe `REGEX`.
- **Targets:** Organization Role (`USER`, `AUDITOR`, `ADMIN`, or `OWNER` — `OWNER` rules editable only by Org Owners/Platform Admins), Custom Roles, and Project Roles.
- **🧪 Dry-Run Claim Simulator:** Paste sample IdP claims/groups inside `/access?tab=federation` to verify resolved roles before users sign in.

---

## 🔁 4. SCIM 2.0 Automated Directory Provisioning

Automate user & group lifecycle from Okta, Entra ID, or Authentik via `/api/v1/scim/v2`:

1. Under **`Access & Roles → Federation & SCIM`**, create a scoped **SCIM Token (`scim_...`)** with optional CIDR IP allowlist and expiry.
2. Connect your IdP to `/api/v1/scim/v2/Users` and `/api/v1/scim/v2/Groups` (`application/scim+json`).
3. **Security Guarantees:** SHA-256 hashed bearer tokens, strict tenant isolation (zero cross-org BOLA), Platform Admin takeover protection, push-group role re-evaluation, and instant deprovisioning (`active: false` / `DELETE` immediately terminates active `UserSession`s and revokes all `OFFBOARD_SHARES_REVOKED` micro-shares).

---

## 🤖 5. Secretless Federated Workload Credentials (`CI/CD OIDC`)

Exchange external short-lived OIDC JWTs (**GitHub Actions**, **GitLab CI**, **Kubernetes ServiceAccounts**) for scoped Infra Vault runtime tokens **without storing static `bv_...` secrets**:

1. Create a **Federated Identity** in `/access?tab=federation` binding:
   - **Issuer URL** (e.g., `https://token.actions.githubusercontent.com`) & **JWKS URI**
   - **Expected `sub` / Subject Pattern** (e.g., `repo:org/payment-service:ref:refs/heads/main`) & **Audience (`aud`)**
   - **Target Project, Allowed Environments, and Optional IP/CIDR Allowlist**
2. In your pipeline, call `POST /api/v1/auth/federated-login` with `{ token: "<external OIDC JWT>", policyId: "<id>" }` (or `projectId`) to receive a short-lived scoped runtime bearer token (`15m`–`MAX_PASSPORT_TOKEN_TTL`), then fetch `POST /api/v1/projects/:projectId/environments/:environment/runtime-bundle`!
