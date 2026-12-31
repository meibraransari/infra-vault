---
layout: default
title: OIDC SSO, LDAP, SCIM & Workloads
section: Access, Identity & Workloads
description: Complete setup and security guide for OpenID Connect SSO (PKCE S256), LDAP/Active Directory (LDAPS/StartTLS), Claim Role Mapping, SCIM 2.0 Provisioning, and Secretless CI/CD Workload Federation.
---

# 🪪 Enterprise Identity Federation: OIDC, LDAP, SCIM & Workloads

Connect corporate identity providers, synchronize directory groups automatically, map claims to RBAC roles, and authenticate CI/CD pipelines **without static tokens** under **Settings (`/settings`)** and **Access & Roles → Federation & SCIM (`/access?tab=federation`)**.

---

## 🪪 1. OpenID Connect (OIDC SSO with PKCE `S256`)

Infra Vault supports Authorization Code + PKCE (`S256`) across **Authentik**, **Keycloak**, **Okta**, **Microsoft Entra ID**, **Google Workspace**, **Pocket ID**, and any standard OpenID Connect provider.

### Step-by-Step Setup
1. Open **Settings → OIDC / SSO**.
2. Register this **Redirect URI** in your Identity Provider *(replace with your `PUBLIC_URL`)*:
   ```text
   https://<YOUR_PUBLIC_HOST>/api/v1/auth/oidc/callback
   ```
   *(Enable Authorization Code grant + PKCE `S256`; request scopes `openid profile email`, plus `groups` if using Role Mapping.)*
3. Fill in **`OIDC_PROVIDER_NAME`**, **`OIDC_ISSUER_URL`**, **`OIDC_CLIENT_ID`**, **`OIDC_CLIENT_SECRET`**, and optional **`OIDC_GROUPS_CLAIM`** (e.g. `groups`).
4. Click **`🔍 Test OIDC Discovery`** to confirm `.well-known/openid-configuration` discovery and live JWKS key loading before flipping **`OIDC_ENABLED=true`**. *(A 1-click **Google Workspace** preset button fills `https://accounts.google.com` and `openid email profile` automatically.)*
5. Save — the Sign-In screen immediately presents **`🪪 Sign in with <Provider>`**.

### 🔒 Enforcing SSO-Only Mode (Disable Password & OTP Logins)
Once OIDC SSO (or LDAP/AD) is enabled and configured:
1. Open **Settings → Security & Auth**.
2. Toggle **both `ALLOW_PASSWORD_LOGIN`** and **`ALLOW_OTP_LOGIN`** to **OFF**.
3. Save — the Sign-In screen removes local email/password/OTP forms and displays **only** **`🪪 Sign in with <Provider>`**, while `/api/v1/auth/login` and `/api/v1/auth/otp/send` reject local login attempts with HTTP `403` and audit them as `PASSWORD_LOGIN_BLOCKED` / `OTP_LOGIN_BLOCKED`.
   *(Zero-lockout guard: Infra Vault prevents disabling both Password and OTP unless OIDC SSO or LDAP/AD is enabled and configured, and prevents turning off your last active login method while local logins are disabled.)*

### Zero-Trust OIDC Defenses
- **CSRF & Replay Protection:** Single-use Redis `state`, constant-time `nonce` binding, and HttpOnly `SameSite=Lax` Login-CSRF browser cookie.
- **Signature Hardening:** Accepts asymmetric JWKS algorithms only (`RS*`, `ES*`, `PS*`) — rejecting `alg: none` and symmetric `HS*` confusion attacks.
- **Anti-Pre-Hijacking:** Defaults (`OIDC_REQUIRE_VERIFIED_EMAIL=true`, `OIDC_AUTO_MERGE_EXISTING=false`) block silent takeover of existing password accounts by unverified external emails, alongside optional `OIDC_ALLOWED_DOMAINS` allowlisting.
- **SSRF Pinning:** Internal IdP URLs require explicit opt-in via `OIDC_ALLOW_INTERNAL_ISSUER=true`.

---

## 🗂️ 2. Enterprise LDAP / Active Directory (LDAPS & StartTLS)

Authenticate directory users directly using Infra Vault's **zero-dependency ASN.1 BER LDAPv3 client** (supporting both encrypted `ldaps://` and `ldap://` with StartTLS):

### Configuration Guide (**Settings → LDAP / Active Directory**)

| Setting | Example Value | Purpose |
| :--- | :--- | :--- |
| `LDAP_SERVER_URL` | `ldaps://dc01.corp.internal:636` | Primary directory host (`ldaps://` recommended) |
| `LDAP_USE_STARTTLS` | `false` *(or `true` on port 389)* | Upgrades plain LDAP connections to TLS |
| `LDAP_BIND_DN` | `cn=infravault-svc,ou=Services,dc=corp,dc=internal` | Service account DN used to search users |
| `LDAP_BIND_PASSWORD` | `••••••••` *(AES-256-GCM encrypted)* | Service account bind secret |
| `LDAP_BASE_DN` | `ou=Employees,dc=corp,dc=internal` | Search subtree root for user accounts |
| `LDAP_USER_FILTER` | `(&(objectClass=person)(sAMAccountName={{username}}))` | Login lookup filter (`{{username}}` is RFC 4515 escaped) |
| `LDAP_GROUP_BASE_DN` | `ou=SecurityGroups,dc=corp,dc=internal` | Optional base DN for POSIX `memberUid` secondary group queries |

Click **`🔌 Test LDAP Bind & Search`** in Settings to verify service bind and user/group resolution before enabling `LDAP_ENABLED=true`. Disabled Active Directory accounts (`userAccountControl & 2`) and empty-password anonymous binds are automatically rejected.

---

## 🎭 3. Claim / Group Role Mapping Rules & Dry-Run Simulator

Map `OIDC`, `LDAP`, `SCIM`, or `ANY` claim values directly to Infra Vault Organization Roles, Custom Roles, and Project Roles under **Access & Roles → Federation & SCIM**:

| Rule Field | Options / Example | Notes |
| :--- | :--- | :--- |
| **Provider Source** | `ANY` \| `OIDC` \| `LDAP` \| `SCIM` | Limits rule evaluation to selected auth channel |
| **Claim Path** | `groups` *(or `department`, `roles.app`)* | Supports top-level and dotted nested JSON claim paths |
| **Match Operator** | `EXACT` \| `PREFIX` \| `CONTAINS` \| `REGEX` | ReDoS-protected safe regex matcher |
| **Match Value** | `platform-sre` or `^devops-.*$` | Group or attribute value to match |
| **Assigned Target** | Org Role (`USER`/`AUDITOR`/`ADMIN`/`OWNER`), Custom Role, or Project Role | Creating/editing `OWNER` mappings is restricted strictly to Org `OWNER`s / Platform Admins |

> 🧪 **Dry-Run Claim Simulator:** Paste sample IdP claims (`{"groups": ["platform-sre", "qa-team"]}`) inside `/access?tab=federation` to preview exact rule matches and resulting roles **before** rolling out SSO to employees.

---

## 🔁 4. SCIM 2.0 Automated Directory Provisioning (`/api/v1/scim/v2`)

Automate employee onboarding, group sync, and instant offboarding from **Okta**, **Microsoft Entra ID**, or **Authentik**:

1. Under **Access & Roles → Federation & SCIM**, issue an org-scoped **SCIM Bearer Token (`scim_...`)** with optional **CIDR IP Allowlist** and expiration date (tokens are stored SHA-256 hashed).
2. Configure your IdP SCIM Connector:
   - **Base URL:** `https://<YOUR_PUBLIC_HOST>/api/v1/scim/v2`
   - **Auth:** Bearer Token (`scim_...`)
   - **Content-Type:** `application/scim+json`
3. Supported RFC 7643/7644 endpoints: `ServiceProviderConfig`, `ResourceTypes`, `Schemas`, `Users`, and `Groups`.
4. **Zero-Trust Offboarding & Isolation:**
   - Every SCIM token is locked to a single Organization (`Zero-BOLA` cross-org isolation + Platform Admin takeover protection).
   - Pushing `active: false` or `DELETE /Users/:id` immediately revokes all active `UserSession`s, purges `OFFBOARD_SHARES_REVOKED` micro-shares, and blocks future sign-in (`SUSPEND` or `DELETE` mode).

---

## 🤖 5. Secretless Federated Workload Credentials (`POST /api/v1/auth/federated-login`)

Eliminate static `bv_...` secrets in CI/CD runners by exchanging short-lived **GitHub Actions**, **GitLab CI**, or **Kubernetes ServiceAccount** OIDC JWTs directly for scoped Vault tokens:

### 1. Create a Workload Policy (`/access?tab=federation`)
- **Issuer URL & JWKS URI:** e.g., `https://token.actions.githubusercontent.com` & `https://token.actions.githubusercontent.com/.well-known/jwks`
- **Subject Pattern (`sub` glob):** e.g., `repo:acme-corp/payment-api:ref:refs/heads/main`
- **Audience (`aud`):** e.g., `https://vault.company.com`
- **Target Scope:** Bound Project, Allowed Environments (e.g. `production:read`), and optional Runner IP/CIDR allowlist.

### 2. Exchange the OIDC JWT in CI/CD
```bash
# Example inside GitHub Actions (with `id-token: write` permission):
VAULT_JWT=$(curl -fsS -X POST https://vault.company.com/api/v1/auth/federated-login \
  -H "Content-Type: application/json" \
  -d "{\"token\":\"${GITHUB_OIDC_TOKEN}\",\"policyId\":\"<POLICY_ID>\"}" \
  | node -e "console.log(JSON.parse(require('fs').readFileSync(0,'utf8')).accessToken)")

# Fetch atomic runtime bundle directly into memory:
curl -fsS -X POST https://vault.company.com/api/v1/projects/<PROJECT_ID>/environments/production/runtime-bundle \
  -H "Authorization: Bearer ${VAULT_JWT}"
```
*(Temporary JIT users are blocked from minting permanent workload policies.)*
