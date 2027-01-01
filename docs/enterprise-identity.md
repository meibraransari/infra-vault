---
layout: default
title: OIDC SSO, LDAP, SCIM & Workloads
section: Access, Identity & Workloads
description: Complete setup and security guide for OpenID Connect SSO (PKCE S256), LDAP/Active Directory (LDAPS/StartTLS), Claim Role Mapping, SCIM 2.0 Provisioning, and Secretless CI/CD Workload Federation.
---

# 🆔 Enterprise Identity Federation: OIDC, LDAP, SCIM & Workloads

Connect corporate identity providers, synchronize directory groups automatically, map claims to RBAC roles, and authenticate CI/CD pipelines **without static tokens** under **Settings (`/settings`)** and **Access & Roles → Federation & SCIM (`/access?tab=federation`)**.

---

## 🆔 1. OpenID Connect (OIDC SSO with PKCE `S256`)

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
5. Save — the Sign-In screen immediately presents **`🆔 Sign in with <Provider>`**.

### 🔒 Enforcing SSO-Only Mode (Disable Password & OTP Logins)
Once OIDC SSO (or LDAP/AD) is enabled and configured:
1. Open **Settings → Security & Auth**.
2. Toggle **both `ALLOW_PASSWORD_LOGIN`** and **`ALLOW_OTP_LOGIN`** to **OFF**.
3. Save — the Sign-In screen removes local email/password/OTP forms and displays **only** **`🆔 Sign in with <Provider>`**, while `/api/v1/auth/login` and `/api/v1/auth/otp/send` reject local login attempts with HTTP `403` and audit them as `PASSWORD_LOGIN_BLOCKED` / `OTP_LOGIN_BLOCKED`.
   *(Zero-lockout guard: both can only be turned off by somebody who has just signed in through the identity provider or the directory, so it is proven that this way in works. The last working sign-in method cannot be turned off, and neither can its address or client be emptied.)*

> 🆘 **Identity provider down and nobody can sign in?** On the server, `docker compose exec api npm run admin -- allow-password-login` turns password sign-in on again. Restart the API afterwards: `docker compose restart api`.

### 🏢 Which Organization New People Join
Everybody who is signed in can create an organization and write role mapping rules in it. So that nobody can pull strangers into an organization of their own, a sign-in through OIDC or LDAP makes people members **only in the organization this installation was set up with**. For more organizations, enter their ids or slugs in **`SSO_AUTO_JOIN_ORGANIZATIONS`** (comma-separated, `*` for all). People who are members already get the roles of the rules in every organization they belong to.

### 🔗 Existing Accounts
| Situation | What Happens |
| :--- | :--- |
| An account with the same address has a password | Sign-in is refused (`OIDC_PREHIJACK_BLOCKED` / `LDAP_PREHIJACK_BLOCKED`): whoever created it could otherwise wait for its real owner. |
| `OIDC_AUTO_MERGE_EXISTING` / `LDAP_AUTO_MERGE_EXISTING` is on | The first sign-in connects the account and **removes its password**. Accounts with an authenticator have to enter its code first. Leave it off for LDAP if people can change the `mail` attribute of their own entry. |
| The person got a new account at the provider | `docker compose exec api npm run admin -- unlink-identity <email>` removes the old connection. |
| Provider or client was changed | Accounts are bound to issuer **and** subject (`sub`), so another provider that uses the same ids cannot open them. |

### 📱 Authenticator Codes and Confirming One's Identity
- An authenticator set up in Infra Vault is asked for after SSO and LDAP sign-ins as well. If the provider checks a second factor itself, turn on `OIDC_SKIP_LOCAL_TOTP`.
- Sensitive actions ask for a sign-in that is not older than 10 minutes. People without a password confirm with their authenticator, a code by email, or a new sign-in at the provider.

### Zero-Trust OIDC Defenses
- **CSRF & Replay Protection:** Single-use Redis `state`, constant-time `nonce` binding, and HttpOnly `SameSite=Lax` Login-CSRF browser cookie. The code the browser gets at the end is valid for 5 minutes, works once, and only in the browser that started the sign-in. After 5 wrong authenticator codes, the sign-in has to be started again.
- **Signature Hardening:** Accepts asymmetric JWKS algorithms only (`RS*`, `ES*`, `PS*`) — rejecting `alg: none` and symmetric `HS*` confusion attacks.
- **Anti-Pre-Hijacking:** Defaults (`OIDC_REQUIRE_VERIFIED_EMAIL=true`, `OIDC_AUTO_MERGE_EXISTING=false`) block silent takeover of existing password accounts by unverified external emails, alongside optional `OIDC_ALLOWED_DOMAINS` allowlisting.
- **SSRF Pinning:** Internal IdP URLs require explicit opt-in via `OIDC_ALLOW_INTERNAL_ISSUER=true`. Cloud metadata and reserved ranges stay closed even then.

---

## 🗂️ 2. Enterprise LDAP / Active Directory (LDAPS & StartTLS)

Authenticate directory users directly using Infra Vault's **zero-dependency ASN.1 BER LDAPv3 client** (supporting both encrypted `ldaps://` and `ldap://` with StartTLS):

### Configuration Guide (**Settings → LDAP / Active Directory**)

<!-- {% raw %} -->

| Setting | Example Value | Purpose |
| :--- | :--- | :--- |
| `LDAP_SERVER_URL` | `ldaps://dc01.corp.internal:636` | Primary directory host (`ldaps://` recommended) |
| `LDAP_STARTTLS` | `true` *(for `ldap://` on port 389)* | Upgrades plain LDAP connections to TLS before anything is sent. Leave it on: without it, the passwords of everybody cross the network in clear text |
| `LDAP_BIND_DN` | `cn=infravault-svc,ou=Services,dc=corp,dc=internal` | Service account DN used to search users |
| `LDAP_BIND_PASSWORD` | `••••••••` *(AES-256-GCM encrypted)* | Service account bind secret |
| `LDAP_BASE_DN` | `ou=Employees,dc=corp,dc=internal` | Search subtree root for user accounts |
| `LDAP_USER_FILTER` | `(&(objectClass=person)(sAMAccountName={{username}}))` | Login lookup filter (`{{username}}` is RFC 4515 escaped) |
| `LDAP_GROUP_BASE_DN` | `ou=SecurityGroups,dc=corp,dc=internal` | Optional base DN for POSIX `memberUid` secondary group queries |

<!-- {% endraw %} -->

Click **`🔌 Test LDAP Bind & Search`** in Settings to verify service bind and user/group resolution before enabling `LDAP_ENABLED=true`. Disabled, locked and expired Active Directory accounts and empty-password anonymous binds are automatically rejected. Failed attempts count towards the same lockout as passwords (`MAX_FAILED_LOGIN_ATTEMPTS`), so the directory cannot be used to guess passwords.

> 🛑 **Which addresses are possible:** Private networks need no extra setting here, because directories are usually there. Infra Vault never connects to cloud metadata (`169.254.169.254`) or reserved ranges, also when a host name leads there.

---

## 🎭 3. Claim / Group Role Mapping Rules & Dry-Run Simulator

Map `OIDC`, `LDAP`, `SCIM`, or `ANY` claim values directly to Infra Vault Organization Roles, Custom Roles, and Project Roles under **Access & Roles → Federation & SCIM**:

| Rule Field | Options / Example | Notes |
| :--- | :--- | :--- |
| **Provider Source** | `ANY` \| `OIDC` \| `LDAP` \| `SCIM` | Limits rule evaluation to selected auth channel |
| **Claim Path** | `groups` *(or `department`, `roles.app`)* | Supports top-level and dotted nested JSON claim paths |
| **Match Operator** | `EXACT` \| `PREFIX` \| `CONTAINS` \| `REGEX` | ReDoS-protected safe regex matcher |
| **Match Value** | `platform-sre` or `^devops-.*$` | Group or attribute value to match |
| **Assigned Target** | Org Role (`USER`/`AUDITOR`/`ADMIN`/`OWNER`), Custom Role, or Project Role | Only roles the author may give by hand too, so `OWNER` only by an `OWNER` |
| **Priority** | `100` | Decides only among rules that give equally strong roles: the lowest number wins |

### ⚖️ How Rules Are Evaluated
1. Of all matching rules, the **strongest role** counts, whatever their order.
2. A role somebody has **by hand** is only ever raised by a rule, never lowered.
3. A role that **came from a rule** follows the directory: it changes with the groups, and ends at the next sign-in or SCIM update after the person has left the group.
4. The last `OWNER` of an organization always keeps the role.
5. A temporary role (JIT) stays untouched, and a rule never makes temporary access permanent.

Creating, changing and deleting rules needs `manage_roles` and a recent sign-in (10 minutes), because a rule gives access without anybody looking. A paused rule stays paused when something else about it is changed.

> 🧪 **Dry-Run Claim Simulator:** Paste sample IdP claims (`{"groups": ["platform-sre", "qa-team"]}`) inside `/access?tab=federation` to preview exact rule matches and resulting roles **before** rolling out SSO to employees.

---

## 🔁 4. SCIM 2.0 Automated Directory Provisioning (`/api/v1/scim/v2`)

Automate employee onboarding, group sync, and instant offboarding from **Okta**, **Microsoft Entra ID**, or **Authentik**:

1. Turn on **`SCIM_ENABLED`** under **Settings**. Then, under **Access & Roles → Federation & SCIM**, issue an org-scoped **SCIM Bearer Token (`scim_...`)** with optional **CIDR IP Allowlist** and expiration date (tokens are stored SHA-256 hashed). This needs `manage_identities`, a recent sign-in, and the right to give by hand every role the SCIM rules would give.
2. Configure your IdP SCIM Connector:
   - **Base URL:** `https://<YOUR_PUBLIC_HOST>/api/v1/scim/v2`
   - **Auth:** Bearer Token (`scim_...`)
   - **Content-Type:** `application/scim+json`
3. Supported RFC 7643/7644 endpoints: `ServiceProviderConfig`, `ResourceTypes`, `Schemas`, `Users`, and `Groups`.
4. **Zero-Trust Offboarding & Isolation:**
   - Every SCIM token is locked to a single Organization (`Zero-BOLA` cross-org isolation + Platform Admin takeover protection).
   - Pushing `active: false` or `DELETE /Users/:id` immediately ends the sessions of the person in this organization and all their shares (`OFFBOARD_SHARES_REVOKED`). `SCIM_DEPROVISION_MODE` decides about the membership: `DISABLE` keeps it without any access, `REMOVE_FROM_ORG` moves it to the Recycle Bin.
   - A directory manages **only its own organization**: memberships in other organizations, the password and the authenticator of a person stay out of its reach. It can change name and address only of accounts it has created itself, and cannot remove the last `OWNER` or a platform administrator (`SCIM_USER_DEPROVISION_REFUSED`).
   - Groups give roles through the rules with the source `SCIM` or `ANY` and the claim `groups`.
5. **When an administrator leaves,** check the list of SCIM tokens and replace the ones they created. A token belongs to the connector, so it keeps working after its creator has left.

---

## 🤖 5. Secretless Federated Workload Credentials (`POST /api/v1/auth/federated-login`)

Eliminate static `bv_...` secrets in CI/CD runners by exchanging short-lived **GitHub Actions**, **GitLab CI**, or **Kubernetes ServiceAccount** OIDC JWTs directly for scoped Vault tokens:

### 1. Create a Workload Policy (`/access?tab=federation`)
- **Issuer URL & JWKS URI:** e.g., `https://token.actions.githubusercontent.com` & `https://token.actions.githubusercontent.com/.well-known/jwks`
- **Subject Pattern (`sub` glob):** e.g., `repo:acme-corp/payment-api:ref:refs/heads/main`
- **Audience (`aud`):** e.g., `https://vault.company.com`. Choose a value of your own, so that a token made for another service cannot be used here
- **Target Scope:** Bound Project, Allowed Environments (e.g. `production:read`), and optional Runner IP/CIDR allowlist. You can only give access you have yourself, in environments you may use.
- **Shared issuers** such as GitHub sign tokens for everybody in the world. For them, the subject pattern or a claim condition has to name your organization or repository: a pattern like `repo:*` is refused. This also holds for policies from before version 2.2.0: the page marks them as `REFUSED` and says why.

### 2. Exchange the OIDC JWT in CI/CD
```bash
# GitHub Actions: the job needs "permissions: id-token: write"
OIDC_ID_TOKEN=$(curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https%3A%2F%2Fvault.company.com" | jq -r .value)

VAULT_JWT=$(curl -fsS -X POST https://vault.company.com/api/v1/auth/federated-login \
  -H "Content-Type: application/json" \
  -d '{"policyId":"<POLICY_ID>","token":"'"$OIDC_ID_TOKEN"'"}' | jq -r .accessToken)

# Into a file only this user can read. Do not print it: job logs are kept.
umask 077
curl -fsS -X POST -H "Authorization: Bearer $VAULT_JWT" -o vault.json \
  https://vault.company.com/api/v1/projects/<PROJECT_ID>/environments/production/runtime-bundle
DB_PASSWORD=$(jq -r .variables.DB_PASSWORD vault.json) && rm -f vault.json
```
The page **Federation & SCIM** shows these commands for every policy, filled in for GitHub Actions, GitLab CI and Kubernetes.

> ⚠️ **Do not write secrets to `$GITHUB_ENV`.** GitHub prints that block in the log of every later step.

- Every exchange is recorded (`FEDERATED_TOKEN_EXCHANGE`), and so is every refusal with its reason (`FEDERATED_TOKEN_DENIED`).
- Pausing or deleting a policy, or turning off `FEDERATION_ENABLED` under **Settings**, also ends the access tokens that were already given out.
- People with temporary access (JIT) cannot create policies.
