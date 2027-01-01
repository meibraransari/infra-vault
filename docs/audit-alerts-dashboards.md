---
layout: default
title: Audit Logs, Dashboards & Alerts
section: Operations, Reference & Support
description: Explore the Executive Control-Plane Dashboard, 10 In-Page Analytics Dashboards, HMAC-SHA256 audit chains with Source IPs, 9 native SSRF-safe Alert Providers, and System Info.
---

# 📜 Forensic Audit Logs, Dashboards & 9-Provider Alerts

---

## 📊 1. Executive & Per-Page Analytics Dashboards (`/dashboard`, `?tab=dashboard`)

### Executive Control-Plane Dashboard (`/dashboard`)
Aggregates real-time telemetry across every organization you can access:
- **📈 KPI Cards & Sparklines:** Secrets count, active shares, active live sessions, TOTP 2FA enrollment rate, overdue credential rotations, and 30-day bulk export/import transfer activity.
- **🛡️ Security & Governance Posture Matrix:** Displays a live **Readiness Score (%)** alongside live status of TOTP enforcement, Incident Freeze, Passport IP/TTL caps, JIT dual-control, Trash retention, and Security Digest scheduling.
- **⚡ Action Needed Triage Badges:** Instant jump pills surfacing overdue rotations, failing alert webhooks, pending JIT approval requests, shares expiring `<48h`, and Machine Passports expiring `<7d`.
- **📉 Interactive Charts:** 14-day Multi-Series Activity Trend (writes, decrypted reads, shares, security alerts), Category & Auth Method Donut Charts, Environment distribution, Top Audited Actions, and **🌐 Top Source IPs**.

### 10 In-Page Analytics Dashboards (`?tab=dashboard`)
Every core workspace page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Recycle Bin**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, and **Profile**) includes an interactive **`📊 Dashboard`** header tab tailored specifically to that module's live metrics (while preserving both **Card View** and **Row View** layouts).

---

## 📜 2. Tamper-Evident HMAC-SHA256 Audit Logs (`/audit`)

Every action across Infra Vault appends an immutable row cryptographically chained (`previousHash` + `entryHash`) with `HMAC-SHA256` and stamped automatically with **`AuditLog.ip_address` (`🌐 Source IP`)**.

- **🚫 No Refusal Goes Unnoticed:** Every request of a signed-in person or machine that is refused for lack of a right is recorded with the reason, the method and the address: `RBAC_DENIED`, or a more exact event such as `ENV_SCOPE_DENIED`, `PASSPORT_ACCESS_DENIED` or `MEMBER_CHANGE_DENIED`.
- **🤖 Machines by Name:** Entries say `Passport: …`, `Workload: …` or `Directory: …` instead of showing only an id.
- **🔎 From Entry to Connection:** `metadata.requestId` is the `X-Request-Id` of the answer and is also in the access log of the gateway. Clients cannot choose it.

### Forensic Capabilities
- **Audit Scope Switcher:** Toggle between **`🌐 All Orgs & Global System`** *(Platform Admins / Org Owners)* and **`🏢 Active Org Chain`**.
- **Cross-Org Share Mirroring:** Decrypting or writing a credential shared from another organization via **Shared With Me (`/shares`)** writes correlated audit events into **both** the owning organization's chain and the accessor's active organization so shared access is never invisible.
- **Cryptographic Chain Verification (`POST /api/v1/audit/verify`):** Click **Verify HMAC Chain** anytime to validate hashes from genesis to tip and detect unauthorized database edits or gaps.
- **Auto-Fit & Resizable Forensic Table:** Drag column dividers freely (persisted per operator in `localStorage`), double-click or click **`↺ Auto-Fit Columns`** to fit naturally, expand inline metadata details (`View Details` / `Hide Details` or **Expand All**), filter by action/actor/target/date, paginate `25/50/100`, or export up to **100,000** filtered rows as CSV/JSON (`All Orgs` export requires `verify_audit` across all accessible orgs).

### Complete Audited Event Categories

| Domain | Tracked Actions |
| :--- | :--- |
| **Vault & Transfers** | `CREATE`, `LIST`, `ACCESS_VALUE`, `UPDATE`, `ROTATE`, `VERSION_ACTIVATE`, `DELETE`, `SSH_KEYGEN`, `ENV_*`, `FOLDER_*`, `VAULT_DIFF`, `BULK_IMPORT`, `CREDENTIAL_IMPORT_PREVIEW`, `CREDENTIAL_IMPORT`, `CREDENTIAL_IMPORT_DENIED`, `CREDENTIAL_EXPORT`, `CREDENTIAL_EXPORT_DENIED`, `VAULT_INVENTORY_EXPORT`, `RUNTIME_BUNDLE_FETCH` |
| **Recycle Bin** | `SECRET_RESTORE`, `SECRET_PURGE`, `SECRET_TRASH_AUTO_PURGE`, `VAULT_TRASH_LIST`, `*_RESTORE`, `*_PURGE`, `RECYCLE_BIN_BULK_RESTORE`, `RECYCLE_BIN_BULK_PURGE`, `RECYCLE_BIN_EMPTY` |
| **Sharing & Burn Drops** | `SHARE_*`, `SHARES_VIEW_RECEIVED`, `SHARE_RECIPIENTS_QUERY`, `FOLDER_SHARE_*`, `SCOPE_SHARE_*`, `OFFBOARD_SHARES_REVOKED`, `EXTERNAL_LINK_*`, `EXTERNAL_LINK_ACKNOWLEDGED`, `EXTERNAL_LINK_BLOCKED`, `EXTERNAL_LINK_DISABLED_BLOCKED`, `EXTERNAL_LINK_PIN_FAILED` |
| **Auth, Sessions & 2FA** | `LOGIN`, `LOGOUT`, `LOGIN_FAILED`, `LOGIN_LOCKED`, `OTP_SEND`, `OTP_LOGIN_BLOCKED`, `PASSWORD_LOGIN_BLOCKED`, `PASSWORD_CHANGE`, `REAUTHENTICATED`, `REAUTHENTICATION_FAILED`, `RECOVERY_CODES_REGENERATE`, `TOTP_*`, `SESSION_REFRESH_REUSE` *(stolen refresh token)*, `SESSION_CONCURRENCY_EVICT`, `SESSION_KICK`, `SESSION_KICK_USER_ALL`, `SESSIONS_REVOKED_ALL`, `SESSIONS_REVOKED_GLOBAL`, `SESSIONS_INVALIDATED_ON_RESTART`, `SWAGGER_DOCS_ACCESS` |
| **RBAC & JIT** | `MEMBER_*`, `MEMBER_PERMISSIONS_UPDATE`, `MEMBER_CHANGE_DENIED`, `ROLE_*`, `BUILTIN_ROLE_*`, `PROJECT_*`, `ORG_*`, `JIT_*`, `JIT_DURATION_EXCEEDED`, `JIT_SELF_APPROVAL_DENIED`, `ENV_SCOPE_DENIED`, `RBAC_DENIED`, `PLATFORM_ADMIN_GRANTED`, `PLATFORM_ADMIN_REVOKED` |
| **SSO, LDAP, SCIM & Role Mapping** | `OIDC_LOGIN_FAILED`, `OIDC_USER_PROVISIONED`, `OIDC_ACCOUNT_LINKED`, `OIDC_PREHIJACK_BLOCKED`, `OIDC_UNVERIFIED_EMAIL_BLOCKED`, the same for `LDAP_*`, `LOGIN_BLOCKED_DEPROVISIONED`, `ROLE_MAPPING_*` *(`ROLE_MAPPING_APPLIED`: a rule changed the roles of a person)*, `SCIM_USER_*`, `SCIM_GROUP_*`, `SCIM_TOKEN_*`, `SCIM_TOKEN_REJECTED`, `SCIM_IP_REJECTED`, `SCIM_PREHIJACK_BLOCKED`, `SCIM_USER_DEPROVISION_REFUSED` |
| **Keyless Workloads** | `FEDERATED_POLICY_*`, `FEDERATED_TOKEN_EXCHANGE`, `FEDERATED_TOKEN_DENIED` |
| **Passports & Operations** | `PASSPORT_LOGIN`, `PASSPORT_LOGIN_FAILED`, `PASSPORT_IP_DENIED`, `PASSPORT_IP_ALLOWLIST_REQUIRED`, `PASSPORT_TTL_DENIED`, `PASSPORT_ACCESS_DENIED`, `PASSPORT_GRANT_DENIED`, `GLOBAL_IP_DENIED`, `VAULT_READ_ONLY_BLOCKED`, `WEBHOOK_*`, `SECURITY_DIGEST_SENT`, `SYSTEM_SETTINGS_*`, `SYSTEM_BACKUP_*`, `KEK_REWRAP`, `SMTP_TEST`, `AUDIT_VERIFY`, `AUDIT_EXPORT` |

---

## 🔔 3. Real-Time Alerts across 9 Native Providers (`/alerts`)

Configure instant change & security alert channels with customizable event subscriptions and presets (including **Import & Export** monitoring):

| Provider | Payload & Authentication Integration |
| :--- | :--- |
| **💬 Slack Incoming Webhook** | Rich Slack Block Kit cards highlighting actor, org/project, IP & event summary |
| **🗨️ Google Chat Webhook** | Structured Google Chat notification cards |
| **🎮 Discord Webhook** | Color-coded Discord rich Embeds (`red` critical, `amber` warning, `teal` info) |
| **🟦 Microsoft Teams Webhook** | Adaptive Card v1.4 webhook payload |
| **📟 PagerDuty Events v2** | Automatically extracts `?routing_key=` query param cleanly into PagerDuty Events v2 payload |
| **📊 Datadog Logs / Events** | Extracts `?dd-api-key=` cleanly into the `DD-API-KEY` header |
| **📣 Mattermost Webhook** | Formatted Mattermost Markdown attachments |
| **✈️ Telegram Bot API** | Formats clean HTML alerts targeting `?chat_id=` |
| **🔌 Custom Webhook / SIEM** | Signed JSON payload with `X-InfraVault-Signature` (`HMAC-SHA256`) & `X-InfraVault-Event` headers |

### 🚨 Worth an Alert in Every Organization
| Event | Why |
| :--- | :--- |
| `SESSION_REFRESH_REUSE` | An old refresh token was used again, which points to a stolen session. The session has been ended |
| `PASSPORT_LOGIN_FAILED`, `PASSPORT_IP_DENIED` | Somebody tries a revoked or expired passport, or uses one from an unknown address |
| `LOGIN_LOCKED`, `LDAP_LOGIN_FAILED` | Passwords are being guessed |
| `OIDC_PREHIJACK_BLOCKED`, `SCIM_PREHIJACK_BLOCKED` | Somebody or a directory tried to take over an existing account |
| `CREDENTIAL_EXPORT`, `SYSTEM_BACKUP_EXPORT` | Secrets have left the vault |
| `ROLE_MAPPING_*`, `SCIM_TOKEN_CREATE` | Decide who gets access without anybody looking |

Events that belong to no organization, such as a failed sign-in with an unknown address, are visible to platform administrators under **All Orgs & Global System**, and are not sent to the channels of an organization.

### Alert Hardening & Diagnostics
- **DNS-Pinned SSRF Defense:** Every delivery resolves DNS dynamically, blocks private/loopback/link-local CIDRs (`PRIVATE_CIDR_TARGETS`, overridable via `ALLOW_INTERNAL_WEBHOOK_URLS`), pins the TCP socket to the verified IP, and disables HTTP redirects.
- **Live Payload Preview & Channel Filters:** Filter channels by `Active / Paused / Failing`, preview exact formatted JSON payloads before saving (`WEBHOOK_PREVIEW`), test connectivity (`WEBHOOK_PING`), inspect failure reasons (`lastError`), or send on-demand digests (**`🔄 Send Security Digest Now`** / scheduled **`ENABLE_SCHEDULED_SECURITY_DIGEST`**).

---

## 🖥️ 4. Live System Info (`/system-info`)

Platform Administrators get a single live diagnostic screen at **System Info (`/system-info`)**:
- **API & Web Health:** Node uptime, heap usage, **`infra_vault_web`** live probe, and synchronized `LOG_LEVEL` / `ENABLE_CONSOLE_LOG` settings.
- **Database & Cache Telemetry:** PostgreSQL 18 query latency, **8 live table counts** (Organizations, Projects, Secrets, Audit Logs, Shares, Webhooks, **Active Sessions**, **TOTP 2FA Users**), and Redis 8.12 latency.
- **Crypto & Security Posture:** Active AES-256-GCM bound-ciphertext state (`REQUIRE_BOUND_CIPHERTEXT`), Audit HMAC signer mode, Trusted Proxy match rules, `REQUIRE_TOTP_2FA`, Incident Freeze status, Session TTLs, and Global IP Allowlist visibility.
