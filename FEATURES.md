# ✨ Infra Vault — Complete Features Reference

<div align="center">
  <img src="apps/frontend/public/infra-vault-logo.svg" alt="Infra Vault Logo" width="76" height="76" />
  <h3>Zero-Trust, Air-Gapped Ready Infrastructure &amp; DevOps Secrets Control Plane</h3>
  <p>
    <a href="./README.md">🏠 README</a> ·
    <a href="./USAGE_GUIDE.md">📖 Usage Guide</a> ·
    <a href="./API_REFERENCE.md">🔌 API Reference</a> ·
    <a href="https://github.com/meibraransari/infra-vault">🐙 GitHub</a>
  </p>
</div>

---

This document details **every implemented capability** across Infra Vault's UI console, zero-trust backend, cryptography engine, micro-level sharing matrix, and machine runtime CLI. For high-level architecture, comparison against alternatives, and quick setup, see [**`README.md`**](./README.md).

---

## 📊 0. Enterprise Executive Dashboard, In-Page Dashboards & Card/Row Views (`/dashboard`, `?tab=dashboard`)

- **📈 Executive Security & Operations Dashboard (`/dashboard`):** Control-plane overview spanning all accessible organizations — live KPI sparklines (including **live sessions**, **TOTP 2FA adoption**, **credential rotation overdue warnings**, and **Scope Shares**), **14-day Multi-Series Activity Trend Chart** (writes, decrypted reads, shares granted, security alerts), **Interactive Pie & Donut Charts** (credential categories, alert channels, audit actor origins, live sessions by auth method, TOTP enrollment), **Bar Charts** (lifecycle environments, top audited actions, **🌐 Top Source IPs**), and quick-action jump cards.
- **📊 Dedicated In-Page Dashboard Tabs (`?tab=dashboard`):** Every core page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, and **Profile**) includes an interactive header tab switcher (**📊 Dashboard** vs the **Workspace** view) *(excluded cleanly on **System Info** and **Settings**, while the left sidebar retains a single top-level **Dashboard** entry)*.
- **⊞ Card View & ☰ Row View Persistence (`ViewModeToggle`), Sidebar `ℹ️ Info` Quick Guide & Unified UI Chrome:** Toggle seamlessly between multi-column **Card View** grids and dense **Row View** tables across Dashboards, Workspaces, Vault Explorer, Trash, Shares, and Alerts (preferences saved per section), backed by a non-redundant **TopBar & Sidebar Workspace Switcher Card**, a persistent lower-sidebar **`Info` (Guide)** button launching a **6-step interactive usage walkthrough modal** (`AppUsageInfoModal`), framed SVG `AppPageHeader` icons across every page, tabular-numeric KPI alignment, and dark custom scrollbars.

---

## 🏢 1. Multi-Organization, Project, Environment & Nested Folder Hierarchy

- **Clean 5-Layer Infrastructure Tree:**  
  `Organization (Tenant) → Project → Environment (Development, Quality, Staging, Production, or Custom) → Nested Folders / Sub-Folders (server-9/db/replica) → Typed Credentials`
- **🧭 Guided 1-2-3 Workspace Flow (`/workspace`):** Color-coded round step indicators (**① Select Organization** → **② Select Project** → **③ Open Vault**) paired with single-line dropdown switchers and a cross-org directory.
- **🏢 Organization & Project Lifecycle (`/projects`):** Manage metadata (`ownerTeam`, `stack`, `region`, `criticality`, `repoUrl`), rename/edit/delete orgs & projects, customize organization emojis or upload custom logos (`OrgAvatar`), and trigger direct **🔗 Share Org** / **🔗 Share Project** flows.
- **🌿 Environment Manager (`/vault`):** Pre-configured `Development`, `Quality`, `Staging`, and `Production` environments plus unlimited custom environments with icons/emojis, colors, protection locks, cascading slug renames, and deletion guards.
- **📂 Linux/Windows-Style Nested Folders (`/vault` & `/shares`):** Create arbitrary nested paths (`server-9`, `server-9/db`, `aws/prod/rds`) displayed in a **unified hierarchical vector-icon tree** (`FolderTreePicker` + Explorer tree with crisp open/closed SVG folder badges, vertical tree guide rails, clear medium-sized typography, searchable dropdown filtering, and inline quick actions for Subfolder, View, Rename/Move, and Delete across **Vault Explorer**, **Create/Move Folder**, **Add/Edit Credential**, **Bulk Move**, and **Grant Share** modals), inspect infrastructure metadata (`serverHost`, `serviceType`, `ownerTeam`, `notes`), rename/move folders cleanly across credentials & active shares, and resize/collapse the Infrastructure Tree pane.

---

## 🔐 2. 35 Typed Infrastructure Credentials, Versioning & Vault Trash (`/vault`)

- **Guided Top-to-Bottom Vault Layout:** Color-coded steps (**① Select Environment** → **② Select or Create Folder** → **③ Add or Manage Credentials**) with a full-width top **Infrastructure Tree** and uncrowded full-width **Credentials** workspace below (`ENV VAR` badges, `Reveal`, `Edit`, `History`, `Share`, `Delete`, `🔗 Shared` indicators).
- **🗂️ 35 Supported Credential Templates (with scrollable category picker):**
  - **☁️ Cloud (6):** AWS IAM, Google Cloud (GCP), Microsoft Azure, Cloudflare DNS/Workers, DigitalOcean, HashiCorp Vault / KMS
  - **🗄️ Database & Storage (10):** PostgreSQL, MySQL / MariaDB, MongoDB, Redis, SQL Server, Oracle DB, Elasticsearch / OpenSearch, Apache Kafka, RabbitMQ, MinIO / S3
  - **⚙️ DevOps & Infra (9):** Grafana, Kubernetes Cluster/Kubeconfig, Container Registry, TLS/SSL Cert, GitHub PAT/App, GitLab Token/Runner, Terraform Cloud/State, Jenkins/CI, Generic Infra Secret
  - **🔑 Access & Network (4):** SSH / Server Keypair, Login / Password, VPN / WireGuard Tunnel, Network Device / SNMPv3
  - **🧩 Application (6):** Environment Variable (multi-row `KEY=VALUE` batch editor with inline **Import `.env`** & **Export `.env`**), API Key / Token, SMTP Mail Relay, Slack / Webhook, OAuth 2.0 / OIDC, Software License
- **🛡️ AES-256-GCM Envelope Encryption:** Each secret is encrypted in RAM with a unique DEK wrapped by `ENCRYPTION_MASTER_KEY`; plaintext never touches disk or logs.
- **🔄 True Sequential Credential Versioning & Rollback:** Every edit creates `v1 → v2 → v3` with an optional **Change Note** and automatically promotes the new version as active. Open **History** (or click `vN Active`) to inspect decrypted historical snapshots in RAM or **Reactivate** any older version with one click.
- **🗑️ Vault Trash & Safe Recovery (`/vault` → Trash):** Soft-deleted credentials can be browsed in Card or Row View, **Restored** (`SECRET_RESTORE`, auto-resolving any name collisions), or permanently **Purged** (`SECRET_PURGE`) with full RBAC & HMAC audit logging.
- **🔑 Built-In Security Tools, Bulk Actions & Rotation Tracking:** Server-side **Ed25519 SSH Keypair Generator** (`RAM`-only), client CSPRNG generator (`🎲`), configurable clipboard auto-clear (`CLIPBOARD_CLEAR_SECONDS`), copyable `psql`/`ssh`/`export` snippets, dynamic `${KEY}` reference resolution (`?resolve=true`), **Compare Envs** Diff Matrix with one-click promotion, **Bulk Multi-Select** (Move Folder & Move to Trash), **Rotation Cadence Warnings** (`rotationDays`), `25/50/100` pagination, resizable description box, and `Ctrl+K` / `Cmd+K` Command Palette.

---

## 🔗 3. 6-Tier Micro-Sharing & Burn-After-Reading Drops (`/shares`, `/projects`, `/vault`, `/share/[token]`)

- **🌐 All Sharing Levels Unified in One Place (`/shares` + `+ Grant Share (Any Level)`):** Grant, search, filter, extend, edit, and revoke time-bound `READ` or `WRITE` shares across every tier **without** granting permanent Organization or Project membership *(strict boundary enforcement prevents empty folder wildcard escalations, cascades environment renames/deletes across Folder & Scope shares cleanly, and refreshes full encrypted `SecretVersion` ciphertext on every `WRITE` share update)*:
  1. **🏢 Tenant (Organization) Level (`TENANT`):** Scoped access to all projects, environments, folders, and credentials inside an organization (`/projects` → **🔗 Share Org** or `/shares`).
  2. **📁 Project Level (`PROJECT`):** Scoped access to all environments and folders in a project (`/projects` → **🔗 Share Project** or `/shares`).
  3. **🌿 Environment Level (`ENVIRONMENT`):** Scoped access to all folders and secrets inside one environment (e.g. `production`).
  4. **📂 Folder Level (`FOLDER`):** Scoped access to a folder path and all nested children (`server-9` includes `server-9/*`).
  5. **🗂️ Sub-Folder Level (`SUBFOLDER`):** Strict nested sub-path isolation (`server-9/db` shares only `server-9/db` and its children, never parent `server-9` secrets or sibling folders).
  6. **🔑 Single Credential Level (`CREDENTIAL`):** Exact single-secret access (`Org A → Project A → Production → server-9/db → DB_READONLY`).
- **🔍 Searchable Recipient Dropdown (`RecipientSelect` & `/shares/recipients`):** Every share modal across **Vault Explorer** (Credential & Folder shares), **Manage Orgs** (Tenant & Project shares), and **Shared With Me** (`+ Grant Share`) replaces manual email typing with an instant **keyword-searchable user dropdown** (filtering by email, display name, job title, department, or org role), grouping **🏢 Active Organization Members** above **🌐 Other Platform Users (Micro-Share)** while enforcing RBAC & auditing `SHARE_RECIPIENTS_QUERY`.
- **✏️ Inline `WRITE` Editing, Expiry Extension, Max TTL & Effective Scope Preview:** Recipients with `WRITE` access at Credential, Folder, Sub-Folder, Project, Environment, or Tenant level can update plaintext or structured JSON payloads directly inside `/shares` (creating an audited, active `SecretVersion`), admins can extend expiry/permissions inline (`PATCH /api/v1/shares/...`) subject to `MAX_INTERNAL_SHARE_DAYS`, the `+ Grant Share` modal displays a live **Effective Access Preview**, and every covered credential shows a `🔗` shared indicator in Vault Explorer.
- **🔥 Burn-After-Reading External Drops (`/shares?tab=external`, `/share/[token]`):** Generate view-capped (`maxViews`), expiring external URLs with optional bcrypt-hashed **PIN protection**, managed and revocable organization-wide in the **External Burn Links** tab.

---

## 🛡️ 4. RBAC Role Manager, Zero-Trust Session Security, JIT Elevation & Machine Passports (`/access`, `/profile`, `/runtime-cli`)

- **🏛️ Built-In Roles (`OWNER`, `ADMIN`, `AUDITOR`, `USER`) & 🎭 Custom Roles (`custom_role` + `builtin_role_override`):** Inspect, customize display names/colors/descriptions, or reset the 15-permission matrix per organization, and create bespoke roles across **5 permission groups** (*Projects, Vault, Sharing, Audit, Administration*).
- **🔒 Hardened Auth, Offline TOTP 2FA, Session Epoch Invalidation & Member Offboarding:**
  - Strict `MIN_PASSWORD_LENGTH` & optional **`REQUIRE_STRONG_PASSWORD`** complexity enforcement, configurable **`ACCESS_TOKEN_TTL_MINUTES`**, and **Password / OTP View toggles** (`PasswordInput`) across auth and admin modals.
  - **Offline RFC 6238 Authenticator App 2FA (`TOTP`) + Global Policy Enforcement (`REQUIRE_TOTP_2FA`):** Generates air-gapped QR codes (`qrcode`) and encrypted secrets in PostgreSQL (`totp_secret_encrypted`) with login enforcement (`requiresTotp`), emergency recovery fallback, and a one-click **📱 Force TOTP 2FA for All Users** switch in **Settings** (`REQUIRE_TOTP_2FA`) that enforces mandatory inline QR enrollment at login (`requiresTotpSetup` + `/auth/totp/enroll-complete`) and prevents disabling 2FA.
  - **Session Epoch (`token_epoch` / `tokens_valid_after`) + Live `user_session` Tracking + Dedicated Self-Service Session History:** Every sign-in, token refresh, and org switch records IP address, User-Agent, auth method, and timestamps in `user_session`. In **Profile (`/profile`)**, each user can inspect **💻 My Recent Signed-In History (Max 5 Latest)** and click **🚫 Sign Out All Other Sessions (My Account)** to evict *only their own* other PCs/browsers while keeping the active browser signed in. Changing passwords, admin temporary resets, disabling TOTP, or recovery-code sign-in also invalidates prior tokens (`POST /api/v1/auth/logout`, `/auth/sessions/revoke-all`).
  - **🖥️ Active Session Manager & Role-Hierarchy Kickout (`/access?tab=sessions`):** Inspect all logged-in operators across the organization with their IP address, browser/OS, auth method, and live activity; terminate individual device sessions (`SESSION_KICK`) or kick all sessions for a user (`SESSION_KICK_USER_ALL`) through a **custom security confirmation modal** showing target operator details, source IP, device/auth method, and audit action preview. Strictly enforces RBAC hierarchy: least roles (`USER`, `AUDITOR`) cannot kick anyone (`403`), `ADMIN` can kick `USER`/`AUDITOR`/`ADMIN` sessions but cannot kick `OWNER` sessions, and `OWNER` retains full session termination authority.
  - **Offboarding Share Kill-Switch (`OFFBOARD_SHARES_REVOKED`):** Removing an organization member automatically revokes all active Credential, Folder, and Scope shares held by that user (plus one-click `POST /api/v1/shares/revoke-user`).
  - Redis brute-force lockouts (`LOGIN_LOCKED`) & **60-Second Inactivity Countdown Modal**.
- **🙋 Just-In-Time (JIT) Elevation (`/access?tab=jit`):** Interactive 3-step JIT guide (`Request → Approve → Open JIT Vault`), optional dual-control enforcement (`ALLOW_SELF_JIT_APPROVAL=false` blocks admins from self-approving and logs `JIT_SELF_APPROVAL_DENIED`), shareable JIT Review URLs, automatic `ProjectMember.jit_expires_at` enforcement & `JIT_EXPIRE` cleanup/audit, and direct Vault deep-links upon approval.
- **🔑 Machine Identity Passports, IP/CIDR Binding & Infisical-Parity Production CLI (`/access`, `/runtime-cli`, `scripts/iv-run.sh`):**
  - Provision one-time `bv_...` tokens using `SmoothMultiSelect` scope pickers (`*:read`, `production:read`, custom envs) and per-Passport **IP/CIDR allowlist binding** (`allowed_ips`, editable live via **Edit IPs**, audited on denial as `PASSPORT_IP_DENIED`).
  - **Single-Call Atomic `/runtime-bundle` + `ETag` (`304 Not Modified`):** Exchange passports via `POST /api/v1/auth/passport-login` (`--api-login`) or send `X-Passport-Token` to inject 200+ resolved secrets in 1 HTTP call (`flattenCredentialToEnvVars`, `${KEY}` substitution) without `.env` disk writes or per-secret rate limits.
  - **Infisical-Style Production Subcommands (`scripts/iv-run.sh`):** Supports **`run`** (memory-only process launch), **`export`** (`--format dotenv|json|shell` for CI/CD), **`get`** (single secret or `--field <KEY>` extraction), **`--watch [--interval 60]`** (ETag polling + graceful child reload on secret rotation), **`--retry 3`**, and **`.infravault.json`** repo config discovery + `$INFRA_VAULT_TOKEN` alongside Docker, Kubernetes, GitHub Actions, and Node.js templates in `/runtime-cli`.
- **👤 Profile, Custom Avatar & Emergency Recovery (`/profile`):** Upload image avatars or pick emoji/initial avatars, manage display metadata & timezone (`SmoothSelect`), rotate passwords, and download 8 emergency recovery codes (`infravault-recovery-codes.txt`).

---

## 📜 5. Complete Audit Coverage, Multi-Channel SSRF-Safe Alerts, PostgreSQL Settings & Air-Gapped Packaging (`/audit`, `/alerts`, `/settings`, `/system-info`)

- **📜 100% High-Level Audit Coverage, Cross-Org Share Mirroring & Global Audit Stream (`/audit`):** Immutable HMAC-SHA256 chained trail covering **every** control-plane and security event (`CREATE`, `LIST`, `ACCESS_VALUE`, `UPDATE`, `ROTATE`, `VERSION_ACTIVATE`, `DELETE`, `SECRET_RESTORE`, `SECRET_PURGE`, `BULK_IMPORT`, `RUNTIME_BUNDLE_FETCH`, `VAULT_DIFF`, `VAULT_TRASH_LIST`, `SECRET_VERSION_LIST`, `TENANT_SECRET_LIST`, `SSH_KEYGEN`, `ENV_*`, `FOLDER_*`, `SHARE_*`, `SHARES_VIEW_RECEIVED`, `FOLDER_SHARE_*`, `SCOPE_SHARE_*`, `EXTERNAL_LINK_*`, `EXTERNAL_LINK_PIN_FAILED`, `LOGIN`, `LOGOUT`, `LOGIN_FAILED`, `LOGIN_LOCKED`, `OTP_SEND`, `SIGNUP_OTP_SEND`, `PASSPORT_LOGIN`, `PASSPORT_LOGIN_FAILED`, `PASSPORT_IP_DENIED`, `PASSPORT_VIEW`, `GLOBAL_IP_DENIED`, `RBAC_DENIED`, `VAULT_READ_ONLY_BLOCKED`, `JIT_*`, `ROLE_*`, `MEMBER_*`, `ORG_*`, `PROJECT_*`, `WEBHOOK_*`, `SYSTEM_SETTINGS_*`, `SYSTEM_BACKUP_*`, `DEMO_DATA_LOAD`, `DANGER_CLEAN_ALL_DATA`, `SMTP_TEST`, `AUDIT_VERIFY`, `AUDIT_EXPORT`) with automatic `AuditLog.ip_address` recording (`🌐 Source IP` column, card badge, inline forensic drawer, and CSV/JSON exports). Supports **Audit Scope** switching (**`🌐 All Orgs & Global System`** vs **`🏢 Active Org Chain`**) and automatically mirrors cross-org **Shared With Me** decryptions/writes into both the owning organization's HMAC chain and the accessor's active organization so shared credential views are never missed. Includes server-side `25/50/100` pagination, **Verify HMAC Chain**, and **CSV/JSON Export**.
- **✈️ 100% Offline / Air-Gapped Assets:** Local `@fontsource/space-grotesk`, `@fontsource/inter`, and `@fontsource/roboto-mono` WOFF2 font packages, local static images/SVGs, and self-hosted `swagger-ui-dist` assets mean **zero runtime external CDN or Google Fonts requests** (verified cleanly inside production containers).
- **🔔 Multi-Channel Security Alerts & Digest (`/alerts`):** Configure **💬 Slack Incoming Webhooks**, **🗨️ Google Chat Webhooks**, and **🔌 Custom Webhooks / SIEM** (`X-InfraVault-Signature` HMAC-SHA256), hardened with DNS-resolution SSRF protection (`PRIVATE_CIDR_TARGETS`) and `redirect: 'error'` on outbound `fetch()` calls, plus one-click **`🔄 Send Security Digest Now`** (`SECURITY_DIGEST`) reporting overdue secret rotations and shares expiring within 48 hours.
- **⚙️ Database-Backed System Settings (`system_setting` table, 34 settings across 5 cards + Sticky Unsaved Bar):** Zero-restart hot-reload for Swagger OpenAPI (`/api-docs`, `/docs`), synchronized **`LOG_LEVEL` & `ENABLE_CONSOLE_LOG`**, Nodemailer SMTP (`SMTP_PASS` encrypted at rest), **`REQUIRE_TOTP_2FA`**, **`REQUIRE_STRONG_PASSWORD`**, **`ACCESS_TOKEN_TTL_MINUTES`**, **`DEFAULT_ROTATION_DAYS`**, **`MAX_INTERNAL_SHARE_DAYS`**, **`ALLOW_SELF_JIT_APPROVAL`**, **`VAULT_READ_ONLY_MODE`** (Incident Freeze switch blocking writes/shares with HTTP `423` & Vault warning banner), **`AUDIT_AUTO_PRUNE_ENABLED`** retention scheduler, **`TRUSTED_PROXIES`** (hot-reloaded Express proxy matcher), **🌐 Global IP/CIDR Allowlist**, and SSRF webhook overrides — complete with a floating sticky **Save / Discard** bar.
- **💾 Encrypted Backup, Restore & Master KEK Re-Wrap (`/settings` — Superadmin `OWNER` only):** Export and restore scrypt + AES-256-GCM encrypted `.ivbackup.json` snapshots (`SHA-256` verified, `RESTORE BACKUP` confirmation), or seamlessly re-wrap DEKs, secret versions, TOTP secrets, and encrypted settings after rotating `ENCRYPTION_MASTER_KEY` (`KEK_REWRAP`).
- **🎭 Demo Seeder & ☢️ 2-Step Danger Wipe (`/settings` — Superadmin `OWNER` only):** Confirmation-guarded (`LOAD DEMO DATA`) seed of **5 Organizations, 15 Projects, custom environments, nested folders, and 210+ typed credentials** with active shares/JIT/passports/alerts, paired with a 2-step confirmed wipe tool (`DELETE ALL DATA`).
- **🖥️ Live System Info (`/system-info`):** Live API uptime/memory, **🌐 Web Frontend (`infra_vault_web`) container probe & `ENABLE_CONSOLE_LOG` / `LOG_LEVEL` status**, PostgreSQL 18 latency & 8 live entity counts (including **Active Sessions** and **TOTP 2FA Users**), Redis 8 latency, encryption/KMS status, and **📱 2FA (`REQUIRE_TOTP_2FA`), Session & Global IP Guardrails** telemetry.
