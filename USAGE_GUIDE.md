# 📖 Infra Vault — Complete A-to-Z Usage Guide

Welcome to the official end-to-end **Infra Vault** operations manual (`https://github.com/meibraransari/infra-vault`). This guide walks through every workflow across the Web Console (`:8443`), REST Control Plane (`:8443/api/v1`), and Memory-Only Runtime CLI (`scripts/iv-run.sh`). See also [**`README.md`**](./README.md), [**`FEATURES.md`**](./FEATURES.md), and [**`API_REFERENCE.md`**](./API_REFERENCE.md).

---

## 📚 Table of Contents

1. [🚀 First-Run Deployment & Authentication](#-1-first-run-deployment--authentication)
2. [📊 Navigation, Dashboards & UI Controls](#-2-navigation-dashboards--ui-controls)
3. [🏢 Organizations, Workspaces & Projects](#-3-organizations-workspaces--projects)
4. [🔐 Vault Explorer: Environments, Nested Folders & 35 Credential Types](#-4-vault-explorer-environments-nested-folders--35-credential-types)
   - [📥 Import credentials from a file](#d--import-credentials-from-a-file) — **start here when you move in**
   - [📤 Export credentials to a file](#e--export-credentials-to-a-file)
5. [🔄 Credential Versioning, Diff Matrix & Vault Trash Bin](#-5-credential-versioning-diff-matrix--vault-trash-bin)
6. [🔗 Multi-Level Time-Bound Sharing (6 Tiers) & Burn Links](#-6-multi-level-time-bound-sharing-6-tiers--burn-links)
   - [👥 Who gives, changes and revokes shares](#c--who-gives-changes--revokes-shares)
7. [🛡️ RBAC Role Manager, Users & JIT Temporary Elevation](#-7-rbac-role-manager-users--jit-temporary-elevation)
8. [🤖 Machine Passports, IP Binding & Memory-Only Runtime CLI](#-8-machine-passports-ip-binding--memory-only-runtime-cli)
9. [📜 Forensic Audit Logs & HMAC Chain Verification](#-9-forensic-audit-logs--hmac-chain-verification)
10. [🔔 Multi-Channel Security Alerts (Slack, Google Chat & SIEM)](#-10-multi-channel-security-alerts-9-providers-slack-discord-teams-pagerduty-datadog--siem)
11. [⚙️ Database System Settings, Global IP Rules, Demo Seeder & Danger Zone](#-11-database-system-settings-global-ip-rules-demo-seeder--danger-zone)
12. [👤 Operator Profile, Avatars & Recovery Codes](#-12-operator-profile-offline-totp-2fa-avatars--recovery-codes)
13. [🖥️ Live System Info & Troubleshooting](#-13-live-system-info--troubleshooting)
14. [🪪 Enterprise Identity Federation: OIDC, LDAP, SCIM, Role Mapping & Workloads](#-14-enterprise-identity-federation-oidc-ldap-scim-role-mapping--workloads)

---

## 🚀 1. First-Run Deployment & Authentication

### A. Starting the Stack (Local, LAN & Offline/Air-Gapped)
- **Automated LAN + Local Setup (for testing, not for production servers):**
  ```bash
  bash scripts/start-lan.sh
  ```
  Automatically detects your host LAN IPv4 address, generates cryptographic secrets if `.env` is missing, sets the HTTPS addresses, enables the local-IP Traefik Dashboard (`:8088`), builds the containers (**Traefik v3**, **PostgreSQL 18**, **Redis 8.12**, **API**, **Frontend**), applies all **16 tracked Prisma SQL migrations**, waits until all healthchecks report healthy, and saves the root certificate `deploy/certs/infra-vault-ca.crt`. Import it on every device that opens the vault.
- **Production:** follow [`PRODUCTION.md`](./PRODUCTION.md).
- **Updating an existing installation:** see [`UPGRADING.md`](./UPGRADING.md).
- **Standard Docker Compose (from `.env.example`):**
  ```bash
  bash -c 'source scripts/lib.sh && ensure_env_file'   # Creates .env with strong random secrets
  docker compose up -d --build --wait
  ```
- **100% Air-Gapped / Offline Runtime:** All frontend JS, CSS, SVG/PNG graphics, Swagger UI (`swagger-ui-dist`), and WOFF2 fonts (`@fontsource/space-grotesk`, `@fontsource/inter`, `@fontsource/roboto-mono`) are compiled inside the Docker images — browsers make **zero** external requests to Google Fonts or public CDNs.

### B. Initial Owner Registration (First-Run Lock)
1. Create a setup token on the server: `docker compose exec api npm run setup:token` (valid once, for 30 minutes). Then open **`https://<LAN_IP>:8443`** (non-scrolling split-screen login page).
2. Because no users exist yet, the **First-Run Setup** card is active on the right panel:
   - Enter your **Email**, the **Setup Token** and a **Password** *(enforces `MIN_PASSWORD_LENGTH`)*.
   - Click **Register Admin Account**. At the first sign-in you connect an authenticator app.
3. Infra Vault automatically provisions **Organization A** and **Project A** (with `Development`, `Quality`, `Staging`, `Production` environments), generates **8 single-use Recovery Codes** (click **💾 Save Code** to save `infravault-recovery-codes.txt`), and **permanently locks public self-registration**.

### C. Signing In, OTP Behavior, Lockouts & Session Lifecycle
- **Password + OTP / Recovery Code Sign-In:**
  - In **Development** (`NODE_ENV=development`), login OTPs print in API logs when `PRINT_OTP_IN_LOG=true` and `OTP_CONSOLE_FALLBACK=true`.
  - In **Production** (`NODE_ENV=production`), runtime login OTPs are delivered **strictly via configured SMTP email** (never logged to stdout).
  - If SMTP is unavailable or you lose mailbox access, click **Use Backup Recovery Code** and enter one of your saved `XXXX-XXXX` recovery codes.
- **Brute-Force Protection:** Repeated failed logins trigger Redis lockouts (`MAX_FAILED_LOGIN_ATTEMPTS` / `LOCKOUT_MINUTES`), recording a `LOGIN_LOCKED` event in Audit Logs and Alerts.
- **Idle Warning Modal & True Logout:** After `SESSION_IDLE_TIMEOUT_MINUTES` of inactivity, a **60-second countdown modal** lets you click **Stay Signed In** or **Sign Out Now**. Signing out invokes `POST /api/v1/auth/logout`, revoking your JWT `jti` immediately in Redis and rotating refresh tokens.

---

## 📊 2. Navigation, Dashboards & UI Controls

- **🏠 Brand Home Link:** Clicking the top-left **Infra Vault Control Plane** logo refreshes and navigates directly to **`/dashboard`**.
- **⚡ Quick Jump (`Ctrl+K` / `Cmd+K`):** Opens the global Command Palette from anywhere to jump instantly between pages.
- **📐 Collapsible Left Sidebar, Auto-Sizing TopBar Context & Lower-Left `ℹ️ Info` Guide:** Collapse or expand the left rail using the sidebar chevron; the top **Workspace Switcher Card** displays your active Organization icon/logo and Project cleanly and links directly to **`/workspace`**, while the TopBar's **Organization** and **Project** selector boxes dynamically expand or shrink to display full selected workspace names without fixed-width truncation. The lower-left **`Info` (Guide)** button opens an interactive **6-Step Quick Usage Guide** modal from any page with one-click deep links.
- **📈 Executive Dashboard (`/dashboard`):** Shows cross-organization KPIs, **Control Plane Readiness Score (%)**, **⚡ Action Needed** alert pills, **14-day Activity Trend Chart**, **Credential Breakdown Pie Chart**, **Lifecycle Environment Bar Chart**, **Alert Channels**, and recent security events.
- **📊 Per-Page Dashboards (`?tab=dashboard`):** Every core page (**Org & Project**, **Vault Explorer**, **Shared With Me**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, **Runtime CLI**, **Recycle Bin**, and **Profile**) includes an interactive header tab switcher between **Workspace** and **Dashboard** analytics *(with Recycle Bin & Rotation Cadence, `<48h` Expiring Shares, Dual-Control JIT/Passport Guardrails, and Failing Webhook Diagnostics)*.
- **📊 Metadata-Only Vault Inventory Export (`/vault`):** Click **📊 Inventory CSV (no secrets)** in the Vault Explorer header to download an audited (`VAULT_INVENTORY_EXPORT`), non-secret CSV inventory report of credentials, folders, versions, and rotation status.
- **❄️ Global Read-Only Freeze & Maintenance Banners:** Enabling **`VAULT_READ_ONLY_MODE`** or **`MAINTENANCE_BANNER_TEXT`** displays clear status banners across all protected console pages.
- **⊞ Card View, ☰ Row View & Semantic Visual Chrome:** Use the top-right view toggle on supported pages to switch between multi-column cards and dense tables (persisted per page), paired with semantic color-coded Audit badges (rose for deletes/denials/failures, amber for updates/rotations/shares, emerald for restores/verifies), unified dark-glass confirmation dialogs, and animated loading/empty states.
- **🐙 Top-Right Links:** Swagger docs shortcut (when enabled in System Settings), active user avatar chip, and GitHub repository icon link.

---

## 🏢 3. Organizations, Workspaces & Projects

### A. Guided Workspace Selector (`/workspace`)
Follow the numbered **① ② ③** step workflow (with all organizations and projects listed **ascending `A → Z`** everywhere):
1. **① Select Organization** using the single-line dropdown or directory cards/rows.
2. **② Select Project** scoped inside that organization *(every project & folder selector across Workspace, TopBar, Dashboard, Manage Orgs, Shares, Access, Federation, and Vault Explorer renders the unified framed SVG **Vault Folder Icon** sorted `A → Z`)*.
3. **③ Open Vault** to jump directly into encrypted secrets for that workspace.

### B. Organization & Project Lifecycle (`/projects`)
- **Create / Edit Organizations:** Customize organization name, description, **Emoji Icon**, or upload a custom logo (`PNG`/`JPG`/`WebP`/`SVG` rendered via `OrgAvatar`).
- **Create / Rename / Delete Projects:** Configure project `description`, default environments (`development, quality, staging, production`), and rich metadata (`ownerTeam`, `stack`, `region`, `criticality` [`LOW`/`MEDIUM`/`HIGH`/`CRITICAL`], `repoUrl`).
- **Direct Org & Project Sharing:** Admins/Owners can click **🔗 Share Org** or **🔗 Share Project** directly on cards to grant time-bound `TENANT` or `PROJECT` access without opening `/shares`.

---

## 🔐 4. Vault Explorer: Environments, Nested Folders & 35 Credential Types

Open **`Vault Explorer`** (`/vault`) and follow the top numbered **① Select Environment → ② Select or Create Folder → ③ Add or Manage Credentials** guide:

### A. Infrastructure Tree & Environment Manager
- **Resizable Top Tree Panel:** Switch projects cleanly, inspect credential counts per environment, or add custom environments (`+ Add Env`).
- **Environment Actions (`👁️ Details`, `✏️ Edit`, `🗑️ Delete`):** Configure environment display name, **slug** *(cascades cleanly across all folders, secrets, and folder shares)*, **Emoji Icon**, **Color tag**, **Protection Lock** *(prevents accidental deletion unless forced)*, and cluster metadata (`region`, `cluster`, `deploymentUrl`, `ownerTeam`).

### B. Nested Server Folders & Sub-Folders (with 📘 Best Practices Guide)
- Create Linux/Windows-style nested paths under any environment (`server-9`, `server-9/db`, `server-9/db/replica`, `aws/prod/rds`), rendered uniformly with **crisp amber/teal vector folder badges (`VaultFolderIcon`), expandable chevrons, and vertical hierarchy connector rails** across the **Executive Dashboard**, **all In-Page Dashboards**, **Vault Explorer**, **Vault Share Modals**, **Shared With Me**, **Recycle Bin**, **Manage Orgs & Projects**, **Access & Roles**, **Import/Export Modals**, **Command Palette**, and **TopBar/Sidebar** (`FolderTreePicker`).
- **📘 Environments & Folder Best Practices Guide:** Click **`📘 Folder Best Practices`** in the Vault Explorer header (or **`📘 Best Practices Guide`** beside `+ New Folder` in Step ②) to open an interactive blueprint covering standard environments (`development`, `quality`, `staging`, `production`) and all service layers (`api`, `database/postgres`, `database/redis`, `cloud/aws`, `cloud/cloudflare`, `kubernetes/ingress`, `monitoring/observability`, `servers/bastion`, `ci-cd/pipelines`) — click **`+ Create <path>`** on any template card to pre-fill the Create Folder modal immediately.
- Click **View Folder** to inspect server metadata (`serverHost`, `serviceType`, `ownerTeam`, `notes`), **Rename / Move** to relocate a folder tree across all child secrets and folder shares cleanly, **+ Subfolder** to nest deeper, or **🔗 Share Folder** to share that folder/sub-folder directly.

### C. Adding & Decrypting 35 Typed Credentials
Click **`+ Add Credential`** to open the scrollable **35-Type Category Picker** (**Cloud**, **Database**, **DevOps**, **Access**, **App**):
1. Choose **Environment**, **Folder**, and **Subfolder** dropdowns (with live target path preview).
2. Enter a unique **Credential Name**, optional resizable **Description**, and type-specific fields:
   - **`ENV_VAR`:** Multi-row `KEY=VALUE` batch editor with **`🎲` password generator**, inline **`📥 Import .env`** file/paste parser, and **`📤 Export .env`** *(for people who may [export](#e--export-credentials-to-a-file))*. For more than a few variables, use the [import](#d--import-credentials-from-a-file).
   - **`SSH_KEY`:** Click **`Generate Ed25519 Keypair`** to generate a cryptographic SSH public/private keypair in API RAM without touching disk, plus **Download `.txt` Key** support.
   - **Cloud / DB / DevOps / Access / App (35 total):** AWS IAM, GCP, Azure, Cloudflare, DigitalOcean, HCP Vault, PostgreSQL, MySQL, MongoDB, Redis, SQL Server, Oracle DB, Elasticsearch, Kafka, RabbitMQ, MinIO/S3, Grafana, Kubernetes, Registry, TLS Cert, GitHub, GitLab, Terraform, Jenkins, VPN/WireGuard, Network/SNMPv3, Password, API Key, SMTP, Slack/Hook, OAuth/OIDC, License, and Generic.
3. Click **Encrypt & Save** — encrypted in RAM using AES-256-GCM envelope encryption (unique DEK wrapped by `ENCRYPTION_MASTER_KEY`).
4. **Decrypt & Use:** Click **Reveal** on any credential row/card to view plaintext fields in RAM, copy values with **configurable clipboard auto-clear** (`CLIPBOARD_CLEAR_SECONDS`), copy generated `psql`/`ssh`/`export` CLI snippets, or resolve **`${OTHER_KEY}`** variable references dynamically (`Resolve References`). The audit log then names the referenced credentials as well.

### D. 📥 Import Credentials from a File
The fastest way to move in: one file fills several projects, environments and folders. You need a role that may create credentials in the project (`EDITOR` or higher). Creating new projects needs the permission to manage projects.

1. **Open the dialog:** **`📥 Import`** in the header of the **Vault Explorer** or in **Manage Orgs**, or **`📥 Import from a File`** in an empty environment.
2. **1️⃣ Get the template:** Choose the credential types you want to store, or **All types**. Choose **CSV** for Excel and other spreadsheets, or **JSON** for scripts, and click **`⬇️ Download template`**.
3. **✍️ Fill it in:** One credential per row. Rows that start with `#` are explanations and examples, and the import ignores them.

   | Column | What to enter |
   | :--- | :--- |
   | `project`, `environment` | Where the credential goes. Leave them empty to use the place you choose in the dialog. If two projects have the same name, enter the ID of the right one |
   | `folder` | For example `databases/main`. Folders that do not exist are created |
   | `name` | For example `DATABASE_URL`. Letters, numbers and `. _ : -` |
   | `type` | One of the 35 types, for example `ENV_VAR`, `PASSWORD` or `POSTGRES`. A credential that exists already keeps its type, so you can leave this empty for it |
   | `description`, `owner`, `rotationDays`, `classification` | Optional |
   | `value` | The value of an `ENV_VAR` or `GENERIC` credential, and of any other that is stored as one single text |
   | `username`, `password`, `host`, `apiKey`, … | The fields of the other types. The examples show which ones belong to which type |
   | `otherFields`, `otherMetadata` | Anything else as JSON, for example `{"region":"eu-central-1"}`. Usually empty |

4. **2️⃣ Choose your file:** Drop it into the dialog. It can be the template, any **`.env`** file, or an export from Infra Vault (an encrypted one asks for its passphrase). Up to 5,000 credentials and 7 MB per file.
5. **3️⃣ Where do the credentials go?** *Where each row says*, or *All into the place below* to ignore the project and environment in the file.
6. **4️⃣ If a credential already exists:** *Keep the stored one*, or *Update it*. An update changes only what the file contains, and the old value stays in the version history. A `.env` file has no fields, so it can only update credentials that programs get as one single value.
7. **`🔎 Check the file`:** Nothing is changed yet. Every row shows what would happen:

   | Result | Meaning |
   | :--- | :--- |
   | ✨ **New** / ✏️ **Update** | The credential will be created or updated |
   | ⏭️ **Exists, skipped** / ☑️ **Already the same** | Stays as it is |
   | ⛔ **To correct** | The reason is next to it. Correct the file and choose it again. Until every row is right, nothing is imported |

   New projects, new environments and changes to protected environments 🔒 need a tick. If other people can read the new credentials at once, because the place is shared with them, a note tells you how many.

   Rows that need your attention come first. Click a result to see only its rows, or search by name and place. A **yellow note** names what is easy to miss, for example the variables that programs will get, a value that takes in other credentials (`${NAME}`), or two credentials that become the same variable.
8. **`📥 Import`:** Everything is imported, or nothing. If the vault has changed since the check, the file is checked again first.

> 🧹 **Delete the file afterwards**, also from the recycle bin of your computer, synchronized folders and emails. It still contains every password in readable form.
>
> ↩️ **Wrong file imported?** Open the folder, or use the search, until the list shows **only imported credentials**. Tick one of them, click **Select all**, then **Move Selected to Trash**. That works for up to 5,000 at once, and the Recycle Bin can bring them back the same way. An updated credential gets its old value back under **History → Reactivate**.
>
> 🕵️ **A file from somebody else?** Programs trust what is in the vault. Read the yellow notes before you import it, above all when a variable is new to you.
>
> 🔢 **Spreadsheets change long numbers:** Excel turns `0012` into `12` and shortens numbers with more than 15 digits. Format the columns as **Text** before you fill them in, and save the file as **CSV UTF-8**. Excel workbooks (`.xlsx`) cannot be imported directly.

### E. 📤 Export Credentials to a File

| Who | Can export |
| :--- | :--- |
| `OWNER` and `ADMIN` of the organization | ✅ Every project |
| Members with the project role `ADMIN` | ✅ Their projects |
| Roles with **Export Credentials to a File** and **Read & Decrypt** | ✅ The projects they can open |
| Project roles `EDITOR` and `VIEWER`, and `AUDITOR` | ❌ |
| Recipients of shares, people with temporary (JIT) access, Machine Passports | ❌ A file would outlive their access |

1. **Choose what to export:**
   - **Vault Explorer:** `📤 Export` in the header, **Export** on an environment or folder, or tick credentials and click **`📤 Export Selected`**.
   - **Manage Orgs:** **Export** on an organization or a project.
   - In the dialog you can still switch between the selection, folder (with or without **subfolders**), environment, project and organization. It counts the credentials first and names projects you see but may not export.
2. **Choose the file type:**

   | File type | Made for | Can be imported again |
   | :--- | :--- | :--- |
   | 🔒 **Encrypted** (`.ivexport`, recommended) | Moving to another Infra Vault, keeping a copy | ✅ With the passphrase |
   | 📄 **JSON** and 📊 **CSV** | Other programs and spreadsheets | ✅ |
   | 🧩 **`.env`** | Programs. One environment of one project, references are replaced by their values | ✅ As environment variables |

   A `GENERIC` credential from the form gives programs its fields as JSON text. If you move it as **CSV**, programs get its plain value afterwards. **Encrypted** and **JSON** files keep it exactly as it is.

   The readable types stay grey until a platform administrator allows them under **Settings → Security & Auth → Credential Export Files**.
3. **Protect it:** Choose a passphrase or click **`🎲 Generate a strong passphrase`**, and keep it apart from the file. It is not stored: without it nobody can open the file, not even an administrator. A readable file needs a reason instead, which is kept in the audit log.
4. **`📤 Export`:** If your last sign-in is older than 10 minutes, confirm your password and authenticator code. One file holds up to 5,000 credentials and 5 MB.

> 📜 **Every export leaves a trace:** Before the file leaves, the audit log records `CREDENTIAL_EXPORT` and one `ACCESS_VALUE` for each credential in it, all with the same `transferId`. Refused attempts are recorded as `CREDENTIAL_EXPORT_DENIED`. Subscribe to both under **Alerts** with the preset **Import & Export**.
>
> ⚖️ **What this right does not do:** Whoever may read a credential can still copy it by hand or load it with a program. If somebody must not see values at all, take away **Read & Decrypt**.
>
> 💾 **An export is not a backup.** It has no accounts, shares, older versions or audit log. For backups see [`PRODUCTION.md`](./PRODUCTION.md#8-backups).

---

## 🔄 5. Credential Versioning, Diff Matrix & Vault Trash Bin

- **Sequential Version History (`v1 → v2 → v3`):**
  - Every **Edit** (`Update`) creates a new version (`SecretVersion`) with an optional **Change Note** and automatically sets it as **Active**.
  - Click **History** (or the `vN Active` badge) to open the forensic version timeline, **Inspect** any past version's decrypted payload in RAM, or click **Reactivate** to promote an older version back to active status cleanly.
- **Compare Envs (`Environment Diff Matrix`):**
  - Click **⚖️ Compare Envs** to compare credential existence and drift across `Development`, `Quality`, `Staging`, `Production`, or custom environments side by side — and click **+ Add to Env** to promote missing keys into another environment.
- **📦 Bulk Multi-Select Actions & 🔄 Rotation Cadence Badges:** Select checkboxes across credential cards/rows to **📂 Move to Folder** (`BULK_MOVE`), **📤 Export Selected** (`CREDENTIAL_EXPORT`) or **🗑️ Move Selected to Trash** (`BULK_DELETE`) in batch, up to 5,000 at once with **Select all**; credentials with `rotationDays` metadata display `🔄 Rotate in Xd` / `⚠️ Rotation Overdue` warnings automatically.
- **♻️ Unified Sidebar Recycle Bin (`/recycle-bin`):**
  - Open **🗑️ Recycle Bin** from the left sidebar (amber count badge, or `Ctrl+K` → **Recycle Bin**) to inspect all deleted **Credentials**, **Folders**, **Environments**, **Projects**, **Deleted Users / Org Members**, **Custom Roles**, and **Alert Channels** across your accessible scope (plus **👁️ Details** snapshot inspection and **📊 Dashboard** analytics at `/recycle-bin?tab=dashboard`).
  - **♻️ Single & Batch Restore (`RECYCLE_BIN_BULK_RESTORE`):** Click **♻️ Restore** on any item or select multiple checkboxes → **Restore Selected** (including soft-deleted **Projects** with all encrypted secrets & shares intact, and removed **Users** restoring org role, custom role & project memberships cleanly while keeping revoked ad-hoc shares revoked) (`SECRET_RESTORE`, `PROJECT_RESTORE`, `ENV_RESTORE`, `FOLDER_RESTORE`, `MEMBER_RESTORE`, `ROLE_RESTORE`, `WEBHOOK_RESTORE`).
  - **🗑️ Single, Batch Permanent Delete & Empty Recycle Bin:** Click **🗑️ Delete** on any item (with irreversible acknowledgment modal — removing an orphan deleted User account if not in any other org), **Delete Selected** (`RECYCLE_BIN_BULK_PURGE`), or **Empty Recycle Bin** (`OWNER`/`ADMIN` typing `EMPTY RECYCLE BIN`) to permanently erase items (`*_PURGE`, `RECYCLE_BIN_EMPTY`).
  - **🛡️ RBAC & Sharing Isolation:** Soft-deleted credentials and projects are automatically excluded from **Shared With Me** (`/shares`) and burn links until restored, `AUDITOR` users have read-only Recycle Bin visibility, and `USER`s see only deleted Vault items inside projects they explicitly belong to.
  - **🗑️ Vault Credential Soft-Delete:** Clicking **`🗑️ Delete`** on any credential card/row (or **`🗑️ Move Selected to Trash`** in batch) opens a styled **Confirmation Modal** displaying environment, folder path, type, and active version before moving the item cleanly into the sidebar **Recycle Bin** (`/recycle-bin`).

---

## 🔗 6. Multi-Level Time-Bound Sharing (6 Tiers) & Burn Links

Open **`Shared With Me`** (`/shares`) to view and manage **all shared credentials across every person, user, organization, project, folder, and sub-folder in one unified view**:

### A. Understanding the 6 Sharing Levels
| Tier | Level | Scope Covered | Where to Grant |
| :---: | :--- | :--- | :--- |
| **1** | **🏢 Tenant (Organization)** | All projects, environments & credentials inside Org | `/projects` → **🔗 Share Org**, or `/shares` → **+ Grant Share** |
| **2** | **📁 Project** | All environments & folders inside Project | `/projects` → **🔗 Share Project**, or `/shares` → **+ Grant Share** |
| **3** | **🌿 Environment** | All folders & credentials inside one Environment | `/shares` → **+ Grant Share** |
| **4** | **📂 Folder** | Selected folder AND all nested sub-folders (`server-9/*`) | `/vault` → **🔗 Share Folder**, or `/shares` |
| **5** | **🗂️ Sub-Folder** | Strictly the selected nested path & children (`server-9/db/*`) | `/vault` → **🔗 Share Folder**, or `/shares` |
| **6** | **🔑 Single Credential** | One exact credential (`Org › Project › Env › Folder › Key`) | `/vault` Row/Card → **🔗 Share**, or `/shares` |

> ✅ **Zero Privilege Escalation & Strict Scope Isolation:** Recipients **do not** become Organization or Project members when receiving any share above; they access **only** the granted scope until `expiresAt` or manual revocation (empty/slash-only folder paths are rejected with `400` in favor of explicit `ENVIRONMENT` scope shares, and environment renames/deletions cascade automatically across both `FolderShare` and `ScopeShare`). Any credential covered by an active share automatically shows **`🔗`** inside Vault Explorer.
>
> ⏳ **Nobody passes on more than they have:** Recipients can use what is shared with them, but not [export](#e--export-credentials-to-a-file) it. People with temporary access can give shares, external links, passports and project roles only until their own access ends.
>
> 🔍 **Searchable Recipient Picker:** In every sharing modal (**Share Credential**, **Share Folder**, **Share Org / Project**, and **+ Grant Share**), open the **Recipient User** dropdown to browse all users grouped into **Active Organization Members** and **Other Platform Users**, or type any keyword (email, name, role, job title, or department) to filter instantly (`SHARE_RECIPIENTS_QUERY` audit logged).

### B. Managing, Filtering, Editing & Consuming Shares (`/shares`)
- **Unified Search & Level Filter:** Filter shares by **`All Sharing Levels`** or any individual level, and search by credential name, shared-by/recipient email, organization, project, environment, or folder path (`server-9/db`).
- **Inline `READ & WRITE` Editing:** When opening any credential via a `WRITE` Credential, Folder, Sub-Folder, Environment, Project, or Tenant share, you can edit plaintext values or structured JSON fields right inside the Reveal modal and click **Update / Save Structured Changes** — creating a new active `SecretVersion` and logging `SHARE_UPDATE` / `FOLDER_SHARE_WRITE` / `SCOPE_SHARE_WRITE`.
- **Extend / Edit Outgoing Shares:** In **`📤 Granted by Organization`** (for project admins **`📤 Granted in My Projects`**), click **✏️ Extend / Edit** on any active Scope, Folder/Sub-Folder, or Single Credential share to update `READ`/`WRITE` permission, extend `expiresAt` via `CalendarPicker`, or update the note — or click **Revoke** to cut access immediately.
- **🔥 Burn-After-Reading External Drops (`/share/[token]`):** Create one-time (`Max Views = 1`, Burn After Read) or multi-view (`maxViews`-limited) external URLs (with optional bcrypt-hashed **PIN protection**) from any credential's **Share** modal, and inspect/revoke the links of the organization or of your projects under `/shares` → **🔥 External Burn Links**. On the recipient viewing page:
  - Live real-time counter polling (`5s` + tab focus + `🔄 Sync` with `no-store` caching) shows exact database **`Viewed X of Y · Z pending view(s) remaining`** counts and immediately switches to **Share Link Unavailable** when burned, expired, or revoked (`EXTERNAL_LINK_BLOCKED` audited on replay attempts).
  - Toggle **Show / Mask Secret**, copy fields with automatic 30-second clipboard wipe (or click **Clear Clipboard** immediately).
  - Tick the mandatory confirmation checkbox **`I confirm I have copied and saved this credential securely`** and click **`✅ Done & Close Credential View`** (logged as `EXTERNAL_LINK_ACKNOWLEDGED`).
  - Displays a clean **Thank You — Credential Session Closed** receipt indicating either **`Link Burned (0 Pending Views Remaining)`** when `Max Views` is exhausted or **`Pending Views Remaining: X of Y`** (e.g. `4 of 5` remaining after 1 view) with an option to reopen remaining views or close the window.

### C. 👥 Who Gives, Changes & Revokes Shares

| You are | You manage |
| :--- | :--- |
| 🏢 `OWNER` or `ADMIN` of the organization | Every share and external link, on all six levels |
| 📁 `ADMIN` of a project | Every share and external link **of your projects**, no matter who created it: levels 2 to 6 in the table above |
| ⏳ Temporary `ADMIN` of a project | The same, until your access ends |
| 🎭 Someone with a custom role | Needs **Manage Credential & Folder Shares** in the role. If the role reaches only some projects, the shares of these projects. |
| 👀 Anyone else | Nothing. You see only what was shared with you. |

**🚪 To take back everything a person received in your project:**

1. Open `/shares` → **📤 Granted in My Projects** and enter the person's email address in the search field.
2. Click **Revoke** on every active share. It takes effect immediately.
3. Look under **🔥 External Burn Links** for links this person may know, and revoke them.
4. Ask an admin of the organization about shares of the **whole organization**. They open your project too, but only admins of the organization can see and revoke them.

> 🙋 **Shares given to you:** Somebody else has to change or extend them, so nobody can keep access for the time after losing a role. You can give them up with **Revoke**.
>
> 📜 **Everything is recorded:** The audit log names who gave, changed or revoked which share, and every refused attempt (`RBAC_DENIED`).

---

## 🛡️ 7. RBAC Role Manager, Users & JIT Temporary Elevation

Open **`Access & Roles`** (`/access`):

1. **👥 Organization Members, Searchable User Dropdown, Per-User Micro Permissions & Offboarding Kill-Switch:** Select an existing user directly from the **🔍 Searchable `User Email *` Dropdown** (`GET /api/v1/organizations/:tenantId/member-candidates`, sorted A → Z across organizations you manage) or type a brand-new email to provision a new account (with **Password View** toggles and temporary forced-change passwords), assign Built-In or Custom Roles, click **🛡️ Micro Perms** on any non-OWNER member to toggle per-user **+ Grant / - Revoke** overrides across all 16 permissions with a **live GUI visibility preview** (`PUT /members/:userId/permissions`, audited via `MEMBER_PERMISSIONS_UPDATE`), reset passwords *(automatically invalidating all prior sessions)*, revoke all active org shares in one click (**🧹 Revoke Shares**), or remove members *(automatically revoking all their active Credential, Folder, and Scope shares and logging `OFFBOARD_SHARES_REVOKED`)*.
   - **🎯 Least-Privilege Permission-Driven GUI:** Every user's Sidebar, `Ctrl+K` Command Palette, Dashboard cards, Settings categories, and Access tabs are rendered strictly from their effective permissions—for example, standard `USER` (viewer) accounts do **not** see **Settings**, **Manage Orgs**, **Access & Roles**, **Audit Logs**, **Alerts**, or **Runtime CLI**, and unauthorized direct URLs fail closed via `RoutePermissionGuard` + `403` API guards.
2. **🎭 Micro-Level Role Manager (`16` Granular Permissions & Matrix):**
   - **📊 Role Permission & GUI Access Matrix:** Compare all Built-In Roles (`OWNER`, `ADMIN`, `AUDITOR`, `USER`) and Custom Roles side-by-side against all 16 permissions, and click **View** on any role to see both its permissions and the exact GUI pages & tabs unlocked.
   - **🏛️ Built-In Roles & ✨ Custom Roles (`custom_role` + `builtin_role_override`):** Edit built-in role labels, colors, or permissions per organization (or reset to defaults), and create custom roles such as *SRE On-Call* or *CI Auditor* selecting any combination of the 16 permissions across **Projects**, **Vault**, **Sharing**, **Audit**, and **Administration**. **Export Credentials to a File** also needs **Read & Decrypt**.
3. **📁 Per-Project Roles & 🌿 Environment Roles (`/access?tab=project`):**
   - Select any organization member directly from the **🔍 Searchable `User Email *` Dropdown** *(sorted A → Z, grouped into active organization members and already-assigned project members, or type a custom email to invite)* and assign `ADMIN`, `EDITOR`, or `VIEWER` overrides scoped to individual projects, paired directly with the **Environment Role** multi-selector (`SmoothMultiSelect` fetching every environment in the project, including custom ones).
   - Leave **Environment Role** empty for **🌐 All Environments (Unrestricted)**, or choose specific environments *(for example: assign developer accounts to **`development`** only, and QA accounts to **`quality`** only)* — enforceable inline anytime in the members table and blocked server-side across secrets, folders, exports, shares, and Recycle Bin (`ENV_SCOPE_DENIED`).
4. **🙋 Just-In-Time (JIT) Elevation (`/access?tab=jit`):**
   - **Step 1 (Request):** Any member submits `{ Project, Requested Role, Duration Hours, Reason }`, generating a shareable **JIT Review URL**.
   - **Step 2 (Approve / Deny):** An org Admin approves or denies; approval sets `ProjectMember.jit_expires_at` and produces a direct **JIT Vault Access URL**.
   - **Step 3 (Auto-Expiry):** Every protected API request enforces `jit_expires_at` live and automatically downgrades/cleans expired JIT grants (`JIT_EXPIRE` audit log). Temporary access never includes [exporting](#e--export-credentials-to-a-file).
5. **🖥️ Session Manager & Role-Based Kickout (`/access?tab=sessions`):**
   - View every logged-in operator in the active organization with their **source IP address**, **device/browser summary**, **auth method** (`PASSWORD`, `PASSWORD_TOTP`, `OTP_OR_RECOVERY`, `RECOVERY_CODE`), **signed-in time**, and **last active time** (toggleable between **Row View** and **Card View**, with live search by email/IP/role).
   - **Role-Hierarchy Kickout Rules:**
     - **`USER` (Least Privilege):** Can view only their own active sessions and cannot kick out other users.
     - **`AUDITOR`:** Read-only session visibility across organization members (cannot terminate sessions).
     - **`ADMIN`:** Can click **👢 Kick Out** on a single device/IP session or **🧹 Kick All** for `USER`, `AUDITOR`, and other `ADMIN` accounts *(opens a detailed session-termination confirmation modal displaying source IP, device, auth method, and audit trail action; cannot kick `OWNER` sessions)*.
     - **`OWNER`:** Can inspect and kick out any active session across all roles including other `OWNER` sessions (kicked users are immediately rejected with `401` on their next API request and signed out).

---

## 🤖 8. Machine Passports, IP Binding & Memory-Only Runtime CLI

Open **`Access & Roles` → `Machine Passports`** (`/access`) and **`Runtime CLI`** (`/runtime-cli`):

1. **Create a Machine Passport (`bv_...`):**
   - Select the **project** the passport belongs to, then one or more scopes using the **Scopes Dropdown (`SmoothMultiSelect`)** (e.g., `*:read`, `production:read`, `staging:write`, or custom env slugs).
   - Bind **Allowed IPs / CIDR Subnets** (e.g., `10.24.0.0/16, 192.168.1.50`) — editable anytime via **Edit IPs**. Any call from an unauthorized IP is blocked with `403` and logged as `PASSPORT_IP_DENIED`.
   - Copy the one-time `bv_...` token immediately.
2. **Option A — REST API Login (`POST /api/v1/auth/passport-login`):**
   ```bash
   curl --cacert deploy/certs/infra-vault-ca.crt -X POST https://192.168.1.11:8443/api/v1/auth/passport-login \
     -H "Content-Type: application/json" \
     -d '{"token":"bv_xxxxxxxx","expiresIn":"1h"}'
   ```
   Returns a short-lived `Bearer` JWT bound to the passport's scopes and IP allowlist.
3. **Option B — Infisical-Style Production CLI (`scripts/iv-run.sh`) & Atomic Runtime Bundle:**
   - **Memory-Only Process Runner + `--watch` ETag Hot Reload (`run`):**
     ```bash
     bash scripts/iv-run.sh run \
       --url https://vault.company.com \
       --project <PROJECT_ID> \
       --env production \
       --api-login \
       --watch --interval 60 \
       -- node server.js
     ```
     Uses a single atomic `POST /runtime-bundle` call (zero N+1 rate limits), polls with `If-None-Match` (`304 Not Modified`), and cleanly restarts the child process if any secret version changes.
   - **CI/CD Export & Single-Secret Fetch (`export` & `get`):**
     ```bash
     # Export resolved environment variables for CI pipelines
     bash scripts/iv-run.sh export --env production --format dotenv

     # Fetch one structured credential field
     bash scripts/iv-run.sh get POSTGRES_PRIMARY --field password --env production
     ```
   - **Repository Config (`.infravault.json`):** Generate or download `.infravault.json` directly from **`Runtime CLI` → `.infravault.json`** (stores `apiUrl`, `projectId`, `defaultEnvironment`, and optional `folderPath`) so deployments only need `$INFRA_VAULT_TOKEN`. Also includes copy-ready **Docker**, **Kubernetes**, **GitHub Actions**, and **Node.js Loader** templates plus a live **API Login & Atomic Bundle** tester.

---

## 📜 9. Forensic Audit Logs & HMAC Chain Verification

Open **`Audit Logs`** (`/audit`):
- **Unified High-Level Audit Scope & Filters:** Switch between **`🌐 All Orgs & System Events`** *(default global compliance stream across every accessible organization plus system-wide `tenantId: null` events)* and **`🏢 Active Organization Only`**. Filter across `25/50/100` rows per page by **Action** (`CREATE`, `ACCESS_VALUE`, `UPDATE`, `VERSION_ACTIVATE`, `SHARE_*`, `SHARES_VIEW_RECEIVED`, `FOLDER_SHARE_*`, `SCOPE_SHARE_*`, `EXTERNAL_LINK_PIN_FAILED`, `OTP_SEND`, `SIGNUP_OTP_SEND`, `PASSPORT_LOGIN_FAILED`, `GLOBAL_IP_DENIED`, `RBAC_DENIED`, `VAULT_READ_ONLY_BLOCKED`, `CREDENTIAL_EXPORT`, `CREDENTIAL_IMPORT`, `AUDIT_VERIFY`, `AUDIT_EXPORT`, `WEBHOOK_PING`, `SMTP_TEST`, `LOGIN_LOCKED`, `LOGOUT`, etc.), **Project**, **Actor Type** (`USER`, `MACHINE_IDENTITY`, `EXTERNAL_LINK`, `SYSTEM`), **Resource Type**, or **Date Range** (`CalendarPicker`). Cross-org **Shared With Me** accesses (`SHARE_ACCESS`, `FOLDER_SHARE_ACCESS`, `SCOPE_SHARE_ACCESS`, and `WRITE` edits) are logged both to the owning organization's HMAC chain and mirrored to the operator's active organization so no activity is ever hidden.
- **📊 Auto-Fit Audit Report Table & Adjustable Columns:** Columns automatically auto-fit to content (showing readable `key: value` metadata summaries and clean **`View Details` / `Hide Details`** controls aligned with the table). Drag any column header divider to manually resize widths (`localStorage`-persisted; double-click divider or click **`↺ Auto-Fit Columns`** to restore). Click **`View Details`**, any row, or **`⊞ Expand All`** to examine **Event ID**, **Local & UTC Timestamps**, **Actor ID/Email**, **HMAC-SHA256 Hash**, **Metadata Fields**, and **Copy Raw JSON**.
- **Verify Cryptographic Integrity:** Click **Verify HMAC Chain** (`GET .../audit/verify`) to recompute canonical SHA-256 HMAC links from the genesis entry and verify zero tampering (`AUDIT_VERIFY` logged).
- **📤 Export Compliance Reports:** Set the filters, then click **Export CSV** or **Export JSON** (`AUDIT_EXPORT` logged). The file has every entry that matches the filters, not only the page you see, up to the newest 100,000. If older ones did not fit, a message says how many: choose a shorter date range for them.

---

## 🔔 10. Multi-Channel Security Alerts (9 Providers: Slack, Discord, Teams, PagerDuty, Datadog & SIEM)

Open **`Alerts`** (`/alerts`):
1. Choose **Channel Type** *(or paste a webhook URL to auto-detect)*:
   - **💬 Slack Incoming Webhook** *(Block Kit alert cards)*
   - **🗨️ Google Chat Webhook** *(formatted Space alerts)*
   - **🎮 Discord Webhook** *(severity-colored rich Embed cards)*
   - **🟦 Microsoft Teams Webhook** *(Adaptive Card v1.4 for Connectors & Workflows)*
   - **📟 PagerDuty Events v2** *(incident trigger payloads; `?routing_key=` query param injects `routing_key` cleanly)*
   - **📊 Datadog Logs / Events** *(structured telemetry; `?dd-api-key=` automatically sets `DD-API-KEY` header)*
   - **📣 Mattermost Incoming Webhook** *(Markdown attachment cards)*
   - **✈️ Telegram Bot API** *(HTML-formatted Bot messages; `?chat_id=` sets target group/channel)*
   - **🔌 Custom Webhook / SIEM** *(dispatches HMAC-SHA256 signed JSON with `X-InfraVault-Signature` and `X-InfraVault-Channel` headers)*
2. Pick **Subscribed Events** via grouped `SmoothMultiSelect` or **Quick Presets** (`All Events (*)`, `Edit / Update / Delete`, `Auth & IP Security`, `Sharing & JIT`, `Import & Export`).
3. **👁️ Live JSON Payload Preview:** Click **👁️ Preview JSON Payload** before saving to inspect exact server-generated headers (`X-InfraVault-*`) and formatted provider payload bodies (`WEBHOOK_PREVIEW`).
4. **SSRF & Redirect Guard:** Outbound alerts resolve target hostnames via DNS and reject private/link-local/loopback/metadata IPs (`127.0.0.1`, `169.254.169.254`, `10.x`, `192.168.x`) plus block HTTP redirects (`redirect: 'error'`) unless `ALLOW_INTERNAL_WEBHOOK_URLS=true` is explicitly enabled in System Settings.
5. **Search, Provider/Status Filters & Test Ping:** Filter configured alert channels by keyword, provider type, or **Active / Paused / Failing** status, click **🔔 Test Alert** (`WEBHOOK_PING`), or inspect failing channels directly in **Alerts Dashboard (`/alerts?tab=dashboard`)**.

---

## ⚙️ 11. Database System Settings, Global IP Rules, Demo Seeder & Danger Zone

Open **`Settings`** (`/settings` — changes save to PostgreSQL `system_setting` and **hot-reload immediately in RAM without container restarts**):

- **Categorized Setting Cards (with Live Count Badges + Floating Sticky Save/Discard Bar):** Every card displays its live item count pill (`All Settings`, `General & Hub`, `Swagger OpenAPI`, `Email Delivery`, `Security & Auth`, `OIDC / SSO`, `LDAP / Active Directory`, `SCIM, Role Mapping & Federation`, `Session Management`, `Network & IP Access`, `Vault Guardrails`, `Password & Recovery`, `Backup & KEK Recovery`, `Demo Data & Danger Zone`):
  1. **🧭 General & Runtime:** `APP_NAME`, `APP_BASE_URL`, `CORS_ORIGINS`, **`ENABLE_CONSOLE_LOG`**, **`LOG_LEVEL`** (`DEBUG`, `INFO`, `WARN`, `ERROR` — hot-reloaded live across both `infra_vault_api` and `infra_vault_web` container stdout logs), and **`MAINTENANCE_BANNER_TEXT`** *(optional dismissible global announcement banner with inline preview)*.
  2. **📘 Swagger OpenAPI UI:** Toggle `ENABLE_SWAGGER` (`/api-docs`, `/api-docs/swagger.json` & `/docs`) on/off live. Every Swagger route enforces authentication (`401 Unauthorized` without a valid Bearer JWT, Machine Passport, or authenticated browser docs session opened via **Open `/api-docs` ↗** in Settings).
  3. **📧 Email Delivery (Single-Active Mail Provider & Test Console):** Pick **one** active outbound mail provider in **`SMTP_PROVIDER`** (**🔌 Custom SMTP**, **☁️ AWS SES** with quick region pills, **📧 SendGrid**, **📬 Mailgun**, **📮 Postmark**, **✉️ Gmail**, **🪟 Microsoft 365**) — selecting a provider auto-populates recommended host/port/TLS defaults, encrypts `SMTP_PASS` at rest with AES-256-GCM *(with `Reveal` button)*, and includes **`🔌 Test Connection`** and **`📧 Send Test Email`** diagnostics (audited under `SMTP_TEST`).
  4. **🔒 Auth, Lockout, Burn-Links, Passports, JIT & Security Policy:** `ALLOW_PASSWORD_LOGIN`, **`ALLOW_OTP_LOGIN`** *(default enabled; toggling off removes the OTP tab on the login UI and blocks `/api/v1/auth/otp/send` + OTP login with HTTP `403` and `OTP_LOGIN_BLOCKED` audit logging)*, **`REQUIRE_TOTP_2FA`** *(with quick header button **📱 Force TOTP 2FA for All Users** enforcing offline QR enrollment at login)*, **`🧹 Run Retention Cleanup Now`** (`OWNER` on-demand execution of trash & audit retention cleanup), `MIN_PASSWORD_LENGTH`, **`REQUIRE_STRONG_PASSWORD`**, `MAX_FAILED_LOGIN_ATTEMPTS`, `LOCKOUT_MINUTES`, **`ALLOW_SELF_JIT_APPROVAL`**, **`MAX_JIT_DURATION_HOURS`** *(1–720h ceiling for JIT requests)*, **`REQUIRE_PASSPORT_IP_ALLOWLIST`** *(mandatory CIDR/IP binding on Machine Passports)*, **`MAX_PASSPORT_TOKEN_TTL`** *(ceiling on Passport JWT lifetime: `15m`, `1h`, `4h`, `12h`, `24h`)*, **`ALLOW_EXTERNAL_SHARE_LINKS`**, **`REQUIRE_EXTERNAL_SHARE_PIN`**, **`MAX_EXTERNAL_SHARE_VIEWS`** *(burn-link master switch, mandatory PIN, and max view count cap)*, **`CREDENTIAL_EXPORT_MODE`** *(🔒 encrypted files only by default, also readable CSV, JSON and `.env` files, or no exports at all)*, **`VAULT_READ_ONLY_MODE`** *(Incident Read-Only Freeze switch)*, `OTP_EXPIRY_MINUTES`, `CLIPBOARD_CLEAR_SECONDS`, **`DEFAULT_ROTATION_DAYS`**, `AUDIT_RETENTION_DAYS`, **`AUDIT_AUTO_PRUNE_ENABLED`**, **`TRASH_RETENTION_DAYS`** *(auto-purge soft-deleted Vault Trash secrets after N days)*, **`ENABLE_SCHEDULED_SECURITY_DIGEST`** *(automated daily webhook Security Digest toggle)*, `MAX_EXTERNAL_SHARE_HOURS`, **`MAX_INTERNAL_SHARE_DAYS`**.
  5. **💻 Session Management:** Configure **`ACCESS_TOKEN_TTL_MINUTES`**, **`SESSION_IDLE_TIMEOUT_MINUTES`**, **`INVALIDATE_SESSIONS_ON_RESTART`** *(default enabled: revokes active sessions on API container restart so browsers force immediate re-login)*, and **`MAX_ACTIVE_SESSIONS_PER_USER`** *(optional concurrency cap evicting oldest sessions)*, manage **Live Active Sessions** directly in Settings (`OWNER`/`ADMIN` can inspect & kick user sessions per RBAC hierarchy; `USER`/`AUDITOR` see their own active sessions with **🚪 Sign Out Other Devices**), and allow platform administrators to trigger **🚨 Emergency Purge All Globally** (`"REVOKE ALL SESSIONS"` confirmation) during security incidents.
  6. **🌐 Network & IP / Subnet Restrictions:** Enable **`ENABLE_GLOBAL_IP_RESTRICTION`**, specify **`GLOBAL_ALLOWED_IPS`** (IPv4/IPv6/CIDR ranges, e.g. `192.168.1.0/24, 10.0.0.0/8`), configure **`TRUSTED_PROXIES`** *(hot-reloaded proxy presets/CIDRs for `X-Forwarded-For` resolution)*, and toggle `ALLOW_INTERNAL_WEBHOOK_URLS`.
- **💾 Backup & KEK Recovery (Platform Administrators Only):** Export scrypt + AES-256-GCM encrypted `.ivbackup.json` snapshots, restore cleanly onto a target server, or convert remaining records with **Master KEK Rotation Re-Wrap**. To change `ENCRYPTION_MASTER_KEY`, use `rotate-key` on the server as described in [`PRODUCTION.md`](./PRODUCTION.md#rotating-encryption_master_key): until the records are converted, nobody with an authenticator can sign in. For complete backups of the database, use `bash scripts/backup.sh`.
- **🎭 Load Dummy Demo Data (Platform Administrators Only):** Enforces a **production-safety confirmation modal** (acknowledgment checkbox + typing `LOAD DEMO DATA`, verified server-side) before seeding **5 Organizations, 15 Projects, custom environments, nested folders, 210+ typed credentials, active multi-level shares, JIT requests, Machine Passports, and Alert webhooks** for demonstrations.
- **☢️ Clean All Data — Danger Zone (Platform Administrators Only):** Requires a **2-step confirmation** (checkbox + typing `DELETE ALL DATA`) before wiping all data cleanly (with an option for full factory reset).

---

## 👤 12. Operator Profile, Offline TOTP 2FA, Avatars & Recovery Codes

Open your avatar chip in the top-right bar or navigate to **`/profile`**:
- Customize your **Avatar** (upload an air-gapped PNG/JPEG/WebP raster image up to 280KB or select an Emoji/Initials badge — SVG/external URLs are blocked and avatars sync across TopBar, Sidebar, and Organization Members).
- Update **Display Name**, **Job Title**, **Department**, **Phone**, **Timezone**, and **Bio**.
- **📱 Enable Offline Authenticator App 2FA (TOTP):** Click **Enable Authenticator 2FA**, scan the locally generated QR code *(works 100% air-gapped)* or copy the Base32 key into Google Authenticator / Authy / 1Password, and verify with a 6-digit code. Once enabled, password logins require the 6-digit TOTP code (`requiresTotp`). When an Admin enables **`REQUIRE_TOTP_2FA`** in Settings, un-enrolled users are prompted to complete QR setup directly during sign-in and cannot disable 2FA.
- **💻 My Recent Signed-In History (Max 5 Latest) & User-Only Sign Out All Other Sessions:** Under Password & Recovery Codes, inspect your account's latest 5 logins (IP address, browser/OS, auth method, active/revoked status, and `✓ This PC` badge). Click **🚫 Sign Out All Other Sessions (My Account)** to immediately sign out *your own account* from every other PC/browser without affecting other organization users or your current active browser.
- **💾 Emergency Recovery Codes:** Regenerate and save 8 single-use codes via **💾 Save Code** (`infravault-recovery-codes.txt`).

---

## 🖥️ 13. Live System Info & Troubleshooting

Open **`System Info`** (`/system-info`) to inspect:
- **⚡ Control Plane API (`infra_vault_api`):** Node.js version, platform, uptime, RSS/heap memory, and base URL.
- **🌐 Web Frontend (`infra_vault_web`):** Live HTTP container probe health & latency, **`ENABLE_CONSOLE_LOG`** status (`ENABLED` / `MUTED`), and active **`LOG_LEVEL`**.
- **🗄️ PostgreSQL 18 & Redis 8:** Engine version, live ping latencies, and 8 real-time table counts (**Orgs**, **Projects**, **Users**, **Credentials**, **Custom Roles**, **Settings**, **Active Sessions**, and **TOTP 2FA Users**).
- **📱 2FA, Session & IP Guardrails + Hardened Runtime Subsystems:** **`REQUIRE_TOTP_2FA`** enforcement status (`ENFORCED` / `OPTIONAL`), TOTP enrollment coverage, live operator sessions, Global IP/CIDR allowlist state, AES-256-GCM DEK/KEK cipher status, HMAC audit signer state (**Dedicated Secret** or **Domain-Separated Subkey**), Next.js CSP + `HttpOnly` refresh cookies, Docker `cap_drop: [ALL]` isolation, and password/lockout/idle security policies.

### Common Troubleshooting
| Symptom | Cause & Fix |
| :--- | :--- |
| **Browser warns about the certificate** | In `self-signed` (`internal`) mode, import `deploy/certs/infra-vault-ca.crt` (exported by `scripts/start-lan.sh` or `docker compose exec -T traefik cat /tls/ca.crt`) as a trusted root certificate, or configure **Let's Encrypt** (`TLS_CONFIG=letsencrypt`) or **Custom/Managed SSL** (`TLS_CONFIG=custom`). See [`PRODUCTION.md`](./PRODUCTION.md#4-certificate--ssl-setup-3-methods). |
| **`infra_vault_traefik` fails to start or is unhealthy** | Check `docker compose logs traefik` — common causes include missing/mismatched `.pem` files in `deploy/certs`, missing `LETSENCRYPT_EMAIL` for `letsencrypt` mode, or invalid addresses in `SITE_ORIGINS`. |
| **Answer `404` for a valid server IP/domain** | The `Host` header in the browser is not listed in `SITE_ORIGINS`. Add it in `.env` and run `docker compose up -d traefik`. |
| **Traefik Dashboard returns `403` or connection refused** | By default, Traefik Dashboard (`:8088/dashboard/`) binds `127.0.0.1` and blocks non-RFC1918 IPs via `ipAllowList`. Use `http://127.0.0.1:8088/dashboard/` locally, re-run `scripts/start-lan.sh`, or configure `TRAEFIK_DASHBOARD_ALLOW_IPS`. |
| **"Infra Vault is not available right now" or `502`/`503`** | Traefik is running, but the web app or API does not answer. See `docker compose ps` and `docker compose logs api frontend`. |
| **Answer `429` from Traefik** | More than 100 requests per second (`burst: 500`) or 300 concurrent requests from one address. Automated clients should wait and use `/runtime-bundle` instead of single requests. |
| **Lost authenticator and recovery codes** | A server operator runs `docker compose exec api npm run admin -- reset-mfa <email>`. |
| **Every client has the same IP address** | Docker Desktop (Windows, macOS) hides the real address of clients, so IP allowlists and per-IP limits cannot tell them apart. Run production on a Linux host. |
| **Passport answers `PASSPORT_UNBOUND`** | It was created before passports belonged to a project. Bind it under **Access & Roles → Machine Passports**. |
| **There is no Export button** | Your role does not include exporting, your access is temporary, or exports are switched off in the settings. See [who can export](#e--export-credentials-to-a-file). |
| **CSV, JSON and `.env` are grey in the export** | Only encrypted files are allowed. A platform administrator can change **Settings → Security & Auth → Credential Export Files**. A `.env` file also needs a single environment of one project. |
| **"The passphrase is wrong, or the file was changed or damaged"** | Check the passphrase, and copy the file again without opening it in an editor. A lost passphrase cannot be recovered: export again. |
| **The import says "damaged characters" or "looks like a long number"** | The spreadsheet changed the file. Save it as **CSV UTF-8**, and format the columns as **Text** before you enter long numbers. |
| **Import and Export are grey** | The freeze mode (`VAULT_READ_ONLY_MODE`) is active. |
| **"The folder above can hold each name only once"** | You are deleting a folder but keeping its credentials, and one of their names already exists in the folder above. Rename or move the credential first, or delete the folder together with its content. |
| **"These credentials are too large to be loaded at once"** | A program asks for more than 32 MB. Give it one folder instead of the whole environment (`--folder`, or `folderPath` in `.infravault.json`). |
| **Forgot OTP in local dev** | Ensure `NODE_ENV=development` and `PRINT_OTP_IN_LOG=true`, then check `docker logs infra_vault_api --tail 30`. |
| **LAN access blocked by CORS** | Add your address (`https://<LAN_IP>:8443`) to `SITE_ORIGINS` in `.env` and run `docker compose up -d`, or re-run `bash scripts/start-lan.sh`. |
| **Swagger `/api-docs` returns `401` or `404`** | Ensure **Swagger OpenAPI Documentation UI** is enabled under **Settings → Swagger** (`ENABLE_SWAGGER=true`), and open Swagger from **Settings → Open `/api-docs` ↗** (or pass `Authorization: Bearer <token>`) because `/api-docs` and `/docs` require authentication. |
| **Clean database reset needed** | This deletes all organizations, accounts and secrets. Run `docker compose down -v && docker compose up -d --build` and verify `All migrations have been successfully applied.` in `docker compose logs migrate`. |


---

## 🪪 14. Enterprise Identity Federation: OIDC, LDAP, SCIM, Role Mapping & Workloads

Configure enterprise single sign-on, directory provisioning, claim-based RBAC mapping, and secretless CI/CD federation across **Settings (`/settings`)** and **Access & Roles (`/access?tab=federation`)**:

1. **🪪 OpenID Connect (OIDC SSO):**
   - Open **`Settings -> OIDC / SSO`**, pick a provider preset (**Arcane / Authentik**, **Keycloak**, **Okta / Entra**, **Pocket ID**), copy the **Redirect URI** (`https://<your-host>:8443/api/v1/auth/oidc/callback`), and register it inside your IdP with **PKCE (`S256`)** enabled.
   - Enter **`OIDC_ISSUER_URL`**, **`OIDC_CLIENT_ID`**, and **`OIDC_CLIENT_SECRET`**, click **`🔍 Test OIDC Discovery`** to verify `.well-known/openid-configuration` & live JWKS keys, enable **`OIDC_ENABLED`**, and **Save & Apply Now**. The sign-in page immediately displays **🪪 Sign in with `<Provider>`**.
   - Security defaults: **`OIDC_REQUIRE_VERIFIED_EMAIL=true`** and **`OIDC_AUTO_MERGE_EXISTING=false`** block email-based account pre-hijacking unless explicitly enabled by an administrator.
2. **🗂️ LDAP / Active Directory:**
   - Open **`Settings -> LDAP / Active Directory`**, enter your **`ldaps://`** or StartTLS **`ldap://`** endpoint (`LDAP_SERVER_URL`), bind service DN (`LDAP_BIND_DN` + encrypted `LDAP_BIND_PASSWORD`), search base (`LDAP_BASE_DN`), and filter (`LDAP_USER_FILTER`).
   - Click **`🔌 Test LDAP Bind & Search`** (optionally entering a test username) to confirm DN lookup & group resolution before turning on **`LDAP_ENABLED`**. Users sign in on the **`🗂️ LDAP / AD`** login tab.
3. **🎭 Role Mapping Rules & 🧪 Live Simulator (`Access & Roles -> Federation & SCIM` or `Settings -> SCIM, Role Mapping & Federation`):**
   - Add rules mapping `OIDC`, `LDAP`, `SCIM`, or `ANY` claims (`groups`, `department`, nested paths) via `EXACT`, `PREFIX`, `CONTAINS`, or ReDoS-protected `REGEX` operators to Organization Roles (`USER`, `AUDITOR`, `ADMIN`, or `OWNER`), Custom Roles, and Project Roles.
   - Use **Dry-Run Claim & Group Simulator** with sample groups/JSON claims to preview resulting roles before rolling out to users.
4. **🔁 SCIM 2.0 Directory Provisioning:**
   - In **`Federation & SCIM -> SCIM 2.0 Tokens`**, copy the SCIM Base URL (`https://<your-host>:8443/api/v1/scim/v2`) and issue a scoped Bearer token (`scim_...`) restricted to your IdP's source CIDR ranges.
   - Deprovisioning a user via SCIM (`active: false` or `DELETE /Users/:id`) immediately revokes all active `UserSession`s, revokes active micro-shares (`OFFBOARD_SHARES_REVOKED`), and logs `SCIM_USER_DEPROVISION`.
5. **🤖 Federated Workload Credentials (Secretless CI/CD & Kubernetes):**
   - Open **`Federation & SCIM -> Federated Workloads`**, select a preset (**GitHub Actions**, **GitLab CI**, **Kubernetes**, or **Custom OIDC**), specify the target project, `sub` glob (`repo:org/app:environment:production`), optional `claimConditions`, allowed runner CIDRs, and granted environment scopes.
   - Copy the generated `POST /api/v1/auth/federated-login` snippet into your pipeline to exchange short-lived OIDC ID tokens for scoped Vault Bearer JWTs without static API keys.
