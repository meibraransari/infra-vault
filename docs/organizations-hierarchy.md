---
layout: default
title: Organizations, Projects & Folders
section: Core Vault & Sharing
description: Complete guide to Infra Vault's 5-layer tree (Organization -> Project -> Environment -> Nested Folders -> Credentials), A-to-Z sorting, protection locks, and Folder Best Practices.
---

# 🏢 Organizations, Projects, Environments & Nested Folders

Infra Vault organizes infrastructure secrets into a structured **5-layer hierarchical tree** so teams, client accounts, servers, databases, and cloud platforms stay cleanly isolated:

```text
Organization (Tenant — e.g. Acme FinTech)
 └── Project (e.g. Payment Gateway Core)
      └── Environment (Development / Quality / Staging / Production / Custom)
           └── Nested Folder / Sub-Folder (e.g. database/postgres, servers/bastion)
                └── Typed Credential (v1 → vN)
```

Every organization and project list across the **TopBar**, **Org & Project Workspace**, **Manage Orgs**, **Access & Roles**, **Shares**, and **Analytics Dashboards** is automatically sorted in ascending **`A → Z`** natural alphabetical order.

---

## 🧭 1. Navigating Workspaces (`TopBar`, `/workspace` & `Ctrl+K`)

1. **Dynamic TopBar Workspace Switcher:**
   - Sits across the top of every protected page with **auto-sizing Organization and Project dropdowns** that smoothly expand or shrink to display full workspace names without clipping.
   - Switching organization automatically selects the first permitted project (sorted `A → Z`) and refreshes RBAC permissions immediately.
2. **Guided 1-2-3 Org & Project Hub (`/workspace`):**
   - Visual step bar (**① Select Organization** → **② Select Project** → **③ Open Vault**) paired with an interactive multi-organization directory supporting both **Card View** and **Row View**.
   - Click any organization card or project pill to jump straight into its vault, shares, or settings.
3. **Command Palette (`Ctrl+K` / `Cmd+K`) & Sidebar `ℹ️ Info` Quick Guide:**
   - Press `Ctrl+K` (or click **Quick Jump** in the TopBar) from anywhere to search permitted organizations, projects, credentials, and pages.
   - Click the **`Info`** button at the bottom of the left sidebar anytime to open the interactive **6-Step Onboarding Walkthrough (`AppUsageInfoModal`)** for new team members.
4. **⌨️ Working Without a Mouse:**
   - `Enter` or `↓` opens a dropdown, the arrow keys move through it, `Enter` chooses, and `Esc` closes it. In a calendar `↑` / `↓` move by a week and `←` / `→` by a day.
   - `Esc` also closes a dialog (an open dropdown inside it first). The focus stays inside a dialog while it is open and then returns to the button that opened it.
   - One-time links, passport tokens and recovery codes are shown **only once**. While they are on the screen, neither `Esc` nor a click beside the dialog closes it, only its own buttons do.

---

## 🏛️ 2. Managing Organizations & Projects (`/projects`)

Authorized operators (`manage_tenant` / `manage_projects`) can manage multi-tenant boundaries cleanly from **Manage Orgs (`/projects`)**:

- **Organizations (Tenants):**
  - Create dedicated tenants (e.g., *Acme FinTech*, *Client Alpha*, *Internal Platform*) with custom emojis or uploaded raster brand badges (`OrgAvatar`).
  - Rename, inspect live statistics, or launch tenant-wide micro-shares (**🔗 Share Org**).
- **Projects & Operational Metadata:**
  - Create projects inside any organization and tag operational metadata (**`ownerTeam`**, **`stack`**, **`region`**, **`criticality`**, **`repoUrl`**).
  - Switch between **Card View** and **Row View**, filter by keyword, share a project directly (**🔗 Share Project**), or soft-delete a project safely into the **♻️ Recycle Bin** (preserving its encrypted secrets until restored or permanently purged).

---

## 🌿 3. Environments & Production Protection Locks (`/vault`)

Every newly created project comes pre-configured with four lifecycle environments, and administrators can add unlimited custom environments (`+ Add Env`, e.g. `sandbox`, `dr-eu-west`, `edge-prod`):

| Environment | Default Slug | Lock Guard | Recommended Security Policy |
| :--- | :--- | :---: | :--- |
| **Development** | `development` | Unlocked | Local sandbox & non-sensitive test keys only; never mirror live customer secrets here. |
| **Quality (QA)** | `quality` | Unlocked | Automated E2E CI suites & synthetic service accounts rotated on CI schedules. |
| **Staging** | `staging` | Review Recommended | Mirror exact Production folder trees (`api`, `database/postgres`, `kubernetes/ingress`) for zero-drift **Compare Envs** checks. |
| **Production** | `production` | **`🔒 Protected Lock ON`** | Strict least-privilege RBAC, **Environment Role** isolation, Dual-Control JIT, IP-bound Passports & `rotationDays <= 90`. |

### Managing Environments Safely
- **Protection Locks:** Toggle **`🔒 Protected Lock ON`** on sensitive environments so bulk imports, deletions, and destructive edits require explicit confirmation ticks (`protectedEnvAck`).
- **Cascading Slug Renames:** Renaming an environment automatically updates every child credential, folder record, Folder Share, and Scope Share referencing it — preventing orphaned permissions.
- **Environment Role Isolation:** Combine environments with **Per-Project Environment Roles** under **Access & Roles** so developers see only `development` and QA sees only `quality` ([learn more](./rbac-users-jit.html)).

---

## 📂 4. Nested Folders, Infrastructure Metadata & Best Practices Blueprint (`/vault`)

Create Linux/Windows-style nested paths (`server-9`, `server-9/db`, `aws/prod/rds`) displayed in a unified, resizable hierarchical vector tree (`<VaultFolderIcon />` + vertical hierarchy guide rails):

- **Attach Infrastructure Metadata:** Tag any folder with:
  - **`serverHost`** *(e.g. `10.20.4.18` or `pg-primary.internal`)*
  - **`serviceType`** *(e.g. `PostgreSQL 18`, `Redis Cluster`, `NGINX Ingress`)*
  - **`ownerTeam`** *(e.g. `Platform SRE`)*
  - **`notes`** *(e.g. maintenance window or firewall notes)*
- **Folder Rename / Move Integrity:** Moving or renaming `server-9` automatically updates every child subfolder, credential, and active Folder/Sub-Folder share atomically.
- **Strict Prefix Separation:** Matching checks exact `/` path segments (`utils/folder-path.ts`), guaranteeing `web_app` never overlaps `web-app`.

### 📘 Environments & Folder Hierarchy Best Practices Button
For beginners or teams standardizing a new project, click **`📘 Folder Best Practices`** inside **Vault Explorer**:
1. View the copyable multi-service blueprint showing recommended trees across every environment:
   ```text
   Organization (e.g. Acme FinTech)
    └── Project (e.g. Payment Gateway Core)
         └── development / quality / staging / production
              ├── api                     -> JWT_SECRET, STRIPE_API_KEY
              ├── database/postgres       -> PG_PRIMARY_RW, PG_REPLICA_RO
              ├── database/redis          -> REDIS_SESSION, REDIS_QUEUE
              ├── cloud/aws               -> AWS_S3_MEDIA, AWS_SES_SMTP
              ├── cloud/cloudflare        -> CF_DNS_TOKEN, CF_R2_KEY
              ├── kubernetes/ingress      -> K8S_KUBECONFIG, TLS_CERT
              ├── monitoring/observability-> GRAFANA_ADMIN, DATADOG_KEY
              ├── servers/bastion         -> SSH_ED25519_ROOT, WIREGUARD_VPN
              └── ci-cd/pipelines         -> GITHUB_DEPLOY_PAT, TERRAFORM_TOKEN
   ```
2. Use the **1-Click Folder Templates** at the bottom of the modal to create `api`, `database/postgres`, `database/redis`, `cloud/aws`, and sibling folders directly inside your active environment!
