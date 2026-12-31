# 🛠️ Contributing to Infra Vault

Thank you for your interest in contributing to **Infra Vault** ([github.com/meibraransari/infra-vault](https://github.com/meibraransari/infra-vault))!  
We welcome bug fixes, security hardening, UI/UX refinements, credential templates, runtime CLI improvements, and documentation updates.

> 📜 **Important Licensing Note:** All contributions submitted to this repository are licensed under the project's license, [**PolyForm Noncommercial 1.0.0 (`LICENSE`)**](./LICENSE). Infra Vault is free for noncommercial use. Commercial use, including selling it or using it inside a company, needs written permission from the author.

---

## 🔒 1. Reporting Security Vulnerabilities

**Please do NOT report security vulnerabilities in public GitHub Issues or Pull Requests.**

If you discover a cryptographic flaw, authentication bypass, RBAC escalation, SSRF vector, or secret-leak risk:
1. Report it privately to the maintainer (**Ibrar Ansari**) as described in [`SECURITY.md`](./SECURITY.md).
2. Include clear reproduction steps, affected endpoints/files, and potential impact.
3. Never commit or paste real API tokens, `.env` secrets, private keys, or customer credentials into issues, tests, or commits.

---

## 🚀 2. Setting Up Your Development Environment

### Prerequisites
- **Docker** & **Docker Compose** (PostgreSQL 18 & Redis 8.12 run automatically in containers)
- **Node.js 24 LTS** (see `.nvmrc`) & **npm** (for local linting or TypeScript checks)
- **Git** & **Bash**

### Quick Local Clone & Clean Stack Verification
```bash
git clone https://github.com/meibraransari/infra-vault.git
cd infra-vault

# Option A: Automated LAN + secret setup & Docker startup
bash scripts/start-lan.sh

# Option B: Manual .env setup + clean build
bash -c 'source scripts/lib.sh && ensure_env_file'   # Creates .env with strong random secrets
docker compose down -v && docker compose up -d --build --wait
```

Always check API startup logs after database or backend changes to verify every migration applies cleanly from scratch:
```bash
docker compose logs migrate api
```

---

## 🏗️ 3. Architecture & Mandatory Engineering Checklist

Before opening a Pull Request, verify that your changes respect all core Infra Vault invariants:

### ✅ Security, RBAC & Isolation
- Every protected API route uses `authenticate` (`jti` revocation check + live DB user/role check) and `rbacMiddleware(...)` / `assertProjectAccess(...)`.
- Never return decrypted secret plaintext or KEKs/DEKs in list endpoints, error logs, or browser-cacheable responses (`Cache-Control: no-store`).
- Cross-tenant and non-member boundaries must remain airtight; micro-level shares (`TENANT`, `PROJECT`, `ENVIRONMENT`, `FOLDER`, `SUBFOLDER`, `CREDENTIAL`) must never escalate into Organization or Project memberships.
- Functions that list, change or revoke shares must keep to `findShareReach(...)`: project admins manage the shares of their projects, not those of others. The same holds for every route opened with `orAsProjectAdmin`. Answer `404` for shares out of reach, like for ones that do not exist.
- Files with decrypted values are made only by the server, after `assertExportAccess(...)`. Never collect values in the browser to build a file. Shares, temporary access and passports never include exporting.
- Compare folder paths with the helpers in `utils/folder-path.ts`. In database filters, `_` stands for any character, so a plain `startsWith` reaches into other folders.
- Outbound HTTP requests (such as alert webhooks) must preserve the checks in `webhook-transport.ts` (address checked at every delivery, connection pinned to it, no redirects).

### ✅ Complete Audit Trail Coverage
- **Every state-changing, read/reveal, export, verification, sharing, JIT, role, passport, and settings action must record an HMAC-chained audit entry** via `safeLogAuditEvent(...)` or `secretService.logAudit(...)`.
- Add new audit action names to the filter & webhook subscription lists in [audit/page.tsx](./apps/frontend/src/app/(protected)/audit/page.tsx) and [alerts/page.tsx](./apps/frontend/src/app/(protected)/alerts/page.tsx).

### ✅ Traefik HTTPS Gateway (`deploy/traefik/`)
- **Never** mount `/var/run/docker.sock` into Traefik or enable `api.insecure: true`; always route via the dynamic File Provider generated in `deploy/traefik/start.sh` and guard the local-IP dashboard (`:8088`) with `ipAllowList`.
- Never log request paths (`RequestPath`), query parameters, or request headers in Traefik access logs (`defaultMode: drop`): share links and auth headers contain sensitive tokens.
- Untrusted `forwardedHeaders.insecure` must remain `false` and `aliasHeadersStrategy: reject` must stay enabled so client headers cannot spoof `X-Forwarded-*`.
- New API paths outside `/api/`, `/docs`, `/api-docs`, and `/health` need a matching rule in `deploy/traefik/start.sh`.
- Requests default to `2 MB` (`limit-body-2m`). Routes needing larger uploads get an exact `Path(...)` router with `limit-body-12m` or `limit-body-64m`, and must authenticate before reading the body (`middlewares/file-transfer.ts`).
- Pin new base images in `Dockerfile` and `docker-compose.yml` by SHA-256 digest (`npm run check:images`).

### ✅ Prisma Schema & From-Scratch Migrations
- If you modify `apps/api/prisma/schema.prisma`, you **must** generate/add a tracked SQL migration folder inside `apps/api/prisma/migrations/<timestamp>_<name>/migration.sql`.
- Test from a completely empty database, **which deletes all local data** (`docker compose down -v && docker compose up -d --build --wait`) and confirm `All migrations have been successfully applied.` appears in `docker compose logs migrate`.

### ✅ 100% Offline / Air-Gapped Packaging
- **Do NOT add external CDN links** (`https://fonts.googleapis.com`, `cdn.jsdelivr.net`, `unpkg.com`, etc.) in CSS, HTML, or Next.js components.
- Fonts and assets must be bundled locally (e.g., via `@fontsource/*` packages or static assets in `apps/frontend/public/`).

### ✅ Code Quality & Style
- Keep routes thin (`apps/api/src/routes/`), validation strict with Zod (`apps/api/src/schemas/`), business logic inside `apps/api/src/services/`, and shared helpers free of duplication.
- Preserve responsive layouts, dark-glass theme tokens in `globals.css`, accessible buttons, and both **Card View** and **Row View** parity where applicable.

---

## 📝 4. Pull Request & Commit Workflow

1. **Fork & Branch** from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```
2. **Use Conventional Commits:**
   - `feat:` new feature (e.g., `feat: add SSH key passphrase rotation`)
   - `fix:` bug fix (e.g., `fix: handle root folder path scope filter`)
   - `security:` security hardening fix
   - `docs:` updates to `README.md`, `USAGE_GUIDE.md`, `API_REFERENCE.md`
   - `chore:` build, Dockerfile, or maintenance updates
3. **Update Documentation:**
   - Update [`README.md`](./README.md) for major features or architecture changes.
   - Update [`USAGE_GUIDE.md`](./USAGE_GUIDE.md) for any new UI workflows or settings.
   - Update [`PRODUCTION.md`](./PRODUCTION.md) for anything that changes how the stack is set up or operated.
   - Update [`API_REFERENCE.md`](./API_REFERENCE.md) for any new/modified REST endpoints or parameters.
4. **Verify Before Submitting:**
   ```bash
   # Lint, types and tests (the API tests need a disposable PostgreSQL and Redis)
   npm run lint && npm test && npm run check:images

   # TypeScript builds inside containers cleanly + zero migration errors
   docker compose down -v && docker compose up -d --build --wait
   docker compose logs migrate api
   ```
5. **Open a Pull Request** describing what changed, why, migration notes (if any), and screenshots for UI changes.

---

## 📜 5. Code of Conduct

All participants are expected to follow our [**Code of Conduct (`CODE_OF_CONDUCT.md`)**](./CODE_OF_CONDUCT.md). Thank you for helping keep Infra Vault secure, reliable, and open for everyone to self-host!
