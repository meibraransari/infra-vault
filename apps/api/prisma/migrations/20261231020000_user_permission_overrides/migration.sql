-- Tracked migration for per-user micro-level RBAC permission overrides on UserTenant
ALTER TABLE "UserTenant"
  ADD COLUMN IF NOT EXISTS "granted_permissions" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN IF NOT EXISTS "revoked_permissions" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
