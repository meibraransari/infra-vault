-- Multi-Level Scope Sharing (Tenant / Organization, Project, and Environment levels)
CREATE TYPE "ShareScopeLevel" AS ENUM ('TENANT', 'PROJECT', 'ENVIRONMENT');

CREATE TABLE "scope_share" (
    "id" TEXT NOT NULL,
    "scope_level" "ShareScopeLevel" NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "project_id" TEXT,
    "environment" TEXT,
    "shared_with_user_id" TEXT NOT NULL,
    "shared_by_user_id" TEXT NOT NULL,
    "permission" "SharePermission" NOT NULL DEFAULT 'READ',
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3),
    "revokedBy" TEXT,
    "note" TEXT,
    "last_accessed_at" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "scope_share_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "scope_share_shared_with_user_id_expiresAt_idx" ON "scope_share"("shared_with_user_id", "expiresAt");
CREATE INDEX "scope_share_tenant_id_project_id_scope_level_idx" ON "scope_share"("tenant_id", "project_id", "scope_level");

ALTER TABLE "scope_share" ADD CONSTRAINT "scope_share_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "scope_share" ADD CONSTRAINT "scope_share_project_id_fkey" FOREIGN KEY ("project_id") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "scope_share" ADD CONSTRAINT "scope_share_shared_with_user_id_fkey" FOREIGN KEY ("shared_with_user_id") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "scope_share" ADD CONSTRAINT "scope_share_shared_by_user_id_fkey" FOREIGN KEY ("shared_by_user_id") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
