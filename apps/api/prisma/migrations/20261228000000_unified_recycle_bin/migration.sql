-- Unified Recycle Bin support across Projects, Secrets, Vault Environments, Folders, Custom Roles & Webhooks

-- 1. Soft-delete columns on Project
ALTER TABLE "Project" ADD COLUMN IF NOT EXISTS "is_deleted" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "Project" ADD COLUMN IF NOT EXISTS "deleted_at" TIMESTAMP(3);
ALTER TABLE "Project" ADD COLUMN IF NOT EXISTS "deleted_by_id" TEXT;
CREATE INDEX IF NOT EXISTS "Project_tenant_id_is_deleted_idx" ON "Project"("tenant_id", "is_deleted");

-- 2. Deleted-by tracking column on Secret
ALTER TABLE "Secret" ADD COLUMN IF NOT EXISTS "deleted_by_id" TEXT;

-- 3. Unified Recycle Bin snapshots for structural / admin deleted items
CREATE TABLE IF NOT EXISTS "recycle_bin_entry" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "project_id" TEXT,
    "entity_type" TEXT NOT NULL,
    "entity_id" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "subtitle" TEXT,
    "environment" TEXT,
    "folder_path" TEXT,
    "deleted_by_id" TEXT,
    "deleted_by_email" TEXT,
    "deleted_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "snapshot" JSONB NOT NULL,
    "related_secret_ids" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "metadata" JSONB,

    CONSTRAINT "recycle_bin_entry_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "recycle_bin_entry_tenant_id_deleted_at_idx" ON "recycle_bin_entry"("tenant_id", "deleted_at");
CREATE INDEX IF NOT EXISTS "recycle_bin_entry_tenant_id_entity_type_deleted_at_idx" ON "recycle_bin_entry"("tenant_id", "entity_type", "deleted_at");
CREATE INDEX IF NOT EXISTS "recycle_bin_entry_project_id_idx" ON "recycle_bin_entry"("project_id");

DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'recycle_bin_entry_tenant_id_fkey') THEN
        ALTER TABLE "recycle_bin_entry" ADD CONSTRAINT "recycle_bin_entry_tenant_id_fkey"
        FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;
    END IF;
END $$;
