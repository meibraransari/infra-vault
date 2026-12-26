-- CreateTable
CREATE TABLE "builtin_role_override" (
    "id" TEXT NOT NULL,
    "tenant_id" TEXT NOT NULL,
    "role_key" "Role" NOT NULL,
    "name" TEXT,
    "description" TEXT,
    "color" TEXT,
    "permissions" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updated_at" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "builtin_role_override_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "builtin_role_override_tenant_id_idx" ON "builtin_role_override"("tenant_id");

-- CreateIndex
CREATE UNIQUE INDEX "builtin_role_override_tenant_id_role_key_key" ON "builtin_role_override"("tenant_id", "role_key");

-- AddForeignKey
ALTER TABLE "builtin_role_override" ADD CONSTRAINT "builtin_role_override_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;
