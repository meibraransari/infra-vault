-- Add JIT auto-expiry timestamp column to ProjectMember
ALTER TABLE "ProjectMember" ADD COLUMN "jit_expires_at" TIMESTAMP(3);

CREATE INDEX "ProjectMember_jit_expires_at_idx" ON "ProjectMember"("jit_expires_at");
