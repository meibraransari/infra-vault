-- Session Manager table tracking active user logins, IPs, User-Agents, and administrative kickouts
CREATE TABLE "user_session" (
    "id" TEXT NOT NULL,
    "user_id" TEXT NOT NULL,
    "tenant_id" TEXT,
    "jti" TEXT NOT NULL,
    "refresh_jti" TEXT,
    "ip_address" TEXT,
    "user_agent" TEXT,
    "auth_method" TEXT NOT NULL DEFAULT 'PASSWORD',
    "epoch" INTEGER NOT NULL DEFAULT 1,
    "last_active_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "expires_at" TIMESTAMP(3) NOT NULL,
    "revoked_at" TIMESTAMP(3),
    "revoked_by" TEXT,
    "revoke_reason" TEXT,
    "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "user_session_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "user_session_jti_key" ON "user_session"("jti");
CREATE UNIQUE INDEX "user_session_refresh_jti_key" ON "user_session"("refresh_jti");
CREATE INDEX "user_session_user_id_revoked_at_idx" ON "user_session"("user_id", "revoked_at");
CREATE INDEX "user_session_tenant_id_revoked_at_last_active_at_idx" ON "user_session"("tenant_id", "revoked_at", "last_active_at");
CREATE INDEX "user_session_expires_at_idx" ON "user_session"("expires_at");

ALTER TABLE "user_session" ADD CONSTRAINT "user_session_user_id_fkey" FOREIGN KEY ("user_id") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "user_session" ADD CONSTRAINT "user_session_tenant_id_fkey" FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE SET NULL ON UPDATE CASCADE;
