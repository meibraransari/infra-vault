-- Security hardening: platform administrators, pending TOTP secrets, session rotation,
-- versioned audit chain, first-run setup lock and the reviewed security baseline.

-- ─── Users ──────────────────────────────────────────────────────────────────
ALTER TABLE "User"
  ADD COLUMN "is_platform_admin" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "totp_pending_secret_encrypted" TEXT,
  ADD COLUMN "totp_pending_expires_at" TIMESTAMP(3),
  ADD COLUMN "totp_enroll_jti" TEXT,
  ADD COLUMN "totp_last_used_step" INTEGER;

-- Until now any organization owner could act for the whole platform. From here on that needs
-- an explicit flag. The account that installed the platform (the oldest owner) keeps it, so an
-- upgrade does not lock everybody out; nobody else is promoted.
UPDATE "User" SET "is_platform_admin" = true
WHERE "id" = (
  SELECT u."id"
  FROM "User" u
  JOIN "UserTenant" ut ON ut."user_id" = u."id"
  WHERE ut."role" = 'OWNER'
  ORDER BY u."createdAt" ASC, u."id" ASC
  LIMIT 1
);

-- The organization that created an account. An administrator creates the account and the membership
-- in one step, so the first membership tells which organization that was.
ALTER TABLE "User" ADD COLUMN "home_tenant_id" TEXT;
ALTER TABLE "User" ADD CONSTRAINT "User_home_tenant_id_fkey"
  FOREIGN KEY ("home_tenant_id") REFERENCES "Tenant"("id") ON DELETE SET NULL ON UPDATE CASCADE;
UPDATE "User" u
SET "home_tenant_id" = first_membership."tenant_id"
FROM (
  SELECT DISTINCT ON ("user_id") "user_id", "tenant_id", "createdAt"
  FROM "UserTenant"
  ORDER BY "user_id", "createdAt" ASC, "id" ASC
) first_membership
WHERE first_membership."user_id" = u."id"
  AND first_membership."createdAt" BETWEEN u."createdAt" - INTERVAL '1 minute' AND u."createdAt" + INTERVAL '1 minute';

-- Setups that were started but never verified used to sit in the active column.
UPDATE "User" SET "totp_secret_encrypted" = NULL WHERE "totp_enabled" = false;

-- ─── Sessions ───────────────────────────────────────────────────────────────
ALTER TABLE "user_session"
  ADD COLUMN "previous_refresh_jti" TEXT,
  ADD COLUMN "refreshed_at" TIMESTAMP(3),
  ADD COLUMN "reauthenticated_at" TIMESTAMP(3);

-- Tokens issued before this release have no type or audience and are no longer accepted.
UPDATE "user_session"
SET "revoked_at" = CURRENT_TIMESTAMP,
    "revoked_by" = 'system-upgrade',
    "revoke_reason" = 'Security upgrade: sign in again'
WHERE "revoked_at" IS NULL;

-- ─── External share links ───────────────────────────────────────────────────
ALTER TABLE "ExternalShareLink" ADD COLUMN "failed_pin_attempts" INTEGER NOT NULL DEFAULT 0;

-- ─── Audit chain ────────────────────────────────────────────────────────────
ALTER TABLE "AuditLog"
  ADD COLUMN "hash_version" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "chain_key" TEXT,
  ADD COLUMN "sequence" INTEGER,
  ADD COLUMN "prev_hash" TEXT,
  ADD COLUMN "project_ref" TEXT;

CREATE UNIQUE INDEX "AuditLog_chain_key_sequence_key" ON "AuditLog"("chain_key", "sequence");

ALTER TABLE "AuditLog" ADD CONSTRAINT "AuditLog_versioned_fields_check"
  CHECK ("hash_version" = 1 OR ("chain_key" IS NOT NULL AND "sequence" IS NOT NULL AND "prev_hash" IS NOT NULL AND "hmacHash" IS NOT NULL));

CREATE TABLE "audit_chain" (
  "chain_key" TEXT NOT NULL,
  "last_sequence" INTEGER NOT NULL DEFAULT 0,
  "last_hash" TEXT NOT NULL,
  "pruned_sequence" INTEGER NOT NULL DEFAULT 0,
  "pruned_hash" TEXT,
  "legacy_start_hash" TEXT,
  "updated_at" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "audit_chain_pkey" PRIMARY KEY ("chain_key")
);

-- ─── First-run setup ────────────────────────────────────────────────────────
CREATE TABLE "platform_setup" (
  "id" INTEGER NOT NULL DEFAULT 1,
  "setup_token_hash" TEXT,
  "setup_token_expires_at" TIMESTAMP(3),
  "completed_at" TIMESTAMP(3),
  "completed_by_user_id" TEXT,
  "updated_at" TIMESTAMP(3) NOT NULL,
  CONSTRAINT "platform_setup_pkey" PRIMARY KEY ("id"),
  CONSTRAINT "platform_setup_single_row" CHECK ("id" = 1)
);

INSERT INTO "platform_setup" ("id", "completed_at", "updated_at")
SELECT 1, CASE WHEN EXISTS (SELECT 1 FROM "User") THEN CURRENT_TIMESTAMP END, CURRENT_TIMESTAMP;

-- ─── Machine identities ─────────────────────────────────────────────────────
-- A passport now works only in the project it is bound to. Where an organization has exactly one
-- project the binding is unambiguous; in every other case an administrator has to choose.
UPDATE "MachineIdentity" mi
SET "project_id" = only_project."id"
FROM (
  SELECT "tenant_id", MIN("id") AS "id"
  FROM "Project"
  WHERE "is_deleted" = false
  GROUP BY "tenant_id"
  HAVING COUNT(*) = 1
) only_project
WHERE mi."tenant_id" = only_project."tenant_id" AND mi."project_id" IS NULL;

-- ─── Security baseline ──────────────────────────────────────────────────────
-- Only rows that still hold the old built-in default and that no administrator ever saved are
-- moved. A value somebody chose on purpose stays, with its owner recorded in "updated_by".
UPDATE "system_setting" AS s
SET "value" = b."new_value", "updated_at" = CURRENT_TIMESTAMP
FROM (VALUES
  ('REQUIRE_TOTP_2FA',              'false', 'true'),
  ('REQUIRE_STRONG_PASSWORD',       'false', 'true'),
  ('MIN_PASSWORD_LENGTH',           '8',     '12'),
  ('ALLOW_SELF_JIT_APPROVAL',       'true',  'false'),
  ('ALLOW_EXTERNAL_SHARE_LINKS',    'true',  'false'),
  ('REQUIRE_EXTERNAL_SHARE_PIN',    'false', 'true'),
  ('REQUIRE_PASSPORT_IP_ALLOWLIST', 'false', 'true'),
  ('OTP_CONSOLE_FALLBACK',          'true',  'false'),
  ('ACCESS_TOKEN_TTL_MINUTES',      '1440',  '15')
) AS b("key", "old_value", "new_value")
WHERE s."key" = b."key" AND s."value" = b."old_value" AND s."updated_by" IS NULL;

-- Demo accounts used to share one password that was published in the source code. No password
-- matches this value; an administrator can set a new one for a demo account that is still needed.
UPDATE "User" SET "password" = '!' WHERE "email" LIKE '%@demo.infravault.local';
