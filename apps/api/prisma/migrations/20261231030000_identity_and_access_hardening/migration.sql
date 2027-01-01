-- Deactivation, directory ids and groups belong to one organization instead of the whole account.
-- Role mapping remembers what it gave, and an approved access request no longer replaces the own role.

-- ─── Organization memberships ───────────────────────────────────────────────
ALTER TABLE "UserTenant"
  ADD COLUMN "suspended_at" TIMESTAMP(3),
  ADD COLUMN "role_source" TEXT NOT NULL DEFAULT 'MANUAL',
  ADD COLUMN "scim_external_id" TEXT;

-- ─── Project memberships ────────────────────────────────────────────────────
ALTER TABLE "ProjectMember"
  ADD COLUMN "elevated_role" "ProjectRole",
  ADD COLUMN "elevated_until" TIMESTAMP(3),
  ADD COLUMN "source" TEXT NOT NULL DEFAULT 'MANUAL';

CREATE INDEX "ProjectMember_elevated_until_idx" ON "ProjectMember"("elevated_until");

-- ─── SCIM groups ────────────────────────────────────────────────────────────
CREATE TABLE "scim_group" (
  "id" TEXT NOT NULL,
  "tenant_id" TEXT NOT NULL,
  "display_name" TEXT NOT NULL,
  "external_id" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "scim_group_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "scim_group_tenant_id_display_name_key" ON "scim_group"("tenant_id", "display_name");

CREATE TABLE "scim_group_member" (
  "group_id" TEXT NOT NULL,
  "membership_id" TEXT NOT NULL,

  CONSTRAINT "scim_group_member_pkey" PRIMARY KEY ("group_id", "membership_id")
);

CREATE INDEX "scim_group_member_membership_id_idx" ON "scim_group_member"("membership_id");

ALTER TABLE "scim_group"
  ADD CONSTRAINT "scim_group_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "scim_group_member"
  ADD CONSTRAINT "scim_group_member_group_id_fkey"
  FOREIGN KEY ("group_id") REFERENCES "scim_group"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "scim_group_member"
  ADD CONSTRAINT "scim_group_member_membership_id_fkey"
  FOREIGN KEY ("membership_id") REFERENCES "UserTenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ─── Existing data ──────────────────────────────────────────────────────────
-- Accounts that a directory created belong to its organization, like accounts of invited people.
UPDATE "User" AS u
SET "home_tenant_id" = m."tenant_id"
FROM "UserTenant" AS m
WHERE m."user_id" = u."id"
  AND u."home_tenant_id" IS NULL
  AND u."external_provider" = 'SCIM' AND u."auth_provider_id" = 'scim-2.0'
  AND (SELECT COUNT(*) FROM "UserTenant" AS o WHERE o."user_id" = u."id") = 1;

-- Accounts a directory had deactivated stay locked out, now in each of their organizations.
UPDATE "UserTenant" AS m
SET "suspended_at" = COALESCE(u."last_synced_at", CURRENT_TIMESTAMP)
FROM "User" AS u
WHERE u."id" = m."user_id" AND u."scim_active" = false;

-- The account as a whole is only locked by its home organization.
UPDATE "User" AS u
SET "scim_active" = true
WHERE u."scim_active" = false
  AND u."home_tenant_id" IS NULL
  AND EXISTS (SELECT 1 FROM "UserTenant" AS m WHERE m."user_id" = u."id");

-- Ids and groups that came through SCIM move to the organization they came from. Where an account has
-- several organizations nobody can tell which one that was; its next synchronization sends them again.
-- An ordinary table, dropped again below: the role that runs the migrations may not create temporary ones.
CREATE TABLE "scim_origin" AS
SELECT MIN(m."id") AS "membership_id", MIN(m."tenant_id") AS "tenant_id", m."user_id"
FROM "UserTenant" AS m
WHERE EXISTS (SELECT 1 FROM "scim_token" AS t WHERE t."tenant_id" = m."tenant_id")
GROUP BY m."user_id"
HAVING (SELECT COUNT(*) FROM "UserTenant" AS o WHERE o."user_id" = m."user_id") = 1;

UPDATE "UserTenant" AS m
SET "scim_external_id" = found."external_subject"
FROM (
  SELECT o."membership_id", u."external_subject",
         ROW_NUMBER() OVER (PARTITION BY o."tenant_id", u."external_subject" ORDER BY u."createdAt", u."id") AS "position"
  FROM "scim_origin" AS o
  JOIN "User" AS u ON u."id" = o."user_id"
  WHERE u."external_provider" = 'SCIM' AND u."external_subject" IS NOT NULL
) AS found
WHERE m."id" = found."membership_id" AND found."position" = 1;

INSERT INTO "scim_group" ("id", "tenant_id", "display_name", "updated_at")
SELECT gen_random_uuid()::text, named."tenant_id", named."display_name", CURRENT_TIMESTAMP
FROM (
  SELECT DISTINCT o."tenant_id", g."display_name"
  FROM "scim_origin" AS o
  JOIN "User" AS u ON u."id" = o."user_id" AND (u."external_provider" IS NULL OR u."external_provider" = 'SCIM')
  CROSS JOIN LATERAL unnest(u."external_groups") AS g("display_name")
) AS named;

INSERT INTO "scim_group_member" ("group_id", "membership_id")
SELECT DISTINCT s."id", o."membership_id"
FROM "scim_origin" AS o
JOIN "User" AS u ON u."id" = o."user_id" AND (u."external_provider" IS NULL OR u."external_provider" = 'SCIM')
CROSS JOIN LATERAL unnest(u."external_groups") AS g("display_name")
JOIN "scim_group" AS s ON s."tenant_id" = o."tenant_id" AND s."display_name" = g."display_name";

DROP TABLE "scim_origin";

UPDATE "User"
SET "external_groups" = ARRAY[]::TEXT[]
WHERE "external_provider" IS NULL OR "external_provider" = 'SCIM';

UPDATE "User"
SET "external_subject" = NULL, "auth_provider_id" = NULL
WHERE "external_provider" IS NULL OR "external_provider" = 'SCIM';

-- An identity at the provider opens exactly one account: the one that was linked first.
UPDATE "User" AS u
SET "external_provider" = NULL, "external_subject" = NULL, "auth_provider_id" = NULL
FROM (
  SELECT "id", ROW_NUMBER() OVER (
    PARTITION BY "external_provider", "auth_provider_id", "external_subject" ORDER BY "createdAt", "id"
  ) AS "position"
  FROM "User"
  WHERE "external_provider" IS NOT NULL AND "auth_provider_id" IS NOT NULL AND "external_subject" IS NOT NULL
) AS linked
WHERE u."id" = linked."id" AND linked."position" > 1;

-- A role that the directory gave can also be taken back by it. Which ones it gave is in the audit log:
-- the member still has the role of the last mapping, and nobody has changed it by hand since then.
UPDATE "UserTenant" AS m
SET "role_source" = applied."source"
FROM (
  SELECT DISTINCT ON ("tenant_id", "resourceId")
    "tenant_id", "resourceId" AS "user_id", "createdAt" AS "applied_at",
    "metadata"->>'sourceType' AS "source",
    "metadata"->>'resolvedOrgRole' AS "role",
    "metadata"->>'resolvedCustomRoleId' AS "custom_role_id"
  FROM "AuditLog"
  WHERE "action" = 'ROLE_MAPPING_APPLIED' AND "tenant_id" IS NOT NULL
  ORDER BY "tenant_id", "resourceId", "createdAt" DESC
) AS applied
WHERE m."tenant_id" = applied."tenant_id" AND m."user_id" = applied."user_id"
  AND applied."source" IN ('OIDC', 'LDAP', 'SCIM')
  AND m."role"::text = applied."role"
  AND m."custom_role_id" IS NOT DISTINCT FROM applied."custom_role_id"
  AND NOT EXISTS (
    SELECT 1 FROM "AuditLog" AS a
    WHERE a."tenant_id" = m."tenant_id" AND a."resourceId" = m."user_id"
      AND a."action" IN ('MEMBER_INVITE', 'MEMBER_ROLE_UPDATE', 'MEMBER_RESTORE')
      AND a."createdAt" > applied."applied_at"
  );

UPDATE "ProjectMember" AS p
SET "source" = applied."source"
FROM (
  SELECT DISTINCT ON (a."resourceId", g."given"->>'projectId')
    a."resourceId" AS "user_id", a."createdAt" AS "applied_at", a."metadata"->>'sourceType' AS "source",
    g."given"->>'projectId' AS "project_id", g."given"->>'role' AS "role"
  FROM "AuditLog" AS a
  CROSS JOIN LATERAL jsonb_array_elements(
    CASE WHEN jsonb_typeof(a."metadata"->'resolvedProjects') = 'array' THEN a."metadata"->'resolvedProjects' ELSE '[]' END
  ) AS g("given")
  WHERE a."action" = 'ROLE_MAPPING_APPLIED'
  ORDER BY a."resourceId", g."given"->>'projectId', a."createdAt" DESC
) AS applied
WHERE p."user_id" = applied."user_id" AND p."project_id" = applied."project_id"
  AND applied."source" IN ('OIDC', 'LDAP', 'SCIM')
  AND p."role"::text = applied."role"
  AND p."jit_expires_at" IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM "AuditLog" AS a
    WHERE a."project_id" = p."project_id" AND a."resourceId" = p."user_id"
      AND a."action" IN ('PROJECT_MEMBER_ADD', 'PROJECT_MEMBER_UPDATE')
      AND a."createdAt" > applied."applied_at"
  );

-- The alert for a reactivated version was stored under a name that no event has.
UPDATE "WebhookEndpoint"
SET "events" = array_replace("events", 'ACTIVATE_VERSION', 'VERSION_ACTIVATE')
WHERE 'ACTIVATE_VERSION' = ANY("events");

DROP INDEX "User_external_provider_external_subject_idx";
CREATE UNIQUE INDEX "User_external_provider_auth_provider_id_external_subject_key"
  ON "User"("external_provider", "auth_provider_id", "external_subject");
CREATE UNIQUE INDEX "UserTenant_tenant_id_scim_external_id_key" ON "UserTenant"("tenant_id", "scim_external_id");
