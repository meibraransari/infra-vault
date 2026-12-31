-- Per-Project Environment Role Scoping ("Environment Role" on ProjectMember)
-- Empty array = all environments permitted; non-empty array = restricted strictly to listed env slugs.

ALTER TABLE "ProjectMember"
  ADD COLUMN "allowed_environments" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
