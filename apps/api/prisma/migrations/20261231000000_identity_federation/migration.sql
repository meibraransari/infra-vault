-- Enterprise OIDC SSO, LDAP / Active Directory, SCIM 2.0 Provisioning,
-- Granular Role Mapping Rules, and Federated Workload Credentials.

-- ─── User Federation & SCIM Directory State ─────────────────────────────────
ALTER TABLE "User"
  ADD COLUMN "external_subject" TEXT,
  ADD COLUMN "external_provider" TEXT,
  ADD COLUMN "auth_provider_id" TEXT,
  ADD COLUMN "scim_active" BOOLEAN NOT NULL DEFAULT true,
  ADD COLUMN "external_groups" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  ADD COLUMN "last_synced_at" TIMESTAMP(3);

CREATE INDEX "User_external_provider_external_subject_idx"
  ON "User"("external_provider", "external_subject");

CREATE INDEX "User_scim_active_idx"
  ON "User"("scim_active");

-- ─── Role Mapping Rules (OIDC / LDAP / SCIM) ────────────────────────────────
CREATE TABLE "role_mapping_rule" (
  "id" TEXT NOT NULL,
  "tenant_id" TEXT NOT NULL,
  "source_type" TEXT NOT NULL DEFAULT 'ANY',
  "claim_name" TEXT NOT NULL DEFAULT 'groups',
  "match_type" TEXT NOT NULL DEFAULT 'EXACT',
  "claim_value" TEXT NOT NULL,
  "target_role" "Role" NOT NULL DEFAULT 'USER',
  "target_custom_role_id" TEXT,
  "target_project_id" TEXT,
  "target_project_role" "ProjectRole",
  "priority" INTEGER NOT NULL DEFAULT 100,
  "is_active" BOOLEAN NOT NULL DEFAULT true,
  "description" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "role_mapping_rule_pkey" PRIMARY KEY ("id")
);

CREATE INDEX "role_mapping_rule_tenant_id_is_active_priority_idx"
  ON "role_mapping_rule"("tenant_id", "is_active", "priority");

ALTER TABLE "role_mapping_rule"
  ADD CONSTRAINT "role_mapping_rule_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "role_mapping_rule"
  ADD CONSTRAINT "role_mapping_rule_target_custom_role_id_fkey"
  FOREIGN KEY ("target_custom_role_id") REFERENCES "custom_role"("id") ON DELETE SET NULL ON UPDATE CASCADE;

ALTER TABLE "role_mapping_rule"
  ADD CONSTRAINT "role_mapping_rule_target_project_id_fkey"
  FOREIGN KEY ("target_project_id") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ─── SCIM 2.0 Bearer Tokens ─────────────────────────────────────────────────
CREATE TABLE "scim_token" (
  "id" TEXT NOT NULL,
  "tenant_id" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "token_hash" TEXT NOT NULL,
  "token_prefix" TEXT NOT NULL,
  "allowed_ips" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "is_active" BOOLEAN NOT NULL DEFAULT true,
  "expires_at" TIMESTAMP(3),
  "last_used_at" TIMESTAMP(3),
  "revoked_at" TIMESTAMP(3),
  "created_by_user_id" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

  CONSTRAINT "scim_token_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "scim_token_token_hash_key" ON "scim_token"("token_hash");
CREATE INDEX "scim_token_tenant_id_is_active_idx" ON "scim_token"("tenant_id", "is_active");

ALTER TABLE "scim_token"
  ADD CONSTRAINT "scim_token_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- ─── Federated Workload Credentials (OIDC JWT Exchange) ─────────────────────
CREATE TABLE "federated_credential_policy" (
  "id" TEXT NOT NULL,
  "tenant_id" TEXT NOT NULL,
  "project_id" TEXT NOT NULL,
  "name" TEXT NOT NULL,
  "description" TEXT,
  "provider_preset" TEXT NOT NULL DEFAULT 'GITHUB_ACTIONS',
  "issuer_url" TEXT NOT NULL,
  "jwks_uri" TEXT,
  "audience" TEXT NOT NULL,
  "subject_pattern" TEXT NOT NULL,
  "claim_conditions" JSONB,
  "scopes" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "allowed_ips" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
  "max_token_ttl" TEXT NOT NULL DEFAULT '15m',
  "is_active" BOOLEAN NOT NULL DEFAULT true,
  "last_exchanged_at" TIMESTAMP(3),
  "exchange_count" INTEGER NOT NULL DEFAULT 0,
  "created_by_user_id" TEXT,
  "created_at" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "updated_at" TIMESTAMP(3) NOT NULL,

  CONSTRAINT "federated_credential_policy_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "federated_credential_policy_tenant_id_name_key"
  ON "federated_credential_policy"("tenant_id", "name");

CREATE INDEX "federated_credential_policy_issuer_url_audience_is_active_idx"
  ON "federated_credential_policy"("issuer_url", "audience", "is_active");

CREATE INDEX "federated_credential_policy_tenant_id_project_id_is_active_idx"
  ON "federated_credential_policy"("tenant_id", "project_id", "is_active");

ALTER TABLE "federated_credential_policy"
  ADD CONSTRAINT "federated_credential_policy_tenant_id_fkey"
  FOREIGN KEY ("tenant_id") REFERENCES "Tenant"("id") ON DELETE CASCADE ON UPDATE CASCADE;

ALTER TABLE "federated_credential_policy"
  ADD CONSTRAINT "federated_credential_policy_project_id_fkey"
  FOREIGN KEY ("project_id") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;
