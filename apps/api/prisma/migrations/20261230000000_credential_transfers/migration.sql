-- Import and export of credentials. The transfers themselves are recorded in the audit log, so
-- they need no table of their own.

-- ─── Permission to export credentials ───────────────────────────────────────
-- Owners, administrators and project administrators may export. A role with its own list of
-- permissions gets the new one only if it already holds everything else a project administrator
-- may do; otherwise it could no longer appoint project administrators. All other customized roles
-- stay as they are.
UPDATE "custom_role"
SET "permissions" = array_append("permissions", 'export_secrets')
WHERE "permissions" @> ARRAY['read_secrets', 'manage_secrets', 'delete_secrets', 'share_secrets']
  AND NOT ('export_secrets' = ANY("permissions"));

UPDATE "builtin_role_override"
SET "permissions" = array_append("permissions", 'export_secrets')
WHERE "permissions" @> ARRAY['read_secrets', 'manage_secrets', 'delete_secrets', 'share_secrets']
  AND NOT ('export_secrets' = ANY("permissions"));

-- ─── Alert channels ─────────────────────────────────────────────────────────
-- An export or import is one event instead of one per credential. Channels that already watch
-- single reads, or new and changed credentials, are told about the same thing in bulk.
UPDATE "WebhookEndpoint"
SET "events" = "events" || ARRAY['CREDENTIAL_EXPORT', 'CREDENTIAL_EXPORT_DENIED']
WHERE 'ACCESS_VALUE' = ANY("events") AND NOT ('CREDENTIAL_EXPORT' = ANY("events"));

UPDATE "WebhookEndpoint"
SET "events" = "events" || ARRAY['CREDENTIAL_IMPORT', 'CREDENTIAL_IMPORT_DENIED']
WHERE "events" && ARRAY['CREATE', 'UPDATE'] AND NOT ('CREDENTIAL_IMPORT' = ANY("events"));

-- ─── Transfer figures on the dashboards ─────────────────────────────────────
-- A few transfers have to be found among many single reads.
CREATE INDEX "AuditLog_tenant_id_action_createdAt_idx" ON "AuditLog"("tenant_id", "action", "createdAt");

-- ─── Many credentials at once ───────────────────────────────────────────────
-- Whoever deletes thousands of imported credentials for good also deletes the links to each of them.
CREATE INDEX "ExternalShareLink_secret_id_idx" ON "ExternalShareLink"("secret_id");
