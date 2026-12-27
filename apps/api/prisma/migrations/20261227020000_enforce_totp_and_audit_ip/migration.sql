-- Add source IP column on AuditLog and seed REQUIRE_TOTP_2FA setting
ALTER TABLE "AuditLog" ADD COLUMN "ip_address" TEXT;
CREATE INDEX "AuditLog_ip_address_idx" ON "AuditLog"("ip_address");

INSERT INTO "system_setting" (
  "key", "category", "label", "description", "value", "value_type", "is_secret", "options", "sort_order", "created_at", "updated_at"
)
VALUES (
  'REQUIRE_TOTP_2FA',
  'security',
  'Enforce Authenticator App 2FA (Offline TOTP)',
  'Force every user to verify logins with an offline RFC 6238 Authenticator App TOTP code (un-enrolled users must scan and verify QR at login).',
  'false',
  'boolean',
  false,
  ARRAY[]::TEXT[],
  302,
  CURRENT_TIMESTAMP,
  CURRENT_TIMESTAMP
)
ON CONFLICT ("key") DO NOTHING;
