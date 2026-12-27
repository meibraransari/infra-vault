-- Session invalidation epoch/timestamp + offline RFC 6238 TOTP authenticator fields
ALTER TABLE "User"
  ADD COLUMN "tokens_valid_after" TIMESTAMP(3),
  ADD COLUMN "token_epoch" INTEGER NOT NULL DEFAULT 1,
  ADD COLUMN "totp_enabled" BOOLEAN NOT NULL DEFAULT false,
  ADD COLUMN "totp_secret_encrypted" TEXT;
