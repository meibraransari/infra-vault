-- Add IP address / CIDR subnet allowlist binding to MachineIdentity
ALTER TABLE "MachineIdentity" ADD COLUMN IF NOT EXISTS "allowed_ips" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
