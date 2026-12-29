#!/usr/bin/env bash
# ============================================================
# Infra Vault — Generate Secure Secrets for Production
# ============================================================
# Usage: bash scripts/generate-secrets.sh
#
# Prints new random values for a new installation. For an existing one, add only the values that
# are missing: a different ENCRYPTION_MASTER_KEY makes stored secrets unreadable, and a different
# AUDIT_HMAC_SECRET makes existing audit records unverifiable.
# ============================================================

set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/lib.sh"

echo "# Infra Vault secrets. Add them to .env and do not commit them."
echo "JWT_SECRET=$(gen_b64 48)"
echo "JWT_REFRESH_SECRET=$(gen_b64 48)"
echo "ENCRYPTION_MASTER_KEY=$(gen_hex 32)"
echo "AUDIT_HMAC_SECRET=$(gen_hex 32)"
echo "POSTGRES_PASSWORD=$(gen_hex 24)"
echo "DB_MIGRATOR_PASSWORD=$(gen_hex 24)"
echo "DB_APP_PASSWORD=$(gen_hex 24)"
echo "REDIS_PASSWORD=$(gen_hex 24)"
