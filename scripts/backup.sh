#!/usr/bin/env bash
# ============================================================
# Infra Vault — Database Backup
# ============================================================
# Usage: bash scripts/backup.sh [<folder>] [<days to keep>]
#
# Writes <folder>/infravault-<UTC time>.dump (default: backups/) while the stack is running and
# deletes older dumps of this script after 30 days. Stored secrets stay encrypted in the dump:
# restoring needs the ENCRYPTION_MASTER_KEY and AUDIT_HMAC_SECRET from .env. Keep those elsewhere.
#
# Restoring is described in docs/settings-operations.md.
# ============================================================

set -euo pipefail
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG_NAME="backup"
source "$ROOT_DIR/scripts/lib.sh"

TARGET="${1:-$ROOT_DIR/backups}"
KEEP_DAYS="${2:-30}"
[[ "$KEEP_DAYS" =~ ^[1-9][0-9]*$ ]] || err "Not a number of days: $KEEP_DAYS"
mkdir -p "$TARGET"
TARGET="$(cd "$TARGET" && pwd)"
cd "$ROOT_DIR"

FILE="$TARGET/infravault-$(date -u +%Y%m%dT%H%M%SZ).dump"
trap 'rm -f "$FILE.part"' EXIT

docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > "$FILE.part"
# A readable table of contents shows that the file is complete enough to be restored
docker compose exec -T postgres pg_restore --list < "$FILE.part" > /dev/null || err "The dump is not readable."
mv "$FILE.part" "$FILE"
find "$TARGET" -maxdepth 1 -name 'infravault-*.dump' -mtime "+$KEEP_DAYS" -delete

log "Saved $FILE ($(du -h "$FILE" | cut -f1))"
