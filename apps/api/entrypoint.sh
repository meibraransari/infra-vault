#!/bin/sh
set -e

echo "🔧 Applying Prisma schema..."
if [ -d "./prisma/migrations" ] && [ "$(ls -A ./prisma/migrations 2>/dev/null)" ]; then
  if ! npx prisma migrate deploy 2>&1; then
    echo "⚠ prisma migrate deploy failed; falling back to prisma db push"
    npx prisma db push --skip-generate 2>&1 || {
      echo "❌ Prisma schema sync failed after migrate deploy failure"
      exit 1
    }
  fi
else
  echo "🔄 Syncing Prisma schema with db push..."
  npx prisma db push --skip-generate 2>&1 || {
    echo "❌ Prisma schema sync failed"
    exit 1
  }
fi

echo "🚀 Starting Infra Vault API..."
exec node dist/index.js
