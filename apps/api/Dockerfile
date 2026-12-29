FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS base
WORKDIR /app
RUN apk add --no-cache openssl

# ─── Dependencies (prod only) ─────────────────────────────────────────────
# npm ci stops the build when package-lock.json is missing or does not match package.json
FROM base AS deps
COPY package.json package-lock.json ./
COPY prisma ./prisma
RUN npm ci --omit=dev --no-fund --no-audit

# ─── Builder (full deps + compile) ────────────────────────────────────────
FROM base AS builder
COPY package.json package-lock.json ./
COPY prisma ./prisma
RUN npm ci --no-fund --no-audit
COPY . .
RUN npm run build

# ─── Production Runner ────────────────────────────────────────────────────
FROM base AS runner
ENV NODE_ENV=production
ENV NPM_CONFIG_UPDATE_NOTIFIER=false

RUN addgroup --system --gid 1001 appgroup && \
    adduser --system --uid 1001 --ingroup appgroup appuser

COPY --from=deps /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY package.json ./
COPY prisma ./prisma

USER appuser

EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=5 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8081/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

# Migrations are a separate step that uses another database role: npm run db:deploy
# The API refuses to start while one is missing or has failed.
CMD ["node", "dist/index.js"]
