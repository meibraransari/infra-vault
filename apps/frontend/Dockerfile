FROM node:20-alpine AS base
WORKDIR /app

# ─── Install Dependencies ─────────────────────────────────────────────────
FROM base AS deps
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --no-fund --no-audit; else npm install --no-fund --no-audit; fi

# ─── Build ─────────────────────────────────────────────────────────────────
FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .

# NEXT_PUBLIC_ vars must be available at BUILD time
ARG NEXT_PUBLIC_API_URL=auto
ARG NEXT_PUBLIC_API_PORT=8081
ENV NEXT_PUBLIC_API_URL=$NEXT_PUBLIC_API_URL
ENV NEXT_PUBLIC_API_PORT=$NEXT_PUBLIC_API_PORT
ENV NEXT_TELEMETRY_DISABLED=1

RUN npm run build

# ─── Production Runner ─────────────────────────────────────────────────────
FROM base AS runner
ENV NODE_ENV=production
ENV NEXT_TELEMETRY_DISABLED=1

RUN addgroup --system --gid 1001 nodejs && \
    adduser --system --uid 1001 nextjs

# Copy standalone build output and level-aware HTTP request logger wrapper
COPY --from=builder /app/public ./public
COPY --from=builder --chown=nextjs:nodejs /app/.next/standalone ./
COPY --from=builder --chown=nextjs:nodejs /app/.next/static ./.next/static
COPY --from=builder --chown=nextjs:nodejs /app/server-wrapper.cjs ./server-wrapper.cjs

USER nextjs

EXPOSE 8082
ENV PORT=8082
ENV HOSTNAME="0.0.0.0"

CMD ["node", "server-wrapper.cjs"]
