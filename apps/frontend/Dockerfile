FROM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS base
WORKDIR /app

# ─── Install Dependencies ─────────────────────────────────────────────────
FROM base AS deps
# npm ci stops the build when package-lock.json is missing or does not match package.json
COPY package.json package-lock.json ./
RUN npm ci --no-fund --no-audit

# ─── Build ─────────────────────────────────────────────────────────────────
FROM base AS builder
COPY --from=deps /app/node_modules ./node_modules
COPY . .

# NEXT_PUBLIC_ vars must be available at BUILD time
# "same-origin": the API is reached through the address of the web app (HTTPS gateway).
# "auto": the API is on the same host at NEXT_PUBLIC_API_PORT (development without the gateway).
ARG NEXT_PUBLIC_API_URL=same-origin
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
COPY --from=builder --chown=nextjs:nodejs /app/server-wrapper.cjs /app/safe-path.cjs ./

USER nextjs

EXPOSE 8082
ENV PORT=8082
ENV HOSTNAME="0.0.0.0"

CMD ["node", "server-wrapper.cjs"]
