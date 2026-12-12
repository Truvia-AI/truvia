# syntax=docker/dockerfile:1
# Truvia dashboard: Next.js standalone image (port 3000).
# Runtime configuration: TRUVIA_API_URL (required; the server exits at startup without it).

ARG NODE_IMAGE=node:26-alpine

# 1) Dependencies, installed inside Alpine so the musl native binaries are selected
#    (@next/swc-linux-*-musl, @tailwindcss/oxide-*-musl, lightningcss-*-musl, sharp).
FROM ${NODE_IMAGE} AS deps
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund

# 2) Build. devDependencies are needed: next build type-checks the whole tsconfig
#    project (tests included) with the local tsc, and Tailwind runs as a Turbopack loader.
#    No runtime env is needed here: routes that call the Core API render per request.
FROM ${NODE_IMAGE} AS builder
WORKDIR /app
ENV NEXT_TELEMETRY_DISABLED=1
COPY --from=deps /app/node_modules ./node_modules
COPY . .
RUN npm run build

# 3) Runtime: only the standalone server, static assets and public files.
FROM ${NODE_IMAGE} AS runner
ARG PORT=3000
WORKDIR /app
# server.js binds to $HOSTNAME, which Docker sets to the container id: override it.
ENV NODE_ENV=production \
    NEXT_TELEMETRY_DISABLED=1 \
    PORT=${PORT} \
    HOSTNAME=0.0.0.0

# App files stay root-owned (read-only for the runtime user). Only .next/cache is
# writable: next/image optimization (and any data cache) writes there.
COPY --from=builder /app/public ./public
COPY --from=builder /app/.next/standalone ./
COPY --from=builder /app/.next/static ./.next/static
RUN mkdir -p .next/cache && chown node:node .next/cache

USER node
EXPOSE ${PORT}
# The image has no curl; probe the liveness route with Node's fetch.
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/health',{signal:AbortSignal.timeout(4000)}).then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "server.js"]
