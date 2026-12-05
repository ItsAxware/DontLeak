FROM node:22-bookworm-slim AS builder
WORKDIR /app
RUN npm install -g pnpm@12

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
COPY packages/core/package.json packages/core/tsconfig.json ./packages/core/
COPY packages/storage/package.json packages/storage/tsconfig.json ./packages/storage/
COPY apps/cli/package.json apps/cli/tsconfig.json ./apps/cli/
COPY apps/mcp-server/package.json apps/mcp-server/tsconfig.json ./apps/mcp-server/
COPY apps/dashboard/package.json apps/dashboard/tsconfig.json ./apps/dashboard/

RUN pnpm install --frozen-lockfile

COPY packages ./packages
COPY apps ./apps
RUN pnpm -r build

FROM node:22-bookworm-slim AS runner
LABEL org.opencontainers.image.title="Don't Leak" \
      org.opencontainers.image.description="Local-first PII and secret protection engine, MCP Server, Web Dashboard, and CLI" \
      org.opencontainers.image.source="https://github.com/ItsAxware/DontLeak" \
      org.opencontainers.image.url="https://github.com/ItsAxware/DontLeak" \
      org.opencontainers.image.licenses="MIT"
WORKDIR /app
ENV NODE_ENV=production \
    CONFIG_DIR=/data/config \
    DATA_DIR=/data \
    DATABASE_PATH=/data/privacy.db \
    DASHBOARD_HOST=0.0.0.0 \
    DASHBOARD_PORT=3000

RUN mkdir -p /data/config /data/backups && chown -R node:node /data /app

COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/package.json ./package.json
COPY --from=builder --chown=node:node /app/apps/dashboard/package.json ./apps/dashboard/package.json
COPY --from=builder --chown=node:node /app/apps/dashboard/node_modules ./apps/dashboard/node_modules
COPY --from=builder --chown=node:node /app/apps/dashboard/dist ./apps/dashboard/dist
COPY --from=builder --chown=node:node /app/apps/mcp-server/package.json ./apps/mcp-server/package.json
COPY --from=builder --chown=node:node /app/apps/mcp-server/node_modules ./apps/mcp-server/node_modules
COPY --from=builder --chown=node:node /app/apps/mcp-server/dist ./apps/mcp-server/dist

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.DASHBOARD_PORT||3000)+'/api/health',{headers:{host:'127.0.0.1:'+(process.env.DASHBOARD_PORT||3000)}}).then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "apps/dashboard/dist/main.js"]
