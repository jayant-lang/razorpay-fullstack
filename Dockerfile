# ==============================================================================
# AegisRisk AI - Production Hardened Docker Container
# Multi-stage build with non-root user execution and minimal attack surface
# ==============================================================================

FROM node:22-alpine AS builder

WORKDIR /app

# Copy dependency files
COPY package*.json ./

# Install dependencies (including native build tools if required)
RUN npm ci --omit=dev

# ------------------------------------------------------------------------------
# Final Runtime Container
# ------------------------------------------------------------------------------
FROM node:22-alpine AS runner

WORKDIR /app

# Enforce secure production defaults
ENV NODE_ENV=production \
    PORT=3000 \
    HOST=0.0.0.0

# Create non-root system group and user for process isolation
RUN addgroup -g 1001 -S aegisgroup && \
    adduser -u 1001 -S aegisuser -G aegisgroup && \
    mkdir -p /app/server/data /app/server/uploads /app/logs && \
    chown -R aegisuser:aegisgroup /app

# Copy dependencies and application source
COPY --chown=aegisuser:aegisgroup --from=builder /app/node_modules ./node_modules
COPY --chown=aegisuser:aegisgroup . .

# Switch to non-root user
USER aegisuser

# Expose HTTP port
EXPOSE 3000

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget --no-verbose --tries=1 --spider http://localhost:3000/api/v1/health || exit 1

# Launch production server
CMD ["node", "server/src/index.js"]
