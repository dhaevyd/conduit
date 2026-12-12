# Single image: web UI (nginx), terminals (tmux + ttyd), and API (conduit-mcp).
#
# Build from the repo root:
#   docker build -t conduit:local .
#
# Runtime environment (see README): MCP_SECRET, DASHBOARD_SECRET (both required),
# CONDUIT_HOSTS_KEY (needed to save host passwords), and optionally MAX_SLOTS,
# TZ, CONDUIT_AUTO_APPROVE.

# ── UI build ──────────────────────────────────────────────────────────────────
FROM node:22-bookworm-slim AS ui
WORKDIR /src
COPY webapp/conduit/package.json webapp/conduit/package-lock.json ./
RUN npm ci
COPY webapp/conduit/ ./
RUN npm run build

# ── Runtime ───────────────────────────────────────────────────────────────────
FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    TERM=xterm-256color \
    LANG=C.UTF-8 \
    PORT=8932 \
    MAX_SLOTS=10 \
    TTYD_BASE_PORT=7680 \
    HOSTS_FILE=/app/data/hosts.yaml \
    AUDIT_LOG_FILE=/app/data/audit.log \
    CONDUIT_DB=/app/data/conduit.db

# Checksums are from the release's SHA256SUMS file.
ARG TTYD_VERSION=1.7.7
ARG TTYD_SHA256_AMD64=8a217c968aba172e0dbf3f34447218dc015bc4d5e59bf51db2f2cd12b7be4f55
ARG TTYD_SHA256_ARM64=b38acadd89d1d396a0f5649aa52c539edbad07f4bc7348b27b4f4b7219dd4165
ARG TARGETARCH

# ttyd is not packaged in Debian bookworm, so use the pinned release binary.
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      nginx tmux zsh openssh-client git curl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /etc/nginx/sites-enabled/default \
 && case "${TARGETARCH:-amd64}" in \
      amd64) TTYD_ARCH=x86_64; TTYD_SHA256="$TTYD_SHA256_AMD64" ;; \
      arm64) TTYD_ARCH=aarch64; TTYD_SHA256="$TTYD_SHA256_ARM64" ;; \
      *) echo "unsupported arch ${TARGETARCH}" && exit 1 ;; \
    esac \
 && curl -fsSL "https://github.com/tsl0922/ttyd/releases/download/${TTYD_VERSION}/ttyd.${TTYD_ARCH}" \
      -o /usr/local/bin/ttyd \
 && echo "$TTYD_SHA256  /usr/local/bin/ttyd" | sha256sum -c - \
 && chmod +x /usr/local/bin/ttyd

# API
WORKDIR /app
COPY webapp/conduit-mcp/package.json webapp/conduit-mcp/package-lock.json ./
RUN npm ci --omit=dev
COPY webapp/conduit-mcp/*.js ./

# UI
COPY --from=ui /src/dist /var/www/conduit

# Process start-up (nginx, ttyd sessions, API)
COPY deploy/entrypoint.sh /entrypoint.sh
COPY deploy/attach.sh /usr/local/bin/conduit-attach
RUN chmod +x /entrypoint.sh /usr/local/bin/conduit-attach

VOLUME ["/app/data", "/root"]
EXPOSE 80 8932

ENTRYPOINT ["/entrypoint.sh"]
