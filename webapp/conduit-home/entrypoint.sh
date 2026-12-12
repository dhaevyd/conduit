#!/bin/bash
set -e

MAX_SLOTS="${MAX_SLOTS:-10}"
TTYD_BASE="${TTYD_BASE_PORT:-7680}"
MCP_UPSTREAM="${MCP_UPSTREAM:-http://conduit-mcp:8932}"
SHELL_BIN="${SHELL_BIN:-/bin/zsh}"
TTYD_THEME='{"background":"#1a1b26","foreground":"#c0caf5","cursor":"#c0caf5","black":"#15161e","red":"#f7768e","green":"#9ece6a","yellow":"#e0af68","blue":"#7aa2f7","magenta":"#bb9af7","cyan":"#2ac3de","white":"#a9b1d6"}'

log() { echo "[conduit] $*"; }

# ── tmux sessions ─────────────────────────────────────────────────────────────
log "Starting tmux sessions (1–${MAX_SLOTS})..."
for i in $(seq 1 "$MAX_SLOTS"); do
  tmux new-session -d -s "tab-$i" 2>/dev/null || true
done

# ── ttyd slots ────────────────────────────────────────────────────────────────
log "Starting ttyd slots on ports $((TTYD_BASE+1))–$((TTYD_BASE+MAX_SLOTS))..."
for i in $(seq 1 "$MAX_SLOTS"); do
  PORT=$((TTYD_BASE + i))
  ttyd \
    -p "$PORT" \
    -t "theme=${TTYD_THEME}" \
    -t "scrollback=10000" \
    -t "fontSize=14" \
    -t "fontFamily=JetBrains Mono, monospace" \
    --writable \
    "$SHELL_BIN" -c "tmux attach-session -t tab-$i" \
    &
done

# ── nginx config ──────────────────────────────────────────────────────────────
log "Writing nginx config..."

NGINX_TTYD_BLOCKS=""
for i in $(seq 1 "$MAX_SLOTS"); do
  PORT=$((TTYD_BASE + i))
  NGINX_TTYD_BLOCKS="${NGINX_TTYD_BLOCKS}
        location /ttyd/${i}/ {
            auth_request /_auth;
            proxy_pass http://127.0.0.1:${PORT}/;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \"upgrade\";
            proxy_set_header Host \$host;
            proxy_read_timeout 3600;
            proxy_send_timeout 3600;
        }"
done

cat > /etc/nginx/nginx.conf <<NGINX
worker_processes auto;
error_log /dev/stderr warn;
pid /run/nginx.pid;

events { worker_connections 1024; }

http {
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log /dev/stdout;
    sendfile on;

    server {
        listen 80;
        server_name _;

        root /var/www/conduit;
        index index.html;

        location /health {
            return 200 "ok";
            add_header Content-Type text/plain;
        }

        location /config.js {
            alias /var/www/conduit/config.js;
            add_header Cache-Control "no-cache";
        }

        # Terminal access requires a logged-in session (checked against conduit-mcp).
        location = /_auth {
            internal;
            proxy_pass ${MCP_UPSTREAM}/api/session;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Cookie \$http_cookie;
            proxy_set_header Host \$host;
        }

        # Same-origin API: the UI talks to conduit-mcp through this server, so
        # the browser never needs a separate host or a stored key.
        location /api/ {
            proxy_pass ${MCP_UPSTREAM};
            proxy_set_header Host \$host;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_set_header X-Forwarded-For \$remote_addr;
            proxy_set_header Cookie \$http_cookie;
            proxy_pass_header Set-Cookie;
        }
${NGINX_TTYD_BLOCKS}

        location /api/ {
            proxy_pass http://conduit-mcp:8932/api/;
            proxy_set_header Host \$host;
            proxy_set_header X-Real-IP \$remote_addr;
            add_header Access-Control-Allow-Origin *;
        }

        location / {
            try_files \$uri /index.html;
        }
    }
}
NGINX

# ── config.js (runtime env → browser) ────────────────────────────────────────
mkdir -p /var/www/conduit
cat > /var/www/conduit/config.js <<JS
window.MCP_API_URL = "${MCP_API_URL:-}";
window.MAX_SLOTS   = ${MAX_SLOTS};
JS

log "Starting nginx..."
exec nginx -g 'daemon off;'
