#!/bin/bash
# Starts everything in the single Conduit image:
#   - conduit-mcp (API) on $PORT, internal only for the UI proxy
#   - tmux sessions + ttyd terminal slots
#   - nginx on :80 serving the UI, proxying /api and /ttyd; users must log in
set -euo pipefail

: "${MCP_SECRET:?MCP_SECRET must be set}"
: "${DASHBOARD_SECRET:?DASHBOARD_SECRET must be set}"

PORT="${PORT:-8932}"
MAX_SLOTS="${MAX_SLOTS:-10}"
TTYD_BASE="${TTYD_BASE_PORT:-7680}"
TTYD_THEME='{"background":"#1a1b26","foreground":"#c0caf5","cursor":"#c0caf5","black":"#15161e","red":"#f7768e","green":"#9ece6a","yellow":"#e0af68","blue":"#7aa2f7","magenta":"#bb9af7","cyan":"#2ac3de","white":"#a9b1d6"}'

log() { echo "[conduit] $*"; }

mkdir -p /app/data /root

# ── runtime config read by the UI ─────────────────────────────────────────────
cat > /var/www/conduit/config.js <<EOF
window.MAX_SLOTS   = ${MAX_SLOTS};
EOF

# ── API ───────────────────────────────────────────────────────────────────────
log "Starting conduit-mcp on :${PORT}..."
(cd /app && exec node server.js) &

# Terminals and nginx do not need the secrets, so they do not inherit them.
# (A terminal user is still root here and must be treated as a full admin.)
unset MCP_SECRET DASHBOARD_SECRET CONDUIT_HOSTS_KEY

# ── tmux sessions + ttyd slots ────────────────────────────────────────────────
log "Starting tmux sessions and ttyd slots (1-${MAX_SLOTS})..."
for i in $(seq 1 "$MAX_SLOTS"); do
  tmux new-session -d -s "tab-$i" 2>/dev/null || true
  # Loopback only: ttyd has no login of its own, nginx is the gate.
  # -a lets the UI pass "fresh" through to conduit-attach.
  ttyd \
    -i lo \
    -a \
    -p "$((TTYD_BASE + i))" \
    -d "${TTYD_DEBUG:-7}" \
    -t "theme=${TTYD_THEME}" \
    -t "scrollback=10000" \
    -t "fontSize=14" \
    -t "fontFamily=JetBrains Mono, monospace" \
    --writable \
    conduit-attach "$i" &
done

# ── nginx ─────────────────────────────────────────────────────────────────────
log "Writing nginx config..."

NGINX_TTYD_BLOCKS=""
for i in $(seq 1 "$MAX_SLOTS"); do
  NGINX_TTYD_BLOCKS="${NGINX_TTYD_BLOCKS}
        location /ttyd/${i}/ {
            auth_request /_auth;
            proxy_pass http://127.0.0.1:$((TTYD_BASE + i))/;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection \"upgrade\";
            proxy_set_header Host \$http_host;
            # Strip the browser's permessage-deflate offer before it reaches
            # ttyd. Something between the public domain and this container
            # (TLS-terminating ingress in front of us) mishandles compressed
            # WebSocket frames: real browser connections negotiate deflate
            # and then receive zero output, while every uncompressed test
            # connection (direct to ttyd, and through this nginx on :80)
            # works perfectly. Forcing plain frames sidesteps that layer
            # entirely instead of chasing its config.
            proxy_set_header Sec-WebSocket-Extensions \"\";
            proxy_read_timeout 3600;
            proxy_send_timeout 3600;
        }"
done

SECURITY_HEADERS='add_header X-Frame-Options DENY always;
        add_header X-Content-Type-Options nosniff always;
        add_header Referrer-Policy no-referrer always;
        add_header Content-Security-Policy "default-src '\''self'\''; script-src '\''self'\''; style-src '\''self'\'' '\''unsafe-inline'\''; img-src '\''self'\'' data:; font-src '\''self'\'' data:; connect-src '\''self'\'' ws: wss:; frame-ancestors '\''none'\''" always;'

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

    # Keep "https" from a TLS proxy in front, so the session cookie is Secure.
    map \$http_x_forwarded_proto \$forwarded_proto {
        default \$scheme;
        https   https;
    }

    server {
        listen 80;
        server_name _;

        root /var/www/conduit;
        index index.html;

        ${SECURITY_HEADERS}

        location /health {
            return 200 "ok";
            add_header Content-Type text/plain;
        }

        location /config.js {
            alias /var/www/conduit/config.js;
            add_header Cache-Control "no-cache";
            ${SECURITY_HEADERS}
        }

        # Terminal access is checked against the API session, with the key added here.
        location = /_auth {
            internal;
            proxy_pass http://127.0.0.1:${PORT}/api/session;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Host \$http_host;
        }
${NGINX_TTYD_BLOCKS}

        # Same-origin API. The browser authenticates with its own login cookie.
        location /api/ {
            proxy_pass http://127.0.0.1:${PORT};
            proxy_set_header Host \$http_host;
            proxy_set_header X-Forwarded-Proto \$forwarded_proto;
            proxy_set_header X-Real-IP \$remote_addr;
        }

        # Re-check the page on every load, so an old UI is not reused after an
        # update. An add_header here drops the server ones, so repeat them.
        location = /index.html {
            add_header Cache-Control "no-cache";
            ${SECURITY_HEADERS}
        }

        location / {
            try_files \$uri /index.html;
        }
    }
}
NGINX

nginx -t >/dev/null 2>&1 || { log "nginx config invalid"; nginx -t; exit 1; }

log "Waiting for the API on :${PORT}..."
for _ in $(seq 1 60); do
  if curl -s -o /dev/null "http://127.0.0.1:${PORT}/api/session"; then break; fi
  sleep 0.5
done

log "Starting nginx on :80"
exec nginx -g 'daemon off;'
