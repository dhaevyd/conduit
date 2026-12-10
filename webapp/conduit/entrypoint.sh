#!/bin/sh
# Write runtime config so the browser can read env vars baked at start time.
cat > /usr/share/nginx/html/config.js <<EOF
window.MCP_API_URL = "${MCP_API_URL:-}";
window.MAX_SLOTS   = ${MAX_SLOTS:-4};
EOF

exec nginx -g 'daemon off;'
