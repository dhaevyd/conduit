import { defineConfig } from 'vite'

// In dev, everything goes through the running Conduit container. The Host header
// is kept as-is so the server's same-origin check still passes.
const WEB = process.env.CONDUIT_WEB_URL || 'http://localhost:3100'

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 54200,
    // Comma-separated hostnames allowed to reach the dev server, e.g.
    // CONDUIT_ALLOWED_HOSTS=myhost.example.com,.example.com
    allowedHosts: ['localhost', ...(process.env.CONDUIT_ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean)],
    proxy: {
      '/api':    { target: WEB, changeOrigin: false, ws: false },
      '/mcp':    { target: WEB, changeOrigin: false, ws: false },
      '/health': { target: WEB, changeOrigin: false },
      '/ttyd':   { target: WEB, changeOrigin: false, ws: true },
    },
  },
})
