import { defineConfig } from 'vite'

// In dev, everything goes through the running conduit-web container.
// In production the same nginx inside the container serves it all.
const WEB = process.env.CONDUIT_WEB_URL || 'http://localhost:3100'

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 54200,
    // Comma-separated hostnames allowed to reach the dev server, e.g.
    // CONDUIT_ALLOWED_HOSTS=myhost.example.com,.example.com
    allowedHosts: ['localhost', ...(process.env.CONDUIT_ALLOWED_HOSTS || '').split(',').map(s => s.trim()).filter(Boolean)],
    proxy: {
      '/api':    { target: WEB, changeOrigin: true, ws: false },
      '/mcp':    { target: WEB, changeOrigin: true, ws: false },
      '/health': { target: WEB, changeOrigin: true },
      '/ttyd':   { target: WEB, changeOrigin: true, ws: true },
    },
  },
})
