import { defineConfig } from 'vite'

// In dev, everything goes through the running conduit-web container.
// In production the same nginx inside the container serves it all.
const WEB = process.env.CONDUIT_WEB_URL || 'http://localhost:3100'

export default defineConfig({
  server: {
    host: '0.0.0.0',
    port: 54200,
    allowedHosts: ['.d4rkcyber.com', 'localhost', 'nigbati.d4rkcyber.com'],
    proxy: {
      '/api':    { target: WEB, changeOrigin: true, ws: false },
      '/mcp':    { target: WEB, changeOrigin: true, ws: false },
      '/health': { target: WEB, changeOrigin: true },
      '/ttyd':   { target: WEB, changeOrigin: true, ws: true },
    },
  },
})
