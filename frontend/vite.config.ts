/// <reference types="vitest/config" />
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import path from 'node:path'

// In development the SPA and API share one origin through this proxy, so cookies stay SameSite=Strict.
const API_TARGET = process.env.VITE_API_PROXY_TARGET ?? 'http://127.0.0.1:8080'

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': path.resolve(__dirname, 'src') } },
  server: {
    port: Number(process.env.VITE_PORT ?? 5173),
    strictPort: true,
    allowedHosts: true,  // dev: accept the Cloudflare quick-tunnel hostname (*.trycloudflare.com)
    // Proxy both the console API (/api) and the agent channel (/agent) to the backend, so one tunnel origin serves
    // the browser console and remote endpoint agents (dev only; production nginx does the same).
    proxy: {
      '/api': { target: API_TARGET, changeOrigin: false, ws: true },
      '/agent': { target: API_TARGET, changeOrigin: false, ws: true },
      '/mesh': { target: 'https://localhost:3443', changeOrigin: true, secure: false, ws: true, rewrite: (p) => p.replace(/^\/mesh/, '') },
      // MeshCentral's embedded UI opens these websockets at the ROOT path (device list + desktop/relay stream),
      // not under /mesh — proxy them straight through or the device list stays empty and Connect shows blank.
      '/control.ashx': { target: 'https://localhost:3443', changeOrigin: true, secure: false, ws: true },
      '/meshrelay.ashx': { target: 'https://localhost:3443', changeOrigin: true, secure: false, ws: true },
    },
  },
  build: { sourcemap: false, outDir: 'dist' },
  test: { environment: 'jsdom', include: ['src/**/*.test.{ts,tsx}'] },
})
