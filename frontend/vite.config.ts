import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Dev proxy (Phase 4): the Vite dev server forwards /api to the
    // FastAPI backend, so the frontend works with a relative API base
    // (VITE_API_URL=/api/v1) without CORS in local dev. The Docker
    // frontend uses nginx for the same job (frontend/nginx.conf).
    proxy: { '/api': 'http://localhost:8000' },
  },
  test: {
    environment: 'jsdom',
    globals: true,
    setupFiles: ['./src/test/setup.ts'],
  },
})
