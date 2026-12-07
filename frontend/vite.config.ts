import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    // Proxy to a local volunteer node when one is running on :8777.
    proxy: {
      '/node': {
        target: 'http://127.0.0.1:8777',
        changeOrigin: true,
        rewrite: (path) => path.replace(/^\/node/, ''),
      },
    },
  },
})
