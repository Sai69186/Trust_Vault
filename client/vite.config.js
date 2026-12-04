import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Proxy /api requests to Express on port 3000 in development so session cookies stay same-origin.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://localhost:3000',
    },
  },
  test: {
    environment: 'jsdom',
    setupFiles: './src/test/setup.js',
  },
});
