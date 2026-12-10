import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const __dirname = dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [react()],
  root: __dirname,
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:3210',
        changeOrigin: true,
      },
      '/ws': {
        target: 'ws://127.0.0.1:3210',
        ws: true,
      },
    },
  },
  build: {
    outDir: join(__dirname, 'dist'),
    emptyOutDir: true,
  },
});
