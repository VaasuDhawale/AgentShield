import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const target = 'http://127.0.0.1:8000';
const proxy = {
  '/v1': { target },
  '/api/v1': { target },
  '/health': { target },
};

export default defineConfig({
  plugins: [react()],
  build: { assetsInlineLimit: path => /\.(?:woff2?|ttf|otf)$/i.test(path) ? false : undefined },
  server: { host: '127.0.0.1', port: 3000, strictPort: true, proxy },
  preview: { host: '127.0.0.1', strictPort: true, proxy },
});
