import { defineConfig } from 'vite';
import path from 'node:path';

export default defineConfig({
  root: path.resolve(import.meta.dirname, 'web'),
  base: './',
  build: {
    outDir: path.resolve(import.meta.dirname, 'docs'),
    emptyOutDir: true,
    target: 'es2022',
    chunkSizeWarningLimit: 25000,
  },
  optimizeDeps: {
    exclude: ['@nymproject/mix-fetch', '@nymproject/mix-tunnel'],
  },
});
