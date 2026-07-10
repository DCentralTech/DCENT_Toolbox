// Vite config tuned for Tauri 2.0. The dev server port (1420) and
// HMR config match what `tauri.conf.json::build::devUrl` expects.

import { defineConfig } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

const host = process.env.TAURI_DEV_HOST;

export default defineConfig({
  plugins: [svelte()],
  clearScreen: false,
  server: {
    port: 1420,
    strictPort: true,
    host: host || false,
    hmr: host
      ? { protocol: 'ws', host, port: 1421 }
      : undefined,
    watch: {
      // Don't reload the frontend when the Rust backend changes; Tauri
      // handles that side of the build.
      ignored: ['**/src-tauri/**']
    }
  },
  envPrefix: ['VITE_', 'TAURI_ENV_*'],
  build: {
    target: 'es2021',
    minify: 'esbuild',
    sourcemap: !!process.env.TAURI_ENV_DEBUG
  }
});
