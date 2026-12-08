import { svelte } from '@sveltejs/vite-plugin-svelte';
import { defineConfig } from 'vite';

// The Rust server embeds the built files from ../ui and serves them under
// /assets/. The entry keeps the stable /assets/app.js + /assets/styles.css
// names; lazy routes/tabs emit named chunks under /assets/chunks/.
export default defineConfig({
  base: '/assets/',
  plugins: [svelte()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
  preview: {
    host: '127.0.0.1',
    port: 4173,
    proxy: {
      '/api': 'http://127.0.0.1:8080',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    cssMinify: true,
    minify: 'esbuild',
    reportCompressedSize: true,
    rollupOptions: {
      output: {
        entryFileNames: 'app.js',
        // Named chunks for every lazy route/tab. Shared lib modules stay
        // in Rollup's automatic shared chunks (this/input/format/...):
        // forcing them into manualChunks dragged the Svelte runtime into
        // a 34 KB "toast" chunk and bloated the entry — measured, reverted.
        // scripts/sync-ui.mjs turns this output into ../ui + manifest.json.
        chunkFileNames: 'chunks/[name].js',
        assetFileNames: (info) =>
          info.name?.endsWith('netvapt.css') ? 'netvapt.css'
          : info.name?.endsWith('.css') ? 'styles.css'
          : '[name][extname]',
      },
    },
  },
});
