import { defineConfig } from 'vite';

// Builds the Node CLI into a single self-contained ESM file: dist/cli.js.
// Runtime dependencies (jsonc-parser, smol-toml) are bundled so the CLI and the
// GitHub Action only need Node, not node_modules.
export default defineConfig({
  build: {
    ssr: 'src/cli/main.ts',
    outDir: 'dist',
    emptyOutDir: true,
    target: 'node20',
    minify: false,
    sourcemap: false,
    rollupOptions: {
      output: {
        format: 'es',
        entryFileNames: 'cli.js',
        banner: '#!/usr/bin/env node',
      },
    },
  },
  ssr: {
    noExternal: true,
    target: 'node',
  },
});
