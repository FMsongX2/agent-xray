import { defineConfig } from 'vite';

// Web app build: a static site in dist-web/ for GitHub Pages.
// The base path defaults to '/agent-xray/' (project page) and can be changed
// with AGENT_XRAY_BASE, for example AGENT_XRAY_BASE=/ for a custom domain.
// `vite preview` serves the build under the same base; `vite` (dev) serves at '/'.
export default defineConfig(({ command, isPreview }) => ({
  base: command === 'build' || isPreview ? (process.env.AGENT_XRAY_BASE ?? '/agent-xray/') : '/',
  oxc: {
    jsx: { runtime: 'automatic', importSource: 'preact' },
  },
  build: {
    outDir: 'dist-web',
    emptyOutDir: true,
    target: 'es2022',
    sourcemap: false,
    chunkSizeWarningLimit: 1200,
  },
}));
