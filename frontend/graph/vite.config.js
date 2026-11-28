// Vite config for the Argus network-discovery graph.
//
// This is the project's *only* build step, and it is dev-time only. The
// shipped artifact is a single plain file at
// `frontend/static/vendor/graph/graph.js`, script-tagged exactly like
// cytoscape.min.js is today — so the runtime never fetches anything, and
// `fetch_vendor.py` keeps its role as the only thing that reaches the network.
//
// Format is `iife`, not `es`: the bundle is loaded with a bare <script> tag
// from a Jinja template alongside non-module scripts, and a module script
// would defer past the inline page script that calls into it.
//
// CSS is inlined into the same JS file (cssCodeSplit: false + the inline
// plugin below) so there is exactly one artifact to script-tag. React Flow
// ships its own stylesheet and will not render without it.
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';

const OUT_DIR = resolve(__dirname, '../static/vendor/graph');

// Vite emits CSS as a separate file even with cssCodeSplit:false. Rather than
// add a second <link> to the template (and a second thing to forget), fold the
// stylesheet into the bundle as an injected <style> and drop the .css asset.
function inlineCss() {
  return {
    name: 'argus-inline-css',
    enforce: 'post',
    generateBundle(_options, bundle) {
      let css = '';
      for (const [name, asset] of Object.entries(bundle)) {
        if (asset.type === 'asset' && name.endsWith('.css')) {
          css += asset.source;
          delete bundle[name];
        }
      }
      if (!css) return;
      for (const asset of Object.values(bundle)) {
        if (asset.type === 'chunk' && asset.isEntry) {
          asset.code =
            `(function(){var s=document.createElement('style');` +
            `s.textContent=${JSON.stringify(css)};` +
            `document.head.appendChild(s);})();\n` + asset.code;
          break;
        }
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), inlineCss()],
  define: {
    // React reads process.env.NODE_ENV; there is no process in the browser.
    'process.env.NODE_ENV': JSON.stringify('production'),
  },
  build: {
    outDir: OUT_DIR,
    emptyOutDir: true,
    cssCodeSplit: false,
    // Vendor assets are gitignored and regenerated, so a stale artifact is not
    // a concern worth a hashed filename — the template needs a stable path.
    lib: {
      entry: resolve(__dirname, 'src/main.jsx'),
      name: 'ArgusGraph',
      formats: ['iife'],
      fileName: () => 'graph.js',
    },
  },
});
