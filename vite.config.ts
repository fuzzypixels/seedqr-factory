import { defineConfig } from 'vite';
import tailwindcss from '@tailwindcss/vite';

/**
 * Lock the built page down to itself. Declared only for the production build:
 * the dev server needs inline scripts and a websocket for HMR, neither of which
 * ship in `dist/`.
 */
const CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'none'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'none'",
].join('; ');

const injectCsp = () => ({
  name: 'inject-csp',
  apply: 'build' as const,
  transformIndexHtml(html: string) {
    return html.replace(
      '<meta charset="UTF-8" />',
      `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${CSP}" />`,
    );
  },
});

export default defineConfig({
  plugins: [tailwindcss(), injectCsp()],
  // Relative asset URLs so `dist/` can be dropped at any path on any static
  // host without reconfiguring it.
  base: './',
  build: {
    target: 'es2022',
    assetsDir: 'assets',
  },
});
