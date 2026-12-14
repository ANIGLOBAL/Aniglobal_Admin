import { readFileSync, writeFileSync } from 'node:fs';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

function spaFallback() {
  return {
    name: 'aniglobal-admin-spa-fallback',
    closeBundle() {
      const dist = new URL('./dist/', import.meta.url);
      writeFileSync(new URL('404.html', dist), readFileSync(new URL('index.html', dist)));
    }
  };
}

export default defineConfig({
  base: '/Aniglobal_Admin/',
  plugins: [react(), spaFallback()],
  build: {
    outDir: 'dist',
    emptyOutDir: true
  }
});
