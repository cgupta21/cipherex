import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig } from 'vite';

function qpdfCoreEsmPlugin() {
  const virtualId = 'virtual:qpdf-core';
  const resolvedId = `\0${virtualId}`;
  return {
    name: 'qpdf-core-esm',
    enforce: 'pre',
    resolveId(id) {
      if (id === virtualId) {
        return resolvedId;
      }
      return null;
    },
    load(id) {
      if (id === resolvedId) {
        const corePath = resolve(process.cwd(), 'node_modules/@wasm-zoo/qpdf/qpdf-core.js');
        const source = readFileSync(corePath, 'utf8');
        return `${source}\nexport default createQpdfCore;\n`;
      }
      return null;
    },
  };
}

export default defineConfig({
  base: './',
  plugins: [qpdfCoreEsmPlugin()],
  worker: {
    format: 'es',
    plugins: () => [qpdfCoreEsmPlugin()],
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
  },
  test: {
    environment: 'jsdom',
    environmentOptions: {
      jsdom: {
        url: 'http://localhost/',
      },
    },
    include: ['tests/unit/**/*.test.js'],
    restoreMocks: true,
    clearMocks: true,
  },
});
