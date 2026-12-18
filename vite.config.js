import { readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { defineConfig } from 'vite';

const PDFJS_ASSET_DIRS = [
  { dir: 'standard_fonts', extensions: new Set(['.pfb', '.ttf']) },
  { dir: 'cmaps', extensions: new Set(['.bcmap']) },
  { dir: 'wasm', extensions: new Set(['.wasm', '.js']) },
  { dir: 'iccs', extensions: new Set(['.icc']) },
];

const PDFJS_ASSET_MIME = {
  '.pfb': 'application/octet-stream',
  '.ttf': 'font/ttf',
  '.bcmap': 'application/octet-stream',
  '.wasm': 'application/wasm',
  '.js': 'text/javascript; charset=utf-8',
  '.icc': 'application/octet-stream',
};

function listPdfJsAssets() {
  const root = resolve(process.cwd(), 'node_modules/pdfjs-dist');
  const assets = [];
  for (const { dir, extensions } of PDFJS_ASSET_DIRS) {
    const directory = resolve(root, dir);
    for (const name of readdirSync(directory)) {
      if (!extensions.has(extname(name))) continue;
      assets.push({
        name,
        fileName: `pdfjs/${dir}/${name}`,
        sourcePath: resolve(directory, name),
      });
    }
  }
  return assets;
}

function pdfjsAssetsPlugin() {
  const assets = listPdfJsAssets();
  return {
    name: 'pdfjs-local-assets',
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const requestPath = (req.url || '').split('?')[0];
        if (!requestPath.startsWith('/pdfjs/')) {
          next();
          return;
        }
        const relative = requestPath.slice('/pdfjs/'.length);
        const asset = assets.find((entry) => entry.fileName === `pdfjs/${relative}`);
        if (!asset) {
          next();
          return;
        }
        try {
          const stat = statSync(asset.sourcePath);
          res.statusCode = 200;
          res.setHeader(
            'Content-Type',
            PDFJS_ASSET_MIME[extname(asset.name)] || 'application/octet-stream'
          );
          res.setHeader('Content-Length', stat.size);
          res.setHeader('Cache-Control', 'no-store');
          res.end(readFileSync(asset.sourcePath));
        } catch {
          next();
        }
      });
    },
    generateBundle() {
      for (const asset of assets) {
        this.emitFile({
          type: 'asset',
          fileName: asset.fileName,
          source: readFileSync(asset.sourcePath),
        });
      }
    },
  };
}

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
  plugins: [qpdfCoreEsmPlugin(), pdfjsAssetsPlugin()],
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
