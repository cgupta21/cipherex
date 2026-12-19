import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { extname, resolve } from 'node:path';
import { defineConfig } from 'vite';

const APP_VERSION = JSON.parse(
  readFileSync(resolve(process.cwd(), 'package.json'), 'utf8')
).version;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webp': 'image/webp',
  '.ttf': 'font/ttf',
  '.woff2': 'font/woff2',
  '.pfb': 'application/x-font-type1',
  '.bcmap': 'application/octet-stream',
  '.icc': 'application/vnd.iccprofile',
};

const OFFLINE_EXCLUDES = new Set(['sw.js', 'offline-manifest.json', '_headers']);

function mimeFor(filePath) {
  return MIME_TYPES[extname(filePath).toLowerCase()] ?? 'application/octet-stream';
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function listDistAssets(distDir) {
  const assets = [];
  const visit = (relative) => {
    const absolute = resolve(distDir, relative);
    for (const entry of readdirSync(absolute, { withFileTypes: true })) {
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        visit(child);
      } else if (entry.isFile()) {
        if (OFFLINE_EXCLUDES.has(child) || child.endsWith('.map')) continue;
        if (child.startsWith('_')) continue;
        assets.push(child);
      }
    }
  };
  visit('');
  return assets.sort();
}

function buildOfflineManifest() {
  const distDir = resolve(process.cwd(), 'dist');
  const files = listDistAssets(distDir);
  const html = readFileSync(resolve(distDir, 'index.html'), 'utf8');
  const shellUrls = new Set(['index.html']);

  const addReferenced = (value) => {
    if (!value) return;
    if (value.startsWith('data:') || value.startsWith('blob:')) return;
    const clean = value.split('?')[0].split('#')[0];
    if (!clean) return;
    if (clean.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(clean)) return;
    const resolved = clean.startsWith('./') ? clean.slice(2) : clean.replace(/^\.\//, '');
    shellUrls.add(resolved.replace(/^\/+/, ''));
  };

  for (const match of html.matchAll(/(?:src|href)="([^"]+)"/g)) addReferenced(match[1]);
  for (const match of html.matchAll(/url\(\s*(['"]?)([^'")]+)\1\s*\)/g)) addReferenced(match[2]);
  for (const asset of ['manifest.webmanifest', 'offline-core.js', 'assets/logo.svg']) {
    if (files.includes(asset)) shellUrls.add(asset);
  }

  const assets = files.map((file) => {
    const buffer = readFileSync(resolve(distDir, file));
    return {
      url: file,
      size: buffer.byteLength,
      sha256: sha256(buffer),
      mime: mimeFor(file),
    };
  });
  const shell = assets.filter((asset) => shellUrls.has(asset.url));

  const buildId = createHash('sha256')
    .update(assets.map((asset) => `${asset.url}:${asset.size}:${asset.sha256}`).join('\n'))
    .digest('hex')
    .slice(0, 16);

  return {
    app: 'CIPHEREX',
    version: APP_VERSION,
    buildId,
    shell,
    assets,
    totalBytes: assets.reduce((sum, asset) => sum + asset.size, 0),
  };
}

function offlineManifestPlugin() {
  return {
    name: 'cipherex-offline-manifest',
    apply: 'build',
    writeBundle() {
      const manifest = buildOfflineManifest();
      writeFileSync(
        resolve(process.cwd(), 'dist/offline-manifest.json'),
        `${JSON.stringify(manifest, null, 2)}\n`
      );
      const workerPath = resolve(process.cwd(), 'dist/sw.js');
      const workerSource = readFileSync(workerPath, 'utf8');
      const marker = 'const BUILD_MANIFEST = null;';
      if (!workerSource.includes(marker))
        throw new Error('Offline worker manifest marker missing.');
      writeFileSync(
        workerPath,
        workerSource.replace(marker, `const BUILD_MANIFEST = ${JSON.stringify(manifest)};`)
      );
    },
  };
}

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
  plugins: [qpdfCoreEsmPlugin(), pdfjsAssetsPlugin(), offlineManifestPlugin()],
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
    testTimeout: 30000,
  },
});
