# Third-Party Licenses

## Runtime Dependencies

### `@wasm-zoo/qpdf` (`0.1.2`)

- **Wrapper License**: MIT (`LICENSE.wasm-zoo.txt`)
- **Upstream QPDF (`12.4.3`)**: Apache License 2.0 (https://github.com/qpdf/qpdf)
- **Bundled Ports**: Emscripten `zlib 1.3.2` (zlib License) and `libjpeg 9f` (IJG License)
- **Repository**: https://github.com/ttomohisa/wasm-zoo
- **Usage in CIPHEREX**: Self-hosted WebAssembly module lazy-loaded inside `src/workers/pdf.worker.js` for client-side PDF Protection and PDF Unlocking.

### `fflate` (`0.8.4`)

- **License**: MIT (https://github.com/101arrowz/fflate)
- **Transitive Dependencies**: None (`0`)
- **Usage in CIPHEREX**: Self-hosted ES module (`src/archive/zip-engine.js`) for bounded ZIP archive creation and streaming extraction inside `src/workers/archive.worker.js` and `src/batch/batch-engine.js`.

## Development & Testing Dependencies

- `vite` (MIT)
- `vitest` (MIT)
- `jsdom` (MIT)
- `@playwright/test` (Apache-2.0)
- `eslint` / `@eslint/js` / `globals` (MIT)
- `prettier` (MIT)
