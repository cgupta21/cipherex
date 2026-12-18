# CIPHEREX Phase 08 — Permanent Redaction Report

Version: `0.8.0` (Owner-Verified: 223/223 Combined)

## Summary

Phase 08 activates **Permanent Redaction** (`#tool/redact`) for **PDF**, **JPEG/JPG**, **PNG**, and **static WebP**. Eleven of twelve tools are now active (`encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`, `metadata`, `hash`, `integrity`, `password`, `archive`, `batch`, `redact`), and one remains unavailable (`sign`).

- **PDF pipeline**: pre-validates with QPDF (`12.4.3`), rasterizes every page at `150 DPI` via `pdfjs-dist@6.5.438` (`isEvalSupported: false`, `annotationMode: 0`, `enableXfa: false`), replaces redacted pixels with opaque black (`[0, 0, 0, 255]`), encodes brand-new PNGs, and assembles a fresh image-only PDF via `pdf-lib@1.17.1` (`useObjectStreams: false`), followed by independent QPDF structural verification.
- **Image pipeline**: validates format/size/animation, decodes with EXIF orientation via `createImageBitmap`, replaces redacted pixels with opaque black (destroying hidden RGB under alpha), encodes a fresh lossless PNG, and independently verifies `inspectImageMetadata()` reports `0` metadata entries.
- **Limits**: `25 MiB` max input, `20` PDF pages, `150 DPI`, `8192 px` max axis, `12 MP`/page, `60 MP` aggregate, `50 MiB` max export, `200` max redaction regions. Encrypted, signed, and malformed PDFs are rejected; no original PDF objects, text, fonts, forms, annotations, attachments, or metadata are copied into the output.

## Dependencies & Self-Hosted PDF.js Assets

- `pdfjs-dist@6.5.438` (Apache-2.0, exact pinned, lazy-loaded)
- `pdf-lib@1.17.1` (MIT, exact pinned, lazy-loaded)
- `npm audit`: `0` vulnerabilities.
- **Self-hosted `pdfjs-dist` runtime assets**: `vite.config.js` defines `pdfjs-local-assets`, which emits `190` PDF.js runtime assets (`3,315,781` bytes) into `dist/pdfjs/<dir>/` (`cmaps` 168 files / `1,165,667 B`, `wasm` 7 / `1,367,311 B`, `standard_fonts` 14 / `774,339 B`, `iccs` 1 / `8,464 B`) and serves them from the Vite dev server. `openPdfJsDocument` passes same-origin CSP-compatible `cMapUrl`, `standardFontDataUrl`, `wasmUrl`, and `iccUrl` URLs resolved against `document.baseURI`, eliminating PDF.js `standardFontDataUrl` warnings and any external asset requests.

## Confirmed Root Causes & Fixes

### 1. Redaction export TDZ error in `src/ui/workspace.js`

During initial owner verification, all six redaction browser tests (Chromium/Firefox/WebKit for PNG and PDF) failed with the generic `"Operation failed: Permanent redaction failed."` message.

- The new redaction export branch referenced `fileEntry.displayName` before the later `const fileEntry = selectedFiles[0]` declaration in the same `processBtn.onclick` function body, causing a temporal-dead-zone `ReferenceError` after the engine had already returned a valid result.
- The redaction `catch` handler only displayed `err.userMessage` and fell back to the generic message for the `ReferenceError`.
- **Fix**: Resolve the selected file entry from workspace state (`const selectedEntry = state.getState().selectedFiles[0]`) inside the redaction export branch and use `selectedEntry?.displayName` for the sanitized output filename. No validation, pixel-redaction, output-verification, resource-limit, privacy, or CSP behavior was changed or bypassed.
- **Regression coverage**: `tests/unit/redaction-workspace-export.test.js` adds deterministic jsdom tests for PNG and PDF export result handling, filename generation, and download rendering, reproducing the previous TDZ failure path without a browser.

### 2. PDF.js v6 document teardown (`pdfDoc.destroy` is not a function)

`redactPdfToImagePdf` called `pdfDoc.destroy()` in its `finally` block, but `pdfjs-dist@6.5.438` `PDFDocumentProxy` exposes teardown via `loadingTask.destroy()` (and `cleanup()`) rather than `pdfDoc.destroy()`. The failing cleanup masked/corrupted otherwise successful PDF exports and could leave worker resources alive.

- **Fix**: Added `destroyPdfJsDocument(pdfDoc)` in `src/redaction/redaction-engine.js`, which prefers a legacy `pdfDoc.destroy()` when present, otherwise calls `pdfDoc.loadingTask?.destroy()`, and swallows best-effort cleanup errors so cleanup can never mask a completed redaction output or expose internals.
- Used by the PDF engine `finally` block, failed-load cleanup, and the UI workspace `disposeResources()` path. `openPdfJsDocument` also destroys `loadingTask` if loading rejects.
- **Regression coverage**: unit test in `tests/unit/redaction.test.js` verifies legacy `destroy()`, v6 `loadingTask.destroy()`, missing methods, and swallowed rejection; browser tests assert export and preview workers are terminated after export/reset via `window.Worker` tracking.

### 3. Cancellation not wired to active PDF.js render tasks

- **Fix**: `redactPdfToImagePdf` now attaches an `AbortSignal` listener that calls `renderTask.cancel()`, maps aborted renders to `createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.')`, and checks for an already-aborted signal before image decode/PDF load. Image and PDF engines reject pre-aborted signals with the same user-facing message.
- **Regression coverage**: unit test for pre-aborted image and PDF signals; browser cancellation test clicks `#cancel-op` during PDF export and verifies the cancelled error message, no download link, re-enabled Process button, and worker teardown after Reset.

### 4. Playwright build freshness

`playwright.config.js` runs `npm run build && npm run preview -- --host 127.0.0.1 --port 4173 --strictPort` (timeout `120000` ms) so local Playwright runs always serve the latest production build.

## Browser Coverage Added

`tests/e2e/redaction.spec.js` (`3` tests × Chromium/Firefox/WebKit = `9` scenarios):

1. **PNG destructive redaction with independent Node.js pixel verification**: colored 40×40 left-red/right-blue RGBA PNG with `tEXt` author sentinel; verifies undo/redo and confirm/export flow; independently parses PNG chunks and inflates/unfilters scanlines in Node; asserts every redacted pixel in the calculated outward-rounded box (`x=4..15`, `y=4..9`) is exactly `[0, 0, 0, 255]`, boundary and unredacted red/blue pixels are preserved, only browser-safe chunks (no textual/EXIF/timestamp metadata chunks) exist, the source metadata sentinel is absent, and zero external requests occur.
2. **Multi-page rotated/cropped PDF reconstruction**: builds a sentinel PDF with page 1 `400×300` rotated `90°` (displayed `300×400`, red background, blue bottom band) including white `PAGE1_SECRET_TEXT`, form field `SECRET_FORM_VALUE`, and attachment `SECRET_ATTACHMENT_SENTINEL`; page 2 `400×300` with `CropBox [50 50 350 250]` (displayed `300×200`, green top half, blue bottom half, red marker outside the crop box, `PAGE2_SECRET_TEXT`); metadata title/author/subject/keywords sentinels. Exports two redaction boxes (one per page), then:
   - Independently extracts and inflates embedded PDF image XObjects via `pdf-lib` + Node `zlib`. Verifies page 1 is `625×834` (displayed `300×400`) and page 2 is `625×417` (displayed `300×200`); every pixel in mapped redaction boxes (page 1 `left=62,right=250,top=83,bottom=209`; page 2 `left=62,right=250,top=41,bottom=105`) is pure black; unredacted red/blue/green regions are preserved with the rotation mapping; page 2 contains zero red-dominant pixels, proving CropBox clipping of the outside-crop marker.
   - Verifies all `8` sentinel strings are absent from raw output bytes and QPDF `--json`; metadata getters are undefined; QPDF JSON reports `acroform.hasacroform=false`, `fields=[]`, `attachments={}`, `outlines=[]`, no `/Annots`, no fonts, and every `/XObject` is an `/Image` (image-only PDF).
   - Verifies zero failed HTTP responses, zero external requests, no PDF.js `standardFontDataUrl`/font-data console warnings, and PDF.js workers terminated after export and after Reset (`created - terminated === 0`).
3. **In-progress PDF redaction cancellation**: loads the sentinel PDF, adds a region, confirms, starts `#process`, immediately clicks `#cancel-op`; asserts `.work-result-error` contains `Redaction cancelled by user.`, no download link exists, Cancel is hidden, Process is re-enabled, and resetting terminates all workers.

## Verification Results

### Unit & Integration (Vitest)

- `16` test files, **`91/91` tests passed**, including:
  - `tests/unit/redaction.test.js` (`7` tests): outward pixel rounding and hidden RGB destruction under `alpha=0`; `8192px` / `12 MP` / `60 MP` / `150 DPI` bounds; empty/`>25 MiB`/encrypted/signed/`>20`-page PDF rejection; independent QPDF JSON verification of zero text objects/fonts/forms/metadata/sentinels; oversized (`8193px`) image and animated PNG rejection; `destroyPdfJsDocument` v6/legacy/missing/swallowed-rejection teardown; immediate pre-aborted image/PDF cancellation.
  - `tests/unit/redaction-workspace-export.test.js` (`2` tests): deterministic PNG and PDF workspace export result rendering without TDZ failure.

### Local Browser (Playwright)

- **`105/105` passed in `55.6s`** across Chromium, Firefox, and WebKit (`35/35` each; `3` redaction tests per browser including the targeted redaction suite `9/9` in `16.8s`).
- Combined local coverage: **`196/196`** (`91` Vitest + `105` local browser).

### Production Smoke & Deployment Verification (Playwright)

- **Live production run**: **`27/27` passed in `27.3s`** (`9/9` Chromium, `9/9` Firefox, `9/9` WebKit; `0` failures/retries) against `https://cipherex.pages.dev/` via `npx playwright test --config=playwright.prod.config.js`.
- **Initial production run**: `26/27` passed. The Chromium redaction smoke test failed because `buildSyntheticPngWithMetadata()` declared a `12×12` IHDR with a truncated 1×1 IDAT payload; Firefox/WebKit tolerated the malformed fixture, but Chromium's `createImageBitmap` rejected it, leaving `#redact-editor` hidden. **Fix (test-only)**: rebuilt the fixture as a valid `12×12` RGBA PNG with real scanlines, source `tEXt` metadata, colored left/right halves, plus output download assertions (PNG signature, `12×12` dimensions, metadata sentinel absent, zero external requests). No production code changes were required; rerun passed `27/27`.
- **Deployment verification**:
  - Live `https://cipherex.pages.dev/` serves `CIPHEREX v0.8.0` and `11 security tools active` (`assets/index-uMohQ06x.js`), matching the local production build.
  - **Asset integrity**: all `208` deployed files (total `7,951,014` bytes, excluding `_headers`) matched local `dist/` SHA-256 digests byte-for-byte (`0` mismatches).
  - **WASM MIME**: all `5` deployed `.wasm` assets (`assets/qpdf-core-B7LJa5Rp.wasm` and `pdfjs/wasm/{jbig2,openjpeg,qcms_bg,quickjs-eval}.wasm`) returned `Content-Type: application/wasm`.
  - **Security headers**: production responses include CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; ...; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and restrictive `Permissions-Policy`.
  - Live production smoke covers all `11` active tools/`1` disabled tool status, CSP/zero-external-request startup, encryption/decryption, QPDF WASM protect/unlock and metadata removal, PNG metadata removal, hashing/integrity, password generation, archives/batch processing, and destructive PNG redaction with zero external requests.
- **Combined verified coverage**: **`223/223`** (`91` Vitest + `105` local browser + `27` production browser).

### Tooling Checks

- `npm run format:check`: passed (all matched files use Prettier code style).
- `npm run lint`: passed.
- `npm test`: passed (`16` files / `91` tests).
- `npm run build`: passed (`vite build`, `dist/pdfjs` runtime assets emitted).
- `npm audit`: `0` vulnerabilities.
- `git diff --check`: passed (only CRLF working-copy notices from Git on Windows).

## Modified Files

- **Source**: `src/redaction/redaction-coords.js`, `src/redaction/redaction-engine.js`, `src/ui/redaction-workspace.js`, `src/ui/workspace.js`, `src/core/registry.js`, `src/styles/main.css`, `src/security/worker-boundary.js`.
- **Build/config**: `vite.config.js` (PDF.js self-hosted asset plugin), `playwright.config.js` (build-before-preview), `package.json`, `package-lock.json`.
- **UI**: `index.html` (v0.8.0 footer, 11 active tools, Phase 08 label).
- **Tests**: `tests/unit/redaction.test.js`, `tests/unit/redaction-workspace-export.test.js`, `tests/e2e/redaction.spec.js`, `tests/e2e/cipherex.spec.js`, `tests/e2e/production-smoke.spec.js`, `tests/unit/app.test.js`, `tests/unit/registry.test.js`.
- **Docs**: `README.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT-ROADMAP.md`, `docs/PERMANENT-REDACTION-DESIGN.md`, `docs/SECURITY-THREAT-MODEL.md`, `docs/THIRD-PARTY-LICENSES.md`, `docs/PHASE-07-REPORT.md`, `docs/PHASE-08-REPORT.md`.

## Notes / Remaining Scope

- Digital Signatures (`sign`) remains disabled/`UNAVAILABLE` (Phase 09 not started).
- No release tags were created.
- Temporary diagnostic scripts and debug logging used during root-cause isolation were removed; `dist/` is regenerated and ignored by Git.

## Post-Phase-08 Note (Phase 09 / `v0.9.0`)

- This report preserves the historical Phase 08 acceptance records for `v0.8.0` (`91/91` Vitest, `105/105` local Playwright, `27/27` production Playwright, `223/223` combined, `208/208` deployed asset SHA-256 matches, `11` active tools / `1` disabled tool).
- In `v0.9.0`, Phase 09 activates the final tool, **Digital Signatures** (`#tool/sign`), bringing CIPHEREX to **12 active tools / 0 unavailable** without changing Phase 08 redaction functionality or weakening any Phase 08 checks. See [PHASE-09-REPORT.md](PHASE-09-REPORT.md) for current verification evidence.
