# CIPHEREX Phase 03A — Targeted QPDF Security Remediation Report

Version: `0.3.0` (Phase 03 / 03A milestone finalized)

## 1. Phase 03 & Phase 03A Owner Verification Record

Phase 03 passed owner verification with **108/108** executions (`39` Vitest + `69` Playwright).

Phase 03A passed owner verification with **116 total passing executions** and **zero failures or skips**:

- **Vitest (unit & integration)**: `44` passed
- **Chromium (Playwright)**: `24` passed
- **Firefox (Playwright)**: `24` passed
- **WebKit (Playwright)**: `24` passed

## 2. Engine Upgrade & Advisory Remediation

- **Previous Engine**: `@neslinesli93/qpdf-wasm@0.3.1` (embedded QPDF `12.2.0`).
- **Replacement Engine**: `@wasm-zoo/qpdf@0.1.2` (embedded QPDF `12.4.3`, verified via `qpdf --version`).
- **Advisories Remediated** (patched in upstream QPDF `12.4.3`):
  - `GHSA-32m2-2vwh-qvhw` (infinite loop/recursion on self-referential compressed objects)
  - `GHSA-248r-xqc3-9538` (DoS via excessive memory allocation in linearization hint table parsing)
  - `GHSA-8gqx-h23j-2xx8` (QPDF <= 12.4.2 upstream security advisory)
- **Provenance & Checksum**:
  - Published via GitHub Actions OIDC with SLSA v1 provenance (`provenance.json`, `sbom.cdx.json`).
  - Official source: `qpdf-12.4.3.tar.gz` (SHA-256 `c65364f01a47bdbbe3347288fcb47974138192b780827ef815fc677429733563`, commit `ef1d5e746fff340928cbc8ee4dffe82074abbbc7`), compiled with `emscripten/emsdk:6.0.8` (`threads: false`, `simd: false`).
  - `qpdf-core.wasm` SHA-256: `9d44c99cc46f95f8f6aac5d5a370123218ad534f9ad4d656aae87e679785b40d` (verified against `provenance.json`).
  - Wrapper license: MIT (`LICENSE.wasm-zoo.txt`); QPDF `12.4.3`: Apache-2.0.

## 3. Verification Gaps Closed

- Added [pdf-hardening.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/pdf-hardening.test.js) (`5` tests):
  - Embedded QPDF version assertion (`12.4.3`).
  - Preservation of bookmarks (`/Outlines`), link annotations (`/Subtype /Link`), AcroForm fields, page rotation (`/Rotate 90`), and embedded attachments across `protectPdf` -> `unlockPdf`.
  - Exact `25 MiB` (`26,214,400` bytes) boundary round-trip and `25 MiB + 1` rejection.
  - Safe rejection of malformed cross-reference streams.
  - Worker controller recovery after worker `error` events.
- Added worker-recovery browser test in [pdf-security.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/pdf-security.spec.js) (`72` total prepared Playwright tests: `24` Chromium, `24` Firefox, `24` WebKit).

## 4. Bundle Size Changes

- **Initial main bundle**: `index-Du16mRF0.js` (`32.79 kB` / `11.05 kB` gzip) + `index-CXbPBvMC.css` (`13.48 kB` / `3.65 kB` gzip) — unchanged.
- **Lazy-loaded QPDF WASM**: `qpdf-core.wasm` is `2,200.79 kB` (`684.78 kB` gzip) vs `1,334.29 kB` (`450.36 kB` gzip) in `12.2.0` (`+866.50 kB` raw / `+234.42 kB` gzip, lazy-loaded only when PDF tools run).
