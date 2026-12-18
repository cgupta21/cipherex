# CIPHEREX Performance Baseline (v0.11.0)

## Measurement environment and methodology

- Machine: local development workstation, Windows, Node.js 26.15.0.
- Server: `vite preview` production build served on `http://127.0.0.1:4173`.
- Browser: Chromium (Playwright).
- Metrics captured at `load` + 1500 ms settle: DOMContentLoaded, load event, FCP, LCP, resource transfer sizes, request count.
- Methodology identical across before/after; same build command (`npm run build`) and preview server.

## v0.9.0 baseline (pre-Phase 10)

- Main JavaScript: **154,551 bytes raw / ~50.22 kB gzip**.
- Main CSS: **17,830 bytes raw**.
- Startup requests: **3** (index.html, JS, CSS).
- DOMContentLoaded: **~190 ms**; load event: **~202 ms**; FCP: **~196 ms**.
- Total initial transfer: **~55.3 kB**.

## v0.10.0 (after offline + PWA additions)

- Main JavaScript: **164,898 bytes raw / 53.22 kB gzip**.
- Main CSS: **20,371 bytes raw / 4.99 kB gzip**.
- Startup requests: **3** (index.html, JS, CSS) - service worker registered after load, no extra startup request.
- Full offline cache: **216 assets / 8,032,816 bytes (~7.66 MB)**; app shell: **7 assets**.
- Offline manifest: `dist/offline-manifest.json`, buildId `58799cebbdba0008`.

## v0.11.0 (Phase 11 security hardening)

- Main JavaScript: **165,346 bytes raw / 53.48 kB gzip** (`index-DOknBItk.js`).
- Main CSS: **20,371 bytes raw / 4.99 kB gzip** (`index-C2PGWTqQ.css`).
- Startup requests: **3** (index.html, JS, CSS); service worker registers after load with no additional startup request.
- DOMContentLoaded: **100 ms**; load event: **102 ms**; FCP: **132 ms**; LCP: **132 ms**.
- Total initial transfer (performance resource timing): **~59.1 kB** including document, JS, and CSS.
- Full offline cache: **216 assets / 8,035,051 bytes (~7.66 MiB)**; app shell: **7 assets**.
- Offline manifest: `dist/offline-manifest.json`, buildId `713cf97b168bbb93` (local build; deployed build may differ by minor build-environment normalization and is verified independently by production smoke tests).
- Phase 11 deltas vs v0.10.0: main JS **+448 bytes raw (+0.26 kB gzip)** from offline update-handoff/active-client/header handling; CSS unchanged; offline manifest **+2,235 bytes** from updated service-worker/offline-core/app-shell assets, including redirect-safe root-document fetching. No new dependencies.

## Changes affecting bundle size

The v0.10.0 main JS grew by ~10.3 KB raw (~3 KB gzip) primarily from the added offline UI module (`src/ui/offline-ui.js`) and inline offline panel markup/styles. The v0.11.0 change is limited to security hardening in the existing offline UI, service worker, offline core, ZIP/PDF/redaction engines, and tests. The service worker (`public/sw.js`) and offline core (`public/offline-core.js`) are separate assets loaded by the SW after registration, not part of the startup JS.

## Lazy-loading assessment

Heavy/infrequently used code (PDF.js, QPDF WASM, PDF-LIB, workers) was already lazy-loaded per tool in v0.9.0 and remains so. No new heavy module is preloaded during unrelated operations. The offline UI is initialized at startup to register the service worker (required for offline guarantees); the offline panel itself renders only when opened.

## Resource management

Confirmed retained and cleaned:

- Download blob URLs revoked after use (`revokeActiveDownloadUrl` / `trackedDownloadUrls`).
- Workers terminated on cancel and operation completion.
- PDF.js documents disposed; canvas/image bitmaps released.
- Batch retained-output cap (80 MiB) enforced; archive decompression limits preserved.
- Signing-key buffers cleared via `clearBuffer`; key pair zeroed after export.

No guaranteed JavaScript memory erasure is claimed.

## Before/After summary

| Metric                | v0.9.0 baseline | v0.10.0                             | v0.11.0                        |
| --------------------- | --------------- | ----------------------------------- | ------------------------------ |
| Main JS raw           | 154,551 B       | 164,898 B                           | 165,346 B                      |
| Main JS gzip          | ~50.22 kB       | 53.22 kB                            | 53.48 kB                       |
| Main CSS raw          | 17,830 B        | 20,371 B                            | 20,371 B                       |
| Startup requests      | 3               | 3                                   | 3                              |
| DOMContentLoaded      | ~190 ms         | ~190 ms (unchanged)                 | 100 ms (local run)             |
| Full offline cache    | N/A             | 216 files / ~7.66 MB                | 216 files / 8,035,051 B        |
| PWA / offline support | none            | service worker + manifest + install | unchanged + security hardening |

Cryptographic parameters (PBKDF2 iterations, algorithms, file validation, archive safeguards, redaction verification) were not weakened for performance.
