# CIPHEREX Architecture

Version: `1.0.2` (maintenance release)

## Architectural Principles

1. **Browser-Native Core with Self-Hosted Dependencies**: Application code is ES2022 browser-native (Web Crypto API, Web Workers, SVG, CSS). The only runtime libraries (`pdf-lib`, `pdfjs-dist`, `@wasm-zoo/qpdf`, `fflate`) are exact-pinned, bundled/self-hosted, and lazily loaded inside dedicated workers; there are no external fonts, CDNs, analytics, or third-party network origins.
2. **Strict Client-Side Boundary**: No backend, database, authentication, or outbound network requests (`connect-src 'self'` permits only same-origin service-worker manifest/asset fetches; external origins are blocked).
3. **Dedicated Web Worker Execution**: File reading (`file.arrayBuffer()`), PBKDF2 key derivation, and AES-256-GCM encryption/decryption run off the main thread in `src/workers/crypto.worker.js`. ECDSA P-256 key generation, key-container decryption/re-import, signing, and verification run in `src/workers/sign.worker.js`, without loading the PDF stack.
4. **Safe DOM Construction**: All dynamic DOM nodes are built via `document.createElement` / `createElementNS` and `textContent`. `innerHTML` is never used.
5. **Fail-Closed Security Boundaries**: Input validation, container parsing, archive bounds, PDF output verification, and service-worker asset integrity checks reject invalid or unverifiable input rather than falling back to permissive behavior.

## Module Structure

```text
CIPHEREX/
├── assets/
│   ├── logo-reference.png         # Approved visual reference
│   └── logo.svg                   # Refined Triangular Cipher SVG
├── docs/                          # Architecture, format spec, designs, threat model, reports
├── public/
│   ├── _headers                   # Production CSP and security headers
│   ├── icons/                     # PWA standard and maskable icons
│   ├── manifest.webmanifest       # PWA web app manifest
│   ├── offline-core.js            # Offline manifest/cache verification core
│   └── sw.js                      # Production service worker
├── src/
│   ├── archive/
│   │   └── zip-engine.js          # fflate-backed ZIP validator, creator, & bounded extractor
│   ├── batch/
│   │   └── batch-engine.js        # Batch queue validation, filename deduplication, & ZIP builder
│   ├── core/
│   │   ├── errors.js              # Safe error normalization and global handlers
│   │   ├── registry.js            # 12 workspace definitions (all 12 active)
│   │   ├── router.js              # Hash-based router (#home, #tools, #tool/<id>)
│   │   └── state.js               # Ephemeral in-memory workspace state
│   ├── crypto/
│   │   └── cipherex-v1.js         # Native Web Crypto AES-256-GCM + PBKDF2 + .cipherex v1 format
│   ├── security/
│   │   ├── guards.js              # Filename sanitization, file validation, password strength, crypto context
│   │   └── worker-boundary.js     # Typed worker lifecycle, cancellation, stale response rejection
│   ├── styles/
│   │   └── main.css               # Architectural Blueprint theme, layout, animation, a11y
│   ├── ui/
│   │   ├── a11y.js                # Live-region announcer, menu Escape handling, focus helpers
│   │   ├── archive-workspace.js   # Secure Archives Create/Open workspace UI
│   │   ├── batch-workspace.js     # Batch Processing sequential queue & UI
│   │   ├── branding.js            # Keystone Lock animation controller (~1.8s)
│   │   ├── file-picker.js         # Shared accessible file selection and selected-file display
│   │   ├── hash-workspace.js      # Hash Generator & Integrity Verification workspace controls
│   │   ├── icons.js               # Safe SVG icon factory
│   │   ├── landing.js             # Toolkit grid, category filters, search
│   │   ├── offline-ui.js          # Offline/PWA panel, worker messaging, update handoff
│   │   ├── password-workspace.js  # Password Generator workspace controls & transient result view
│   │   ├── redaction-workspace.js # Interactive canvas Permanent Redaction editor & disclosures
│   │   ├── signature-workspace.js # Digital Signatures keygen/sign/verify controls & disclosures
│   │   └── workspace.js           # Workspace sidebar, dropzone, tool UI orchestration, reset
│   ├── hash/
│   │   └── hash-engine.js         # Native Web Crypto SHA-256/384/512, hex validation, constant-time compare
│   ├── metadata/
│   │   ├── image-metadata.js      # Lossless JPEG, PNG, and WebP metadata inspector & stripper
│   │   └── pdf-metadata.js        # QPDF-backed PDF /Info and XMP metadata removal & verifier
│   ├── password/
│   │   └── password-engine.js     # Unbiased CSPRNG password generator & exact Inclusion-Exclusion entropy
│   ├── pdf/
│   │   └── qpdf-engine.js         # Lazy-loaded QPDF WASM 12.4.3 wrapper & output verifier
│   ├── redaction/
│   │   ├── redaction-coords.js    # Normalized [0..1] coords, outward rounding, & pixel replacement
│   │   └── redaction-engine.js    # Lazy pdfjs-dist / pdf-lib destructive PDF & image redaction
│   ├── signature/
│   │   ├── signature-constants.js # Algorithms, size limits, and key/signature labels
│   │   ├── signature-engine.js    # Native Web Crypto ECDSA P-256/SHA-256, strict PEM/DER/PKCS#8, fingerprinting
│   │   └── signature-report.js    # Plain-text verification report formatter with trust limitations
│   ├── workers/
│   │   ├── archive.worker.js      # Dedicated Web Worker for Secure Archives
│   │   ├── crypto.worker.js       # Dedicated Web Worker for .cipherex v1 operations
│   │   ├── hash.worker.js         # Dedicated Web Worker for Web Crypto hashing & integrity checks
│   │   ├── metadata.worker.js     # Dedicated Web Worker for image & PDF metadata removal
│   │   ├── pdf.worker.js          # Dedicated Web Worker for QPDF WASM PDF operations
│   │   └── sign.worker.js         # Dedicated Web Worker for ECDSA keygen, signing & verification
│   └── main.js                    # Application bootstrap
├── tests/
│   ├── e2e/                       # Playwright E2E suites incl. offline.spec.js and production-smoke.spec.js
│   └── unit/                      # Vitest unit & integration tests incl. offline-cache and sw-update-handoff
└── index.html                     # CSP-hardened application shell
```

## Worker Lifecycle & Cancellation

1. `executeSecurityOperation(tool, params)` generates a unique `operationId` and spawns the dedicated worker for that operation family (`crypto`, `pdf`, `metadata`, `hash`, `archive`, or `sign`). Signing operations (`sign-keygen`, `sign-inspect-public-key`, `sign-sign`, `sign-verify`) always route to `sign.worker.js`.
2. Any response whose `operationId` does not match the active operation is ignored.
3. User cancellation (`Cancel` button, `Reset`, mode change, or route navigation) calls `worker.terminate()` immediately, halting in-flight key derivation, encryption, or signing. Workspace render tokens and signature mode/inspection tokens reject stale async results.
4. Output `ArrayBuffer`s are transferred zero-copy from worker to main thread, wrapped in `application/octet-stream` Blob URLs, and revoked on reset, new operation, or route change.
5. Signing worker operations validate inputs inside the worker boundary as well as the UI. Public keys are imported non-extractably for `verify` only; decrypted PKCS#8 private keys are re-imported non-extractably for `sign` only, and temporary PKCS#8 buffers are cleared best-effort in `finally` blocks.

## Offline Architecture (Phase 10, hardened in Phase 11)

CIPHEREX v0.11.0 provides production offline support via a service worker (`public/sw.js`) and a build-generated revisioned manifest (`dist/offline-manifest.json`). The app shell is cached on install; full offline mode (216 assets, ~8.03 MB in v0.11.0) is opt-in through the offline management UI and requires verified cache integrity before readiness is claimed. Only allowlisted same-origin static assets are cached; user files, passwords, keys, signatures, redacted documents, and processing outputs are never cached. Updates are versioned by `buildId`, routed to the waiting worker, never force-reload during active operations (tracked per client across tabs), and preserve the previous complete release and open-tab assets across activation. Cached/reconstructed responses preserve allowlisted production security headers. A PWA web app manifest with standard and maskable icons enables installation where supported. See `docs/OFFLINE-ARCHITECTURE.md`.

## Phase 11 Security Hardening

The Phase 11 audit added fail-closed service-worker hash verification, security-header preservation on cached responses, narrowed empty-MIME tolerance to binary assets, per-client active-operation tracking, waiting-worker update handoff with acknowledgement, retained previous-build cache fallback for open tabs, NFC-aware ZIP collision checks and null-prototype ZIP entry maps, 32-character generated PDF owner passwords, and metadata clearing for reconstructed redaction PDFs. Details and regression tests are recorded in `docs/SECURITY-FINDINGS.md` and `docs/SECURITY-AUDIT-REPORT.md`.
