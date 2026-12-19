# CIPHEREX Development Roadmap

Version: `1.0.0`

## Phase 01 — UI Foundation & Security Boundaries (Owner-Verified: 53/53 Passing)

- Modular Vite + ES2022 frontend architecture with zero runtime dependencies.
- Approved branding: 07 Architectural Blueprint, 08 Triangular Cipher, 06 Keystone Lock (~1.8s).
- Dark and light themes, 12 tool workspaces, search, category filtering, strict CSP, and Vitest/Playwright suites.

## Phase 02 — File Encryption & File Decryption (Owner-Verified: 68/68 Passing)

- Native Web Crypto API (`AES-256-GCM`, `PBKDF2-HMAC-SHA-256`, `600,000` iterations, random `16`-byte salt, random `12`-byte IV, `128`-bit tag).
- Deterministic `.cipherex` v1 binary container with AAD-authenticated public header and encrypted inner metadata.
- Dedicated Web Worker (`src/workers/crypto.worker.js`) with transferable buffers, operation IDs, stale response rejection, and immediate `worker.terminate()` cancellation.
- Functional **File Encryption** and **File Decryption** workspaces (`50 MiB` plaintext limit, single-file processing).
- Remaining 10 workspaces stay disabled.

## Phase 02A — Targeted Cryptographic Hardening (Owner-Verified: 93/93 Combined)

- Independent `node:crypto` `.cipherex` v1 compatibility fixture (`tests/fixtures/cipherex-v1-node-fixture.json`) and bidirectional interoperability verification.
- Multi-iteration PBKDF2 and NIST SP 800-38D AES-256-GCM AAD known-answer vectors, pre-KDF rejection proof, exact `50 MiB` round-trip boundary, and malformed metadata variants.
- Fixed workspace render-token race condition on rapid navigation/reset during active worker operations and `postMessage` error cleanup.
- Corrected disk-backed Playwright benchmark suite (`9/9` passed).

## Phase 03 — PDF Protection & PDF Unlocking (Owner-Verified: 108/108 Combined)

- QPDF WebAssembly lazy-loaded inside `src/workers/pdf.worker.js`.
- `AES-256` Revision `6` PDF protection, metadata encryption, optional owner password & viewer permissions, PDF unlocking, signed-PDF rejection, `25 MiB` PDF limit, and mandatory output verification.
- Remaining 8 workspaces stay disabled.

## Phase 03A — Targeted QPDF Security Remediation (Owner-Verified: 116/116 Passing, `v0.3.0`)

- Replaced `@neslinesli93/qpdf-wasm@0.3.1` (QPDF `12.2.0`) with `@wasm-zoo/qpdf@0.1.2` (upstream QPDF `12.4.3`, SLSA v1 OIDC provenance) to remediate `GHSA-32m2-2vwh-qvhw`, `GHSA-248r-xqc3-9538`, and `GHSA-8gqx-h23j-2xx8`.
- Closed remaining PDF verification gaps (embedded version check, bookmarks/annotations/forms/rotation/attachments preservation, exact `25 MiB` boundary, malformed xref streams, worker error recovery).

## Phase 03B — Initial Deployment Verification (Owner-Verified: 9/9 Prod Smoke, 125/125 Combined)

- Deployed `v0.3.0` to `https://cipherex.pages.dev/` with verified commit parity and byte-for-byte asset/WASM (`application/wasm`) SHA-256 match.
- Hardened `public/_headers` (`frame-ancestors 'none'`, `browsing-topics=()`), documented Cloudflare edge CORS/NEL headers, and verified `9/9` production Playwright smoke tests (`10.8s`, `0` retries).

## Phase 04 — Metadata Removal (Owner-Verified: 149/149 Combined, `v0.4.0`)

- Lossless, format-aware metadata inspection and removal for **JPEG/JPG** (including progressive/multi-scan JPEGs), **PNG**, **WebP**, and **PDF** (`25 MiB` limit) inside `src/workers/metadata.worker.js` with zero new runtime dependencies.
- Minimal 26-byte orientation-only EXIF preservation (`Tag 0x0112`) for `Orientation=2..8` without pixel re-encoding; complete EXIF removal for `Orientation=1`.
- Complete PDF `/Info` (including `ModDate`) and Catalog `/Metadata` XMP removal verified at raw-byte level, plus explicit QPDF `--user-password=` / `--owner-password=` / `--bits=256` flag fix for leading-hyphen passwords.
- Owner-verified `149/149` combined executions (`56/56` Vitest + `78/78` local Playwright in `46.2s` + `15/15` production Playwright on `https://cipherex.pages.dev/` in `32.2s`; `0` failures/skips/retries).
- Remaining 7 tools stay disabled.

## Phase 05 — Hash Generator & Integrity Verification (Owner-Verified: 167/167 Combined, `v0.5.0`)

- Native Web Crypto `crypto.subtle.digest()` (`SHA-256`, `SHA-384`, `SHA-512`) inside `src/workers/hash.worker.js` (`50 MiB` file limit, `5 MiB` exact UTF-8 text limit, zero new dependencies).
- Hash Generator (File & UTF-8 Text modes, multi-algorithm selection, copy & `.txt` report download) and Integrity Verification (Mode A expected checksum + Mode B sequential two-file comparison).
- Owner-verified `167/167` combined coverage (`62/62` Vitest + `87/87` local browser coverage across initial `84/87` in `51.1s` and targeted `3/3` in `8.7s` + `18/18` production Playwright on `https://cipherex.pages.dev/` in `25.1s` with `0` failures/retries).
- Remaining 5 tools stay disabled (`Password Generator`, `Secure Archives`, `Digital Signatures`, `Permanent Redaction`, `Batch Processing`).

## Phase 06 — Password Generator (Owner-Verified: 182/182 Combined, `v0.6.0`)

- Unbiased CSPRNG password generator (`src/password/password-engine.js`) using `crypto.getRandomValues()`, 32-bit rejection sampling, mandatory category inclusion via uniform candidate rejection, and exact `BigInt` Inclusion-Exclusion entropy.
- Supports lengths `8–128` (default `24`), bulk generation `1–20`, category toggles, ambiguous-character exclusion, show/hide, explicit Copy/Copy All, Regenerate, Clear, and Reset with transient-only state and zero new dependencies.
- Owner-verified `182/182` combined coverage (`71/71` Vitest + `90/90` local Playwright in `48.7s` + `18/21` initial prod run where `cipherex-theme` caused `3` test-only failures + `3/3` corrected prod rerun in `4.1s`; no production code changes needed).
- Remaining 4 tools stay disabled (`Secure Archives`, `Digital Signatures`, `Permanent Redaction`, `Batch Processing`).

## Phase 07 — Secure Archives & Batch Processing (Owner-Verified: 202/202 Combined, `v0.7.0`)

- **Secure Archives** (`src/archive/zip-engine.js`, `src/workers/archive.worker.js`): Validated flat ZIP (`fflate@0.8.4`, max `20` files, `40 MiB` raw) wrapped in `.cipherex` v1 `AES-256-GCM`, with traversal/symlink/ZIP64/encrypted-ZIP/CRC/header-overlap/decompression-bomb rejection.
- **Batch Processing** (`src/batch/batch-engine.js`, `src/ui/batch-workspace.js`): Sequential queue (`max 20 files`, `100 MiB` aggregate input, `80 MiB` retained outputs) for encryption, decryption, metadata removal, and hashing with partial-failure reporting, cancellation, retry, and batch ZIP/report downloads.
- Owner-verified `202/202` combined coverage across runs (`82/82` Vitest + `96/96` local Playwright across initial `89/96` in `59.4s`, `93/96` rerun, and `3/3` targeted batch rerun in `6.5s` + `24/24` production Playwright on `https://cipherex.pages.dev/` in `30.2s`).
- Remaining 2 tools stay disabled (`Digital Signatures`, `Permanent Redaction`).

## Phase 08 — Permanent Redaction (Owner-Verified: 223/223 Combined, `v0.8.0`)

- Destructive pixel-based redaction (`src/redaction/redaction-coords.js`, `src/redaction/redaction-engine.js`, `src/ui/redaction-workspace.js`) for unencrypted PDFs and JPEG/PNG/static WebP images (`25 MiB` input, `20` PDF pages, `150 DPI`, `12 MP`/page, `60 MP` aggregate, `50 MiB` export, `200` regions).
- Lazy-loads `pdfjs-dist@6.5.438` (`isEvalSupported: false`, self-hosted worker and self-hosted `standard_fonts`/`cmaps`/`wasm`/`iccs` runtime assets via Vite plugin) and `pdf-lib@1.17.1` to emit brand-new image-only PDFs or lossless PNGs with zero original text, metadata, forms, annotations, or hidden layers.
- PDF.js v6 document teardown through `loadingTask.destroy()` (`destroyPdfJsDocument`), active render cancellation via `AbortSignal`, and UI/worker cleanup verified across Chromium/Firefox/WebKit.
- Owner-verified `223/223` combined coverage (`91/91` Vitest + `105/105` local Playwright: `35/35` Chromium, `35/35` Firefox, `35/35` WebKit in `55.6s` + `27/27` production Playwright on `https://cipherex.pages.dev/` in `27.3s`) with independent Node.js pixel/PDF extraction checks; deployment verified with `208/208` live asset SHA-256 matches, `application/wasm` MIME for all `5` WASM assets, and production security headers. Details in [PHASE-08-REPORT.md](PHASE-08-REPORT.md).
- Remaining 1 tool stays disabled (`Digital Signatures`).

## Phase 09 — Digital Signatures (Verified: 256/256 Combined, `v0.9.0`)

- Activated **Digital Signatures** (`#tool/sign`) with native Web Crypto ECDSA P-256 / SHA-256 (`src/signature/signature-engine.js`, `src/signature/signature-report.js`, `src/workers/sign.worker.js`, `src/ui/signature-workspace.js`) and **all 12 tools active** (`0` unavailable). Zero new dependencies; ordinary signing never loads PDF.js, PDF-lib, or QPDF.
- Three modes: **Generate Key Pair** (canonical SPKI PEM public key + SHA-256 DER fingerprint + password-encrypted PKCS#8 private key in a CIPHEREX v1 `.cipherex` container; no plaintext private-key export), **Sign File** (detached `64`-byte IEEE P1363 `.sig` over exact original bytes, `0 B`–`50 MiB`, empty/binary/Unicode supported), and **Verify Signature** (original file + detached signature + independently trusted public key; clear `VALID`/`INVALID` distinct from malformed-input/operational errors; downloadable plain-text report with explicit limitations).
- Strict PEM/DER/PKCS#8 structure/algorithm/curve/scalar validation before non-extractable Web Crypto import restricted to `verify`/`sign`; temporary PKCS#8 buffers cleared best-effort; key-loss, decrypt-tool exposure, public-key trust, timestamp/metadata, non-encryption, and no-identity/certificate/legal claim disclosures in UI and report.
- Cross-browser Playwright suite (`tests/e2e/digital-signatures.spec.js`, `4` tests × Chromium/Firefox/WebKit) covers key generation, fingerprinting, encrypted-container decryption, detached signing/verification, Node.js `ieee-p1363` bidirectional interoperability, empty/binary/Unicode files, exact `50 MiB` boundary, invalid vs malformed inputs, cancellation, navigation cleanup, zero external requests, and dedicated `sign.worker.js` usage.
- Verified `256/256` combined coverage: `109/109` Vitest tests (`18` files, `4.31s`), `117/117` local Playwright tests (`39/39` each Chromium/Firefox/WebKit in `1.1m`), and `30/30` production Playwright smoke tests on `https://cipherex.pages.dev/` (`10/10` each browser in `48.5s`). Deployment verified `209/209` live asset SHA-256 matches, `5/5` `application/wasm` MIME, and production CSP/security headers. Details in [PHASE-09-REPORT.md](PHASE-09-REPORT.md) and [DIGITAL-SIGNATURE-DESIGN.md](DIGITAL-SIGNATURE-DESIGN.md).
- No remaining Phase 01–09 tools are disabled; future roadmap work beyond v0.9.0 is not started.

## Phase 10 - Offline Support and Performance Optimization (Released: `v0.10.0`)

- Production service worker with build-generated, revisioned offline manifest (`docs/OFFLINE-ARCHITECTURE.md`).
- App shell cached on install; opt-in full offline mode (~216 assets / ~7.66 MB) with byte/file progress, cancel + retry, integrity verification before readiness.
- Cache security: only allowlisted same-origin static assets cached; user files, passwords, keys, signatures, redacted documents, processing outputs never cached; no IndexedDB/sessionStorage/cookies for sensitive data.
- Safe versioned updates (buildId-keyed caches, no forced reload during active operations, previous release preserved on failure).
- PWA: `manifest.webmanifest` (CIPHEREX, standalone, `./` scope/start URL, `#10110e` theme, standard + maskable icons), install via `beforeinstallprompt`.
- Offline management UI: enable/re-prepare, progress, retry, update/apply, clear with confirmation, storage estimate, eviction explainer.
- Performance baseline documented (`docs/PERFORMANCE-BASELINE.md`); heavy modules (PDF.js, QPDF WASM, PDF-LIB) remain lazy-loaded; cryptographic and security limits unchanged.
- New unit tests (`tests/unit/offline-cache.test.js`), offline E2E spec (`tests/e2e/offline.spec.js`), and extended production smoke tests (offline readiness, deployed asset SHA-256/MIME integrity, no-sensitive-storage).
- Released `v0.10.0` with `127/127` unit tests, `129/129` local browser tests, and `36/36` production smoke tests on buildId `82ade97ff11d0d1e`.

## Phase 11 - Security Audit and Hardening (Released: `v0.11.0`)

- Comprehensive AI-assisted internal security audit across v1 container crypto, ECDSA P-256 signatures, permanent redaction, PDF/WASM, ZIP/archive/batch, password/hash, service worker/offline security, frontend XSS/DOM, privacy/storage, dependencies/supply chain, and production headers/assets.
- Confirmed and fixed 10 defects (4 Medium, 6 Low) with regression tests; 2 informational documentation/hygiene items fixed; 0 Critical/High confirmed. Details in [SECURITY-AUDIT-REPORT.md](SECURITY-AUDIT-REPORT.md), [SECURITY-FINDINGS.md](SECURITY-FINDINGS.md), and [PHASE-11-REPORT.md](PHASE-11-REPORT.md); disclosure process in [SECURITY.md](../SECURITY.md).
- Service worker: fail-closed SHA-256 verification; allowlisted security-header preservation on cached/offline responses; narrowed binary empty-MIME policy; per-client active-operation tracking; waiting-worker update handoff with acknowledgement; previous-build cache retention for open tabs with pruning of older caches; redirect-safe root-document fetch for the canonical `index.html` shell entry.
- ZIP: null-prototype entry map (`__proto__` safe) and Unicode NFC duplicate collision checks. PDF: generated owner password now 32 characters. Redaction: reconstructed PDFs clear pdf-lib default `/Info` metadata.
- No encrypted-file format change, cryptographic/KDF change, dependency version change, CSP broadening, validation removal, or test disablement.
- Verified: `142/142` Vitest (`20` files), `129/129` local Playwright (Chromium/Firefox/WebKit), `36/36` production smoke, `307/307` combined coverage, full `npm audit` `0` vulnerabilities, ESLint/Prettier/build/`git diff --check` clean, and live deployment/offline verification recorded in [PHASE-11-REPORT.md](PHASE-11-REPORT.md).
- Future Phase 12 work is not started; no release tags created.

## Phase 12 — Final Production Release (`v1.0.0`)

- Finalized CIPHEREX **v1.0.0** with all 12 tools active (`0` unavailable).
- Added end-to-end offline execution Playwright test covering all 12 tools (including lazy-loaded QPDF WASM, PDF.js/PDF-LIB redaction, archive, and ECDSA signing workers) plus cache clearing and recovery.
- Fixed UI/hygiene defects: removed duplicate module script tag in `index.html`, fixed UTF-8 mojibake (`☀`, `×`), removed obsolete development-phase labels from user-facing UI/errors, and fixed stray characters in `tests/unit/archive.test.js`.
- Finalized `README.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/PHASE-12-REPORT.md`, and `docs/FINAL-RELEASE-REPORT.md`.
