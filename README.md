# CIPHEREX (`v0.11.0` — Live at https://cipherex.pages.dev/)

Privacy-first browser-based file security and protection application.

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: MIT (free and open-source)
- **Security Policy**: [SECURITY.md](SECURITY.md)

## Implemented Functionality (12 of 12 Tools Active)

- **File Encryption & File Decryption** (Phase 02 / 02A, owner-verified `93/93`):
  - Native Web Crypto API (`AES-256-GCM`, `128`-bit tag, `PBKDF2-HMAC-SHA-256` with `600,000` iterations, `16`-byte random salt, `12`-byte random IV, non-extractable `CryptoKey`).
  - Deterministic `.cipherex` v1 binary container (`50 MiB` plaintext limit).
- **PDF Protection & PDF Unlocking** (Phase 03 / 03A, owner-verified `116/116`, hardened in `v0.4.0`):
  - Self-hosted, lazy-loaded `@wasm-zoo/qpdf@0.1.2` (upstream QPDF `12.4.3`) running in a dedicated Web Worker (`src/workers/pdf.worker.js`).
  - `AES-256` Revision `6` PDF encryption, metadata encryption, optional owner password & permission flags, safe handling of passwords starting with `-` (`--user-password=...` / `--owner-password=...`), signed-PDF rejection, `25 MiB` PDF limit, and mandatory output verification.
- **Metadata Removal** (Phase 04, owner-verified `134/134`):
  - Dedicated Web Worker (`src/workers/metadata.worker.js`) for local inspection and lossless removal across **JPEG/JPG** (including progressive/multi-scan JPEGs), **PNG**, **WebP**, and **PDF** (`25 MiB` limit).
  - Preserves a minimal 26-byte orientation-only EXIF tag (`0x0112`) for `Orientation=2..8` without re-encoding pixels (stripping camera, GPS, dates, XMP, and IPTC), removes PDF `/Info` (including `ModDate`) and Catalog `/Metadata` XMP, and discloses remaining limitations (not permanent redaction; does not strip page text/graphics, watermarks, attachment metadata, or embedded-image metadata).
- **Hash Generator & Integrity Verification** (Phase 05, owner-verified `149/149` local coverage):
  - Dedicated Web Worker (`src/workers/hash.worker.js`) using native Web Crypto `crypto.subtle.digest()` (`SHA-256`, `SHA-384`, `SHA-512`; `50 MiB` file limit, `5 MiB` exact UTF-8 text limit, zero new dependencies).
  - Supports File and UTF-8 Text hashing, multiple algorithm selection over a single input buffer, expected checksum verification (`MATCH`/`MISMATCH`), sequential two-file comparison, copy-to-clipboard, and downloadable `.txt` checksum/integrity reports.
  - Native `SubtleCrypto.digest()` requires the complete input buffer in memory (no streaming hashing); matching hashes provide extremely strong evidence of matching content, not absolute proof of identical bytes, authenticity, or malware safety.
- **Password Generator** (Phase 06, owner-verified `160/160` combined local):
  - Native Web Crypto `crypto.getRandomValues()` with unbiased 32-bit rejection sampling and mandatory character-category inclusion (`8–128` chars, default `24`, bulk `1–20`, optional ambiguous-character exclusion, zero new dependencies).
  - Exact `BigInt` Inclusion-Exclusion entropy calculation, show/hide toggle, explicit Copy / Copy All, Regenerate, Clear, and Reset with transient-only memory and clipboard retention disclosures.
- **Secure Archives & Batch Processing** (Phase 07, owner-verified `178/178` combined local coverage):
  - **Secure Archives**: Bundles up to `20` flat files (`40 MiB` combined raw data) into a validated ZIP (`fflate@0.8.4`) encrypted inside a standard `.cipherex` v1 `AES-256-GCM` container (`src/workers/archive.worker.js`), with Central Directory & Local File Header validation, streaming decompression bomb protection, CRC-32 checks, null-prototype entry maps, and Unicode NFC duplicate collision checks.
  - **Batch Processing**: Sequential multi-file processing (`20` files, `100 MiB` combined input, `80 MiB` retained output limit) for `File Encryption`, `File Decryption`, `Metadata Removal`, and `Hash Generation`, with per-item status, `#cancel-op` cancellation, `Retry failed`, deterministic filename deduplication, and batch ZIP / `.txt` checksum downloads.
- **Permanent Redaction** (Phase 08, owner-verified `223/223` combined coverage, hardened in `v0.11.0`):
  - Destructive pixel-based redaction for **PDF**, **JPEG/JPG**, **PNG**, and **static WebP** (`25 MiB` max input, `20` PDF pages, `150 DPI`, `8192 px` axis, `12 MP`/page, `60 MP` aggregate, `50 MiB` max export, `200` regions).
  - Interactive canvas editor with page navigation, undo/redo, explicit confirmation checkbox, cancellation, and full worker/PDF.js resource teardown.
  - Lazy-loads `pdfjs-dist@6.5.438` (`isEvalSupported: false`, self-hosted worker and self-hosted `standard_fonts`/`cmaps`/`wasm`/`iccs` runtime assets) and `pdf-lib@1.17.1` to reconstruct image-only PDFs or fresh lossless PNGs with zero original text, metadata, forms, annotations, or hidden layers. Reconstructed PDFs also clear pdf-lib's default `/Info` (`Producer`/timestamps) before saving.
- **Digital Signatures** (Phase 09, `v0.9.0`):
  - Native Web Crypto ECDSA P-256 / SHA-256 (`generateKey`, `sign`, `verify`; no custom crypto, no new dependencies, no PDF.js/PDF-lib/QPDF loading) in a dedicated signing worker (`src/workers/sign.worker.js`).
  - Three modes: **Generate Key Pair**, **Sign File**, **Verify Signature**. Keys can be exported as a canonical SPKI PEM public key plus SHA-256 DER fingerprint and a password-encrypted PKCS#8 private key protected inside a CIPHEREX v1 `.cipherex` container; plaintext private keys are never exported.
  - Detached `64`-byte IEEE P1363 ECDSA signatures (`.sig`) over the exact original file bytes (`0 B`–`50 MiB`, including empty and arbitrary binary files), interoperable both ways with Node.js `ieee-p1363` encoding.
  - Verification requires the original file, detached signature, and independently trusted public key, distinguishes `VALID` / `INVALID` from malformed-input/operational errors, and downloads a plain-text report with explicit trust, identity, timestamp, and encryption limitations.
  - All 12 CIPHEREX security tools are active (`0` unavailable).

## Offline Support & PWA (Phase 10, hardened in Phase 11)

- Production service worker with a build-generated, revisioned manifest of approved static assets (HTML/CSS/JS, fonts, branding, crypto/hash/metadata/archive/signature/PDF workers, QPDF WASM, PDF.js CMaps/fonts/ICC/WASM, PDF-LIB).
- Full offline mode: explicit enable, byte/file progress, cancel + retry, cache-integrity verification before readiness.
- Cache security: only allowlisted same-origin application assets are cached; user files, passwords, keys, signatures, redacted documents, and processing outputs are never cached.
- Phase 11 hardening: fail-closed runtime SHA-256 verification; allowlisted production security headers preserved on cached/offline responses; empty-MIME tolerance narrowed to binary allowlist types; per-client active-operation tracking across tabs; update apply routed to the waiting worker with acknowledgement; previous-build caches retained across activation for open tabs while older caches are pruned; canonical `index.html` fetched from the scope root to avoid host `/index.html` → `/` redirects while still rejecting redirected asset responses.
- Safe versioned updates (no forced reload during active operations), PWA web app manifest, standard + maskable icons, install prompt via `beforeinstallprompt`.
- See `docs/OFFLINE-ARCHITECTURE.md` and `docs/PERFORMANCE-BASELINE.md`.

## Security Audit (Phase 11, `v0.11.0`)

- Comprehensive AI-assisted internal security audit across container crypto, ECDSA signatures, permanent redaction, PDF/WASM, ZIP/archive/batch, password/hash, service worker/offline security, frontend XSS/DOM, privacy/storage, dependencies/supply chain, and production headers/assets.
- **10 confirmed defects fixed** (4 Medium, 6 Low) with regression tests; 2 informational documentation/hygiene items fixed; 0 Critical/High findings confirmed. One Low availability defect (`CX-SEC-11-12`: host `/index.html` redirect breaking service-worker installation) was found during production deployment verification and fixed. False positives and accepted design decisions are documented.
- Not an independent third-party certification or penetration test; CIPHEREX is not claimed to be vulnerability-free.
- See [docs/SECURITY-AUDIT-REPORT.md](docs/SECURITY-AUDIT-REPORT.md), [docs/SECURITY-FINDINGS.md](docs/SECURITY-FINDINGS.md), [docs/PHASE-11-REPORT.md](docs/PHASE-11-REPORT.md), and [SECURITY.md](SECURITY.md).

## Quick Start & Verification Commands

```powershell
npm install
npm run dev
npm run format:check
npm run lint
npm test
npm run build
npx playwright test --project=chromium --project=firefox --project=webkit
```

## Cloudflare Pages Deployment

- **Build command**: `npm run build`
- **Build output directory**: `dist`
- **Node.js version**: `26.15.0` (pinned via `.nvmrc`)
- **HTTP Security Headers**: Configured in `public/_headers` (copied to `dist/_headers` during build), enforcing CSP (`script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, `connect-src 'self'` for same-origin offline assets only, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and restrictive `Permissions-Policy`.

## Current Verification Status

- **Phase 11 Verification (`v0.11.0`)**:
  - `142/142` unit & integration tests (Vitest, `20` files; baseline `127/127` + 15 new regression tests).
  - `129/129` local Playwright scenarios (`43/43` Chromium, `43/43` Firefox, `43/43` WebKit), 0 failures/retries.
  - `36/36` production Playwright smoke tests on `https://cipherex.pages.dev/` (deployment verification details in [docs/PHASE-11-REPORT.md](docs/PHASE-11-REPORT.md)).
  - Combined local + production coverage: `307/307` (142 unit + 129 local browser + 36 production smoke).
  - `format:check`, `lint`, `build`, `git diff --check`: clean/passing. Full `npm audit`: `0` vulnerabilities.
  - Production live version, buildId, uncached asset SHA-256/size/MIME integrity, security headers, and real offline production functionality recorded in [docs/PHASE-11-REPORT.md](docs/PHASE-11-REPORT.md).
  - Performance: main JS `165,346 B raw / 53.48 kB gzip`; CSS `20,371 B raw / 4.99 kB gzip`; offline manifest `216` assets / `8,035,051 B`.
- **Phase 10 Verification (`v0.10.0`)**:
  - `127/127` unit & integration tests (`19` files), `129/129` local Playwright tests, `36/36` production smoke tests on buildId `82ade97ff11d0d1e`; see [docs/PHASE-10-REPORT.md](docs/PHASE-10-REPORT.md).
- **Phase 09 Verification (`v0.9.0`)**: **`256/256`** combined verified coverage (`109/109` Vitest + `117/117` local Playwright + `30/30` production smoke); deployment verified with `209/209` live asset SHA-256 matches. See [docs/PHASE-09-REPORT.md](docs/PHASE-09-REPORT.md).
- **Phase 08 Owner Verification (`v0.8.0`)**: **`223/223`** combined verified coverage (`91/91` Vitest + `105/105` local Playwright + `27/27` production smoke); `208/208` live asset matches. See [docs/PHASE-08-REPORT.md](docs/PHASE-08-REPORT.md).
- **Phase 07 Owner Verification (`v0.7.0`)**: **`202/202`** combined verified coverage across runs (`82/82` Vitest + `96/96` local browser + `24/24` production). See [docs/PHASE-07-REPORT.md](docs/PHASE-07-REPORT.md).
- **Phase 06 Owner Verification (`v0.6.0`)**: **`182/182`** combined verified coverage (`71/71` Vitest + `90/90` local browser + `21/21` production after test correction). See [docs/PHASE-06-REPORT.md](docs/PHASE-06-REPORT.md).
- **Phase 05 Owner Verification (`v0.5.0`)**: `167/167` combined verified coverage (`62/62` Vitest + `87/87` local browser + `18/18` production). See [docs/PHASE-05-REPORT.md](docs/PHASE-05-REPORT.md).
- **Phase 04 Verification (`v0.4.0`)**: `149/149` combined verified executions (`56/56` Vitest + `78/78` local Playwright + `15/15` production). See [docs/PHASE-04-REPORT.md](docs/PHASE-04-REPORT.md).

## Documentation

- [Security Policy](SECURITY.md)
- [Security Audit Report (Phase 11)](docs/SECURITY-AUDIT-REPORT.md)
- [Security Findings (Phase 11)](docs/SECURITY-FINDINGS.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Cryptographic Design](docs/CRYPTOGRAPHIC-DESIGN.md)
- [Encrypted File Format v1](docs/CIPHEREX-FILE-FORMAT-V1.md)
- [PDF Security Design](docs/PDF-SECURITY-DESIGN.md)
- [Metadata Removal Design](docs/METADATA-REMOVAL-DESIGN.md)
- [Hash & Integrity Design](docs/HASH-INTEGRITY-DESIGN.md)
- [Password Generator Design](docs/PASSWORD-GENERATOR-DESIGN.md)
- [Secure Archive Design](docs/SECURE-ARCHIVE-DESIGN.md)
- [Batch Processing Design](docs/BATCH-PROCESSING-DESIGN.md)
- [Permanent Redaction Design](docs/PERMANENT-REDACTION-DESIGN.md)
- [Digital Signatures Design](docs/DIGITAL-SIGNATURE-DESIGN.md)
- [Offline Architecture](docs/OFFLINE-ARCHITECTURE.md)
- [Performance Baseline](docs/PERFORMANCE-BASELINE.md)
- [Third-Party Licenses](docs/THIRD-PARTY-LICENSES.md)
- [Security Threat Model](docs/SECURITY-THREAT-MODEL.md)
- [Development Roadmap](docs/DEVELOPMENT-ROADMAP.md)
- [Phase 01 Report](docs/PHASE-01-REPORT.md)
- [Phase 02 Report](docs/PHASE-02-REPORT.md)
- [Phase 02A Report](docs/PHASE-02A-REPORT.md)
- [Phase 03 Report](docs/PHASE-03-REPORT.md)
- [Phase 03A Report](docs/PHASE-03A-REPORT.md)
- [Phase 03B Deployment Verification](docs/PHASE-03B-REPORT.md)
- [Phase 04 Report](docs/PHASE-04-REPORT.md)
- [Phase 05 Report](docs/PHASE-05-REPORT.md)
- [Phase 06 Report](docs/PHASE-06-REPORT.md)
- [Phase 07 Report](docs/PHASE-07-REPORT.md)
- [Phase 08 Report](docs/PHASE-08-REPORT.md)
- [Phase 09 Report](docs/PHASE-09-REPORT.md)
- [Phase 10 Report](docs/PHASE-10-REPORT.md)
- [Phase 11 Report](docs/PHASE-11-REPORT.md)
