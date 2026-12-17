# CIPHEREX (`v0.5.0` — Live at https://cipherex.pages.dev/)

Privacy-first browser-based file security and protection application.

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: MIT (free and open-source)

## Implemented Functionality (7 of 12 Tools Active)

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
- **Disabled / Planned Functionality (5 Remaining Tools)**:
  - Password Generator, Secure Archives, Digital Signatures, Permanent Redaction, and Batch Processing remain **disabled** (`UNAVAILABLE`).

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
- **HTTP Security Headers**: Configured in `public/_headers` (copied to `dist/_headers` during build), enforcing CSP (`script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, `connect-src 'self'`, `frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and restrictive `Permissions-Policy`.

## Current Verification Status

- **Phase 05 Owner Verification (`v0.5.0`)**: **`149/149`** combined local executions across verification runs (`9/9` Phase 05 functionality browser tests passed):
  - `62/62` unit & integration tests (Vitest)
  - Initial browser run: `84/87` passed in `51.1s` (`3` outdated workspace navigation assertions in `cipherex.spec.js:80` corrected without production code changes)
  - Targeted browser verification: `3/3` passed in `8.7s`
- **Phase 04 Verification (`v0.4.0`)**: `149/149` combined verified executions (`56/56` Vitest + `78/78` local Playwright in `46.2s` + `15/15` production Playwright in `32.2s`).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Cryptographic Design](docs/CRYPTOGRAPHIC-DESIGN.md)
- [Encrypted File Format v1](docs/CIPHEREX-FILE-FORMAT-V1.md)
- [PDF Security Design](docs/PDF-SECURITY-DESIGN.md)
- [Metadata Removal Design](docs/METADATA-REMOVAL-DESIGN.md)
- [Hash & Integrity Design](docs/HASH-INTEGRITY-DESIGN.md)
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
