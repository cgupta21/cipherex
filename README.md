# CIPHEREX (`v0.4.0` — Live at https://cipherex.pages.dev/)

Privacy-first browser-based file security and protection application.

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: MIT (free and open-source)

## Implemented Functionality (5 of 12 Tools Active)

- **File Encryption & File Decryption** (Phase 02 / 02A, owner-verified `93/93`):
  - Native Web Crypto API (`AES-256-GCM`, `128`-bit tag, `PBKDF2-HMAC-SHA-256` with `600,000` iterations, `16`-byte random salt, `12`-byte random IV, non-extractable `CryptoKey`).
  - Deterministic `.cipherex` v1 binary container (`50 MiB` plaintext limit).
- **PDF Protection & PDF Unlocking** (Phase 03 / 03A, owner-verified `116/116`, hardened in `v0.4.0`):
  - Self-hosted, lazy-loaded `@wasm-zoo/qpdf@0.1.2` (upstream QPDF `12.4.3`) running in a dedicated Web Worker (`src/workers/pdf.worker.js`).
  - `AES-256` Revision `6` PDF encryption, metadata encryption, optional owner password & permission flags, safe handling of passwords starting with `-` (`--user-password=...` / `--owner-password=...`), signed-PDF rejection, `25 MiB` PDF limit, and mandatory output verification.
- **Metadata Removal** (Phase 04, owner-verified `134/134`):
  - Dedicated Web Worker (`src/workers/metadata.worker.js`) for local inspection and lossless removal across **JPEG/JPG** (including progressive/multi-scan JPEGs), **PNG**, **WebP**, and **PDF** (`25 MiB` limit).
  - Preserves a minimal 26-byte orientation-only EXIF tag (`0x0112`) for `Orientation=2..8` without re-encoding pixels (stripping camera, GPS, dates, XMP, and IPTC), removes PDF `/Info` (including `ModDate`) and Catalog `/Metadata` XMP, and discloses remaining limitations (not permanent redaction; does not strip page text/graphics, watermarks, attachment metadata, or embedded-image metadata).
- **Disabled / Planned Functionality (7 Remaining Tools)**:
  - Hash Generator, Integrity Verification, Password Generator, Secure Archives, Digital Signatures, Permanent Redaction, and Batch Processing remain **disabled** (`UNAVAILABLE`).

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

- **Phase 04 Owner Verification (`v0.4.0`)**: **`134/134`** combined local passing executions (`0` failures, `0` skips, `0` retries; browser run `46.2s`):
  - `56/56` unit & integration tests (Vitest)
  - `26/26` Chromium tests (Playwright)
  - `26/26` Firefox tests (Playwright)
  - `26/26` WebKit tests (Playwright)
- **Phase 03B Production Verification (`https://cipherex.pages.dev/`)**: `9/9` passed (`3/3` Chromium, `3/3` Firefox, `3/3` WebKit, `0` retries, `10.8s`).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Cryptographic Design](docs/CRYPTOGRAPHIC-DESIGN.md)
- [Encrypted File Format v1](docs/CIPHEREX-FILE-FORMAT-V1.md)
- [PDF Security Design](docs/PDF-SECURITY-DESIGN.md)
- [Metadata Removal Design](docs/METADATA-REMOVAL-DESIGN.md)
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
