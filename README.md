# CIPHEREX (`v0.6.0` — Live at https://cipherex.pages.dev/)

Privacy-first browser-based file security and protection application.

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: MIT (free and open-source)

## Implemented Functionality (8 of 12 Tools Active)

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
- **Disabled / Planned Functionality (4 Remaining Tools)**:
  - Secure Archives, Digital Signatures, Permanent Redaction, and Batch Processing remain **disabled** (`UNAVAILABLE`).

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

- **Phase 06 Owner Verification (`v0.6.0`)**: **`160/160`** combined local test executions (`0` failures, `0` skips, `0` retries; browser execution time `48.7s`):
  - `70/70` unit & integration tests at owner sign-off (`71/71` after adding explicit clipboard handling test in `password.test.js`)
  - `30/30` Chromium tests (Playwright)
  - `30/30` Firefox tests (Playwright)
  - `30/30` WebKit tests (Playwright)
- **Phase 05 Owner Verification (`v0.5.0`)**: `167/167` combined verified coverage (`62/62` Vitest + `87/87` local browser + `18/18` production Playwright in `25.1s`).
- **Phase 04 Verification (`v0.4.0`)**: `149/149` combined verified executions (`56/56` Vitest + `78/78` local Playwright in `46.2s` + `15/15` production Playwright in `32.2s`).

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Cryptographic Design](docs/CRYPTOGRAPHIC-DESIGN.md)
- [Encrypted File Format v1](docs/CIPHEREX-FILE-FORMAT-V1.md)
- [PDF Security Design](docs/PDF-SECURITY-DESIGN.md)
- [Metadata Removal Design](docs/METADATA-REMOVAL-DESIGN.md)
- [Hash & Integrity Design](docs/HASH-INTEGRITY-DESIGN.md)
- [Password Generator Design](docs/PASSWORD-GENERATOR-DESIGN.md)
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
