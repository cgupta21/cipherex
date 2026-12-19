# CIPHEREX

![Version](https://img.shields.io/badge/version-v1.0.2-FFC93C?style=flat-square)
![Status](https://img.shields.io/badge/status-stable%20%E2%80%94%20maintenance%20mode-2B2D21?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)
![Build](https://img.shields.io/badge/build-passing-brightgreen?style=flat-square)
![Tests](https://img.shields.io/badge/candidate%20tests-328%2F328%20passing-brightgreen?style=flat-square)
![Release](https://img.shields.io/badge/release-v1.0.2-FFC93C?style=flat-square)

Privacy-first browser-based file security and protection toolkit. All processing runs locally in your browser with zero file uploads, no backend, no database, no accounts, and no telemetry.

- **Live Application**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Release**: https://github.com/cgupta21/cipherex/releases/tag/v1.0.2
- **Status**: Stable — Maintenance Mode (`13/13` development phases completed · `12/12` tools active)
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: [MIT](LICENSE)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)

## Security Toolkit (`12/12` Active)

| Tool                       | Description                                                                        | Supported Formats & Limits                                                                   |
| -------------------------- | ---------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| **File Encryption**        | Authenticated encryption into `.cipherex` v1 container with encrypted metadata     | Any file up to `50 MiB` → `.cipherex` v1                                                     |
| **File Decryption**        | Authenticated decryption and byte-for-byte restoration with AAD header check       | `.cipherex` v1 container                                                                     |
| **PDF Protection**         | `AES-256` Revision `6` password protection, metadata encryption, and permissions   | Unencrypted, unsigned PDF up to `25 MiB`                                                     |
| **PDF Unlocking**          | Authorized password authentication and decryption via QPDF WebAssembly             | Encrypted, unsigned PDF up to `25 MiB`                                                       |
| **Metadata Removal**       | Lossless format-aware stripping; minimal orientation-only EXIF (`0x0112`) for 2..8 | JPEG/JPG, PNG, WebP, PDF up to `25 MiB`                                                      |
| **Hash Generator**         | One-way cryptographic digests for files and exact UTF-8 text                       | File up to `50 MiB`; UTF-8 text up to `5 MiB`                                                |
| **Integrity Verification** | Expected checksum comparison (`MATCH`/`MISMATCH`) and sequential two-file check    | File up to `50 MiB`                                                                          |
| **Password Generator**     | CSPRNG generation (`8–128` chars, default `24`, bulk `1–20`, ambiguous filter)     | Exact `BigInt` Inclusion-Exclusion entropy                                                   |
| **Secure Archives**        | Validated flat ZIP (`fflate@0.8.4`) wrapped inside `.cipherex` v1 `AES-256-GCM`    | Up to `20` files, `40 MiB` raw data                                                          |
| **Digital Signatures**     | Key generation, detached signing, and verification (encrypted PKCS#8 in v1)        | File `0 B–50 MiB` → `64`-byte IEEE P1363 `.sig`                                              |
| **Permanent Redaction**    | Destructive pixel-based redaction emitting fresh PNGs or image-only PDFs           | PDF (`20` pages, `150 DPI`), JPEG/JPG, PNG, static WebP up to `25 MiB` (`50 MiB` max export) |
| **Batch Processing**       | Sequential multi-file queue for Encryption, Decryption, Metadata, and Hashing      | Up to `20` files, `100 MiB` input, `80 MiB` retained output                                  |

All eleven file-based tools use the shared file picker with drag-and-drop, keyboard-accessible browsing, format and size guidance, and selected-file removal or replacement. CIPHEREX uses the permanent Architectural Blueprint dark theme, including when a previous light-mode preference exists.

## Cryptography & Architecture

- **Symmetric Encryption (`.cipherex` v1)**: Native Web Crypto `AES-256-GCM` (`128`-bit auth tag), `PBKDF2-HMAC-SHA-256` (`600,000` iterations), random `16`-byte salt, random `12`-byte IV, non-extractable `CryptoKey`, and AAD-authenticated binary header.
- **Hashing**: Native Web Crypto `crypto.subtle.digest()` (`SHA-256`, `SHA-384`, `SHA-512`).
- **Digital Signatures**: Native Web Crypto `ECDSA P-256 / SHA-256` with detached IEEE P1363 `.sig` files and password-encrypted PKCS#8 private keys stored in `.cipherex` v1 containers.
- **Password Generation**: Native Web Crypto `crypto.getRandomValues()` with unbiased 32-bit rejection sampling and mandatory category inclusion.
- **PDF & Redaction Engines**: Self-hosted, lazy-loaded `@wasm-zoo/qpdf@0.1.2` (upstream QPDF `12.4.3`), `pdfjs-dist@6.5.438` (`isEvalSupported: false`), and `pdf-lib@1.17.1`.
- **Archive Engine**: Exact-pinned `fflate@0.8.4` with Local File Header / Central Directory checks, CRC-32 verification, null-prototype maps, Unicode NFC collision rejection, and streaming decompression-bomb limits.

## Privacy-First Processing

- **100% client-side**: User files, passwords, keys, signatures, and outputs never leave the device.
- **Dedicated Web Workers**: Crypto, PDF/WASM, metadata, hashing, archive, and signing run off the main thread with operation IDs, stale-response rejection, and immediate `worker.terminate()` cancellation.
- **Strict Content Security Policy**: Enforced via `<meta>` tag and `public/_headers` (`default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).
- **No sensitive storage**: The permanent dark theme requires no stored preference. Passwords, keys, file contents, and results are never persisted to `localStorage`, `sessionStorage`, IndexedDB, or cookies.

## Offline Functionality & PWA

CIPHEREX supports installable Progressive Web App mode and opt-in **Full Offline Mode**:

1. Open the **Offline** panel in the header.
2. Click **Enable Full Offline Mode** to cache and SHA-256 verify all `216` approved same-origin application assets (`~7.66 MiB`).
3. Once prepared, all `12` tools operate offline with zero network access.
4. Cached responses preserve allowlisted security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`).
5. Updates use `buildId`-keyed caches, retain the previous build for open tabs, and block forced reloads during active operations.
6. User files, passwords, keys, signatures, and outputs are never cached.

## Technology Stack & Project Structure

- **Frontend**: Vanilla ES2022 JavaScript, HTML5, CSS3 (Architectural Blueprint permanent dark theme)
- **Build & Runtime**: Vite `6` (`dist/` output), Node.js `26.15.0` (pinned in `.nvmrc`)
- **Dependencies** (exact-pinned): `@wasm-zoo/qpdf@0.1.2`, `fflate@0.8.4`, `pdf-lib@1.17.1`, `pdfjs-dist@6.5.438`
- **Testing & Quality**: Vitest, Playwright (Chromium, Firefox, WebKit), ESLint, Prettier
- **Hosting**: Cloudflare Pages (`https://cipherex.pages.dev/`)

```text
cipherex/
├── public/          # Service worker, offline core, PWA manifest, icons, _headers
├── src/             # Core UI, router, registry, crypto, PDF, metadata, hash,
│   └── workers/     # password, archive, batch, redaction, signature & Web Workers
├── tests/           # Vitest unit/integration suites, Playwright E2E & prod smoke
├── docs/            # Architecture, design specs, security audit & phase reports
├── index.html       # Entry point with strict CSP & Architectural Blueprint shell
└── vite.config.js   # Build config, PDF.js asset copy & offline manifest generator
```

## Installation & Development

```powershell
git clone https://github.com/cgupta21/cipherex.git
cd cipherex
npm install
npm run dev
```

Build for production:

```powershell
npm run build
npm run preview
```

## Testing Commands

```powershell
npm run format:check
npm run lint
npm test
npm run build
npm audit
npx playwright test --project=chromium --project=firefox --project=webkit
npx playwright test --config=playwright.prod.config.js
```

## UI Maintenance Release Verification (`v1.0.2`)

The owner approved the UI candidate after the following checks passed on the local build. The release version was then updated to `v1.0.2`.

| Candidate verification                         | Result  |
| ---------------------------------------------- | ------- |
| Unit and integration                           | 148/148 |
| Local Chromium                                 | 48/48   |
| Local Firefox                                  | 48/48   |
| Local WebKit                                   | 48/48   |
| Local production-configured smoke (3 browsers) | 36/36   |
| Total local candidate                          | 328/328 |
| All-tool offline runs (included above)         | 3/3     |
| Local offline asset integrity                  | 216/216 |
| npm audit vulnerabilities reported             | 0       |

Live deployment acceptance results are recorded in the [v1.0.2 GitHub Release](https://github.com/cgupta21/cipherex/releases/tag/v1.0.2).

Release acceptance also corrected service-worker response handling and readiness exposed during the live upgrade check. A focused multi-tab browser regression covers the standard readiness API and the offline panel state.

## Maintenance Patch Verification (`v1.0.1`)

| Verification                                 | Result  |
| -------------------------------------------- | ------- |
| Unit and integration                         | 148/148 |
| Chromium local                               | 44/44   |
| Firefox local                                | 44/44   |
| WebKit local                                 | 44/44   |
| Total local                                  | 280/280 |
| Production Chromium                          | 12/12   |
| Production Firefox                           | 12/12   |
| Production WebKit                            | 12/12   |
| Combined baseline                            | 316/316 |
| Additional all-tool production offline tests | 3/3     |
| Total current verification                   | 319/319 |
| Deployed asset integrity                     | 216/216 |
| npm audit vulnerabilities reported           | 0       |

See the [maintenance report](docs/V1.0.1-MAINTENANCE-REPORT.md) for deployment verification and lifecycle checks.

## Initial Stable Release Verification (`v1.0.0`)

| Verification                                                    | Result  |
| --------------------------------------------------------------- | ------- |
| Unit and integration                                            | 142/142 |
| Chromium local                                                  | 44/44   |
| Firefox local                                                   | 44/44   |
| WebKit local                                                    | 44/44   |
| Chromium production                                             | 12/12   |
| Firefox production                                              | 12/12   |
| WebKit production                                               | 12/12   |
| Total                                                           | 310/310 |
| All-tool offline verification (included in local browser tests) | 3/3     |
| Deployed asset integrity                                        | 216/216 |
| npm audit vulnerabilities reported                              | 0       |

## Performance & Footprint (`v1.0.2`)

- **Main JS**: `164.83 kB` raw / `53.54 kB` gzip (`dist/assets/index-BTWoSSUt.js`)
- **Main CSS**: `20.66 kB` raw / `5.03 kB` gzip (`dist/assets/index-Bs72i20L.css`)
- **Full offline cache**: approximately `7.66 MiB` (`8,034,865` bytes), build ID `8b0fca1e3037dbc9`
- **Offline assets**: `216` (`7` shell assets)
- **Backend**: None · **Database**: None · **Authentication**: None

## Security Audit & Limitations

Phase 11 completed an **AI-assisted internal security audit** (documented in [docs/SECURITY-AUDIT-REPORT.md](docs/SECURITY-AUDIT-REPORT.md) and [docs/SECURITY-FINDINGS.md](docs/SECURITY-FINDINGS.md)):

| Severity      | Count | Status    |
| ------------- | ----- | --------- |
| Critical      | 0     | —         |
| High          | 0     | —         |
| Medium        | 4     | Fixed     |
| Low           | 6     | Fixed     |
| Informational | 2     | Addressed |

This audit was **AI-assisted and internal**, not an independent third-party security certification or penetration test. CIPHEREX is not claimed to be vulnerability-free.

The v1.0.1 maintenance patch addresses six findings from a subsequent independent AI-assisted verification. Details and verification results are in the [independent verification report](docs/INDEPENDENT-VERIFICATION-REPORT.md) and [maintenance report](docs/V1.0.1-MAINTENANCE-REPORT.md).

Key limitations:

- **No password recovery**: Forgotten passwords for `.cipherex` files, archives, encrypted private keys, or protected PDFs cannot be recovered.
- **Offline password guessing**: Weak or reused passwords remain vulnerable to brute-force attacks.
- **Memory clearing**: Zeroization in JavaScript/WebAssembly is best-effort; physical RAM erasure cannot be guaranteed.
- **Metadata removal vs. redaction**: Metadata removal does not erase page text, watermarks, or embedded-image metadata. Use **Permanent Redaction** to destructively replace visual pixels.
- **Hash & signature trust**: Matching hashes do not establish authenticity or malware safety. Detached signatures prove key possession only relative to an independently trusted public key.
- **Browser cache eviction**: Browsers may evict offline caches under storage pressure or user clearing.

## Responsible Disclosure

Please report security issues privately using the process in [SECURITY.md](SECURITY.md).

## License & Maintenance Status

CIPHEREX is in **Stable — Maintenance Mode** with all `13/13` development phases complete and all `12/12` tools active. Licensed under the [MIT License](LICENSE). See [docs/THIRD-PARTY-LICENSES.md](docs/THIRD-PARTY-LICENSES.md) for bundled dependency notices.

## Documentation

- [Changelog](CHANGELOG.md) · [Security Policy](SECURITY.md) · [Final Release Report](docs/FINAL-RELEASE-REPORT.md)
- [v1.0.1 Maintenance Report](docs/V1.0.1-MAINTENANCE-REPORT.md) · [Independent Verification Report](docs/INDEPENDENT-VERIFICATION-REPORT.md)
- [Security Audit Report](docs/SECURITY-AUDIT-REPORT.md) · [Security Findings](docs/SECURITY-FINDINGS.md) · [Security Threat Model](docs/SECURITY-THREAT-MODEL.md)
- [Architecture](docs/ARCHITECTURE.md) · [Offline Architecture](docs/OFFLINE-ARCHITECTURE.md) · [Performance Baseline](docs/PERFORMANCE-BASELINE.md) · [Third-Party Licenses](docs/THIRD-PARTY-LICENSES.md)
- Design Specs: [Cryptographic](docs/CRYPTOGRAPHIC-DESIGN.md) · [`.cipherex` v1 Format](docs/CIPHEREX-FILE-FORMAT-V1.md) · [PDF Security](docs/PDF-SECURITY-DESIGN.md) · [Metadata Removal](docs/METADATA-REMOVAL-DESIGN.md) · [Hash & Integrity](docs/HASH-INTEGRITY-DESIGN.md) · [Password Generator](docs/PASSWORD-GENERATOR-DESIGN.md) · [Secure Archives](docs/SECURE-ARCHIVE-DESIGN.md) · [Batch Processing](docs/BATCH-PROCESSING-DESIGN.md) · [Permanent Redaction](docs/PERMANENT-REDACTION-DESIGN.md) · [Digital Signatures](docs/DIGITAL-SIGNATURE-DESIGN.md)
- [Development Roadmap](docs/DEVELOPMENT-ROADMAP.md) · Phase Reports: [01](docs/PHASE-01-REPORT.md) · [02](docs/PHASE-02-REPORT.md) · [02A](docs/PHASE-02A-REPORT.md) · [03](docs/PHASE-03-REPORT.md) · [03A](docs/PHASE-03A-REPORT.md) · [03B](docs/PHASE-03B-REPORT.md) · [04](docs/PHASE-04-REPORT.md) · [05](docs/PHASE-05-REPORT.md) · [06](docs/PHASE-06-REPORT.md) · [07](docs/PHASE-07-REPORT.md) · [08](docs/PHASE-08-REPORT.md) · [09](docs/PHASE-09-REPORT.md) · [10](docs/PHASE-10-REPORT.md) · [11](docs/PHASE-11-REPORT.md) · [12](docs/PHASE-12-REPORT.md)
