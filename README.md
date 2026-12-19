# CIPHEREX (`v1.0.0` — Live at https://cipherex.pages.dev/)

Privacy-first, client-side browser-based file security and protection application. All processing runs locally in your browser with zero file uploads, no backend, no accounts, and no telemetry.

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Design System**: 07 — Architectural Blueprint
- **Logo**: 08 — Triangular Cipher
- **Signature Animation**: 06 — Keystone Lock
- **License**: [MIT](LICENSE) (free and open-source)
- **Changelog**: [CHANGELOG.md](CHANGELOG.md)
- **Security Policy**: [SECURITY.md](SECURITY.md)

## Security Toolkit (12 of 12 Tools Active)

| Tool                       | Algorithms / Engine                                                                                                               | Supported Formats & Limits                                                               |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| **File Encryption**        | Web Crypto `AES-256-GCM` + `PBKDF2-HMAC-SHA-256` (`600,000` iterations, `16`-byte salt, `12`-byte IV, `128`-bit tag)              | Any file up to `50 MiB` → `.cipherex` v1 container                                       |
| **File Decryption**        | Authenticated `.cipherex` v1 decryption with AAD header verification                                                              | `.cipherex` v1 container                                                                 |
| **PDF Protection**         | Self-hosted `@wasm-zoo/qpdf@0.1.2` (upstream QPDF `12.4.3`), `AES-256` Rev `6`                                                    | Unencrypted, unsigned PDF up to `25 MiB`                                                 |
| **PDF Unlocking**          | QPDF `12.4.3` password authentication and decryption                                                                              | Encrypted, unsigned PDF up to `25 MiB`                                                   |
| **Metadata Removal**       | Lossless format-aware stripping (`metadata.worker.js`); preserves minimal orientation-only EXIF (`0x0112`) for `Orientation=2..8` | JPEG/JPG, PNG, WebP, PDF up to `25 MiB`                                                  |
| **Hash Generator**         | Web Crypto `crypto.subtle.digest()` (`SHA-256`, `SHA-384`, `SHA-512`)                                                             | File up to `50 MiB`; UTF-8 text up to `5 MiB`                                            |
| **Integrity Verification** | Expected checksum comparison (`MATCH`/`MISMATCH`) and sequential two-file comparison                                              | File up to `50 MiB`                                                                      |
| **Password Generator**     | Web Crypto `crypto.getRandomValues()` with unbiased 32-bit rejection sampling and exact `BigInt` Inclusion-Exclusion entropy      | Length `8–128` (default `24`), bulk `1–20`                                               |
| **Secure Archives**        | Flat validated ZIP (`fflate@0.8.4`) wrapped in `.cipherex` v1 `AES-256-GCM`                                                       | Up to `20` files, `40 MiB` raw data                                                      |
| **Digital Signatures**     | Web Crypto `ECDSA P-256 / SHA-256` (`.sig` IEEE P1363 detached signatures; encrypted PKCS#8 in `.cipherex` v1)                    | File `0 B–50 MiB`                                                                        |
| **Permanent Redaction**    | Destructive pixel-based redaction via lazy-loaded `pdfjs-dist@6.5.438` and `pdf-lib@1.17.1`                                       | PDF (`20` pages, `150 DPI`), JPEG/JPG, PNG, static WebP up to `25 MiB` (`50 MiB` export) |
| **Batch Processing**       | Sequential multi-file queue for Encryption, Decryption, Metadata Removal, and Hashing                                             | Up to `20` files, `100 MiB` input, `80 MiB` retained output                              |

## Privacy-First Architecture

- **100% client-side processing**: Files, passwords, private keys, signatures, and outputs never leave your device.
- **Dedicated Web Workers**: Crypto, PDF/WASM, metadata, hashing, archive, and signature operations run off the main thread with operation IDs, stale-response rejection, and immediate `worker.terminate()` cancellation.
- **Strict Content Security Policy**: Enforced via both `<meta>` tag and `public/_headers` (`default-src 'self'`, `script-src 'self' 'wasm-unsafe-eval'`, `worker-src 'self'`, `connect-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`).
- **No sensitive persistence**: Only the non-sensitive `cipherex-theme` preference is stored in `localStorage`. Passwords, keys, file contents, and results are never written to `localStorage`, `sessionStorage`, IndexedDB, or cookies.
- **Lazy-loaded heavy engines**: QPDF WASM, PDF.js, and PDF-LIB are loaded only when needed.

## Offline Support & PWA

CIPHEREX is an installable Progressive Web App with an explicit opt-in **Full Offline Mode**:

1. Open the **Offline** panel in the header.
2. Select **Enable Full Offline Mode** to cache and SHA-256 verify all approved same-origin application assets (~`7.66 MiB`).
3. Once ready, all 12 tools operate offline with zero network access.
4. Cached responses preserve allowlisted security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`).
5. Versioned updates use `buildId`-keyed caches, retain the previous build for open tabs, and block forced reloads while another tab has an active operation.
6. User files, passwords, keys, signatures, and processing outputs are never cached.

## Technology Stack

- **Frontend**: Vanilla ES2022 JavaScript, HTML5, CSS3 (Architectural Blueprint dark/light themes)
- **Build**: Vite `6` (`dist/` output, Node.js `26.15.0` pinned in `.nvmrc`)
- **Cryptography**: Native Web Crypto API (`AES-256-GCM`, `PBKDF2-HMAC-SHA-256`, `SHA-256/384/512`, `ECDSA P-256`)
- **Runtime Dependencies** (exact-pinned): `@wasm-zoo/qpdf@0.1.2` (QPDF `12.4.3`), `fflate@0.8.4`, `pdf-lib@1.17.1`, `pdfjs-dist@6.5.438`
- **Testing**: Vitest, Playwright (Chromium, Firefox, WebKit), ESLint, Prettier
- **Hosting**: Cloudflare Pages (`https://cipherex.pages.dev/`)

## Local Development & Verification

```powershell
npm install
npm run dev
npm run format:check
npm run lint
npm test
npm run build
npm audit
npx playwright test --project=chromium --project=firefox --project=webkit
```

Production smoke suite:

```powershell
npx playwright test --config=playwright.prod.config.js
```

## Security Limitations

- **Not independently certified**: Phase 11 was an **AI-assisted internal security audit** (10 confirmed defects fixed, 0 Critical/High findings). It is not a third-party certification or penetration test, and CIPHEREX is not claimed to be vulnerability-free.
- **No password recovery**: Forgotten passwords for `.cipherex` files, encrypted archives, encrypted private keys, or protected PDFs cannot be recovered.
- **Offline password guessing**: Weak or reused passwords remain vulnerable to offline brute-force attacks.
- **JavaScript memory limits**: Clearing buffers and passwords in JS/WASM is best-effort; physical RAM zeroization cannot be guaranteed.
- **Metadata removal vs. redaction**: Metadata removal does not erase page text, watermarks, or embedded-image metadata. Use **Permanent Redaction** to destructively replace visual pixels.
- **Hash & signature trust**: Matching hashes do not establish authenticity or malware safety. Digital signatures prove possession of a private key only relative to an independently trusted public key; they provide no identity verification, certificate chain, or legal timestamp.
- **Browser storage eviction**: Browsers may evict offline caches under storage pressure or user clearing.

## Responsible Disclosure

Please report security issues privately using GitHub's private vulnerability reporting process described in [SECURITY.md](SECURITY.md).

## License & Third-Party Notices

Licensed under the [MIT License](LICENSE). See [docs/THIRD-PARTY-LICENSES.md](docs/THIRD-PARTY-LICENSES.md) for all bundled dependency licenses and provenance.

## Documentation

- [Changelog](CHANGELOG.md)
- [Security Policy](SECURITY.md)
- [Phase 12 Release Report](docs/PHASE-12-REPORT.md)
- [Final Release Report](docs/FINAL-RELEASE-REPORT.md)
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
- Phase Reports: [01](docs/PHASE-01-REPORT.md) · [02](docs/PHASE-02-REPORT.md) · [02A](docs/PHASE-02A-REPORT.md) · [03](docs/PHASE-03-REPORT.md) · [03A](docs/PHASE-03A-REPORT.md) · [03B](docs/PHASE-03B-REPORT.md) · [04](docs/PHASE-04-REPORT.md) · [05](docs/PHASE-05-REPORT.md) · [06](docs/PHASE-06-REPORT.md) · [07](docs/PHASE-07-REPORT.md) · [08](docs/PHASE-08-REPORT.md) · [09](docs/PHASE-09-REPORT.md) · [10](docs/PHASE-10-REPORT.md) · [11](docs/PHASE-11-REPORT.md) · [12](docs/PHASE-12-REPORT.md)
