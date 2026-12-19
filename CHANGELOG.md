# Changelog

All notable changes to CIPHEREX are documented in this file.

## [1.0.2] - 2026-12-19

### UI Maintenance Release

- Introduced the shared custom file picker across all 11 applicable tools, with file-format and size guidance, drag-and-drop, keyboard-accessible browsing, and selected-file removal or replacement.
- Made the Architectural Blueprint dark theme permanent, removed the theme toggle and obsolete preference handling, and ensured previous light preferences cannot activate light mode.
- Preserved existing file validation, format and size limits, cryptography, workers, dependencies, security headers, and all 12 tools.
- Owner-approved local candidate verification passed 328/328 checks (148 unit and integration, 144 local browser, and 36 local production-configured smoke tests). All three local all-tool offline runs are included in the browser count.
- Corrected service-worker response handling and readiness during release acceptance so completed requests settle and existing registrations keep the offline panel available when a new build is waiting.
- See the [v1.0.2 GitHub Release](https://github.com/cgupta21/cipherex/releases/tag/v1.0.2) for live deployment acceptance results.

## [1.0.1] - 2026-12-19

### Maintenance and Security Patch

- Embed the offline manifest in the service worker so prepared assets remain accessible after worker termination and restart (FV-01).
- Persist per-client operation markers, reconcile closed clients and protect updates and cache clearing during active operations (FV-02).
- Bound compressed ZIP chunks before synchronous decompression and reject invalid expanded sizes promptly (FV-03).
- Revalidate current-build cached asset size, MIME and SHA-256 before use (FV-04).
- Enforce the 50 MiB plaintext limit after authenticated decryption (FV-05).
- Support valid PDF passwords at the exact 127-byte UTF-8 boundary, reject embedded null characters and avoid wrong-password verification collisions (FV-06).
- Verified 148/148 unit and integration tests, 132/132 local browser tests, 36/36 production smoke tests and 3/3 additional production offline tests (319/319 total). Production build `51e5fd6876cddb9d`, all 216 assets verified, zero reported npm audit vulnerabilities.
- See the [maintenance report](docs/V1.0.1-MAINTENANCE-REPORT.md) for release verification and the [independent verification report](docs/INDEPENDENT-VERIFICATION-REPORT.md) for the findings.

## [1.0.0] - 2026-12-19

### Final Production Release

- Finalized CIPHEREX **v1.0.0** with all 12 browser-based security tools active and hardened for production.
- **Offline verification**: Added end-to-end offline execution test covering all 12 tools (including lazy-loaded QPDF WASM, PDF.js/PDF-LIB redaction, archive, and ECDSA signing workers) plus cache clearing and recovery.
- **UI & hygiene fixes**:
  - Removed duplicate `<script type="module" src="/src/main.js"></script>` in `index.html`.
  - Fixed UTF-8 character encoding glitches in `index.html` (`☀`, `×`) and `src/ui/workspace.js` (`×`).
  - Removed obsolete development-phase labels from the footer, default notice, and user-facing error messages.
  - Corrected stray characters in `tests/unit/archive.test.js`.
- **Documentation**: Updated `README.md`, `SECURITY.md`, and `docs/DEVELOPMENT-ROADMAP.md`; added `CHANGELOG.md`, `docs/PHASE-12-REPORT.md`, and `docs/FINAL-RELEASE-REPORT.md`.

## [0.11.0] - Phase 11 (Security Audit & Hardening)

- AI-assisted internal security audit across all modules, service worker, offline cache, CSP, and dependencies.
- Fixed 10 confirmed defects (4 Medium, 6 Low) and 2 informational issues; 0 Critical/High findings.
- Service worker fail-closed SHA-256 verification, allowlisted security-header preservation, per-client active-operation tracking, waiting-worker update handoff, multi-tab-safe cache retention, and redirect-safe root-document fetch (`CX-SEC-11-12`).
- Hardened ZIP (`__proto__`-safe null-prototype map, Unicode NFC collision checks), PDF owner password generation (32 chars), and redaction PDF `/Info` metadata stripping.
- Verified: 142/142 Vitest, 129/129 local Playwright, 36/36 production smoke (307/307 combined), 216/216 deployed assets, 0 npm audit vulnerabilities.

## [0.10.0] - Phase 10 (Offline Support & PWA)

- Added production service worker with revisioned offline manifest (`buildId`-keyed caches), opt-in full offline mode, PWA manifest, icons, and install prompt.
- Verified: 127/127 Vitest, 129/129 local Playwright, 36/36 production smoke.

## [0.9.0] - Phase 09 (Digital Signatures)

- Added native Web Crypto ECDSA P-256 / SHA-256 Digital Signatures (`Generate Key Pair`, `Sign File`, `Verify Signature`). All 12 tools active.
- Verified: 109/109 Vitest, 117/117 local Playwright, 30/30 production smoke (256/256 combined).

## [0.8.0] - Phase 08 (Permanent Redaction)

- Added destructive pixel-based Permanent Redaction for PDF, JPEG/JPG, PNG, and static WebP using lazy-loaded `pdfjs-dist@6.5.438` and `pdf-lib@1.17.1`.
- Verified: 91/91 Vitest, 105/105 local Playwright, 27/27 production smoke (223/223 combined).

## [0.7.0] - Phase 07 (Secure Archives & Batch Processing)

- Added Secure Archives (`fflate@0.8.4` flat ZIP inside `.cipherex` v1) and sequential Batch Processing.
- Verified: 82/82 Vitest, 96/96 local Playwright, 24/24 production smoke (202/202 combined).

## [0.6.0] - Phase 06 (Password Generator)

- Added CSPRNG Password Generator with unbiased rejection sampling and exact `BigInt` Inclusion-Exclusion entropy.
- Verified: 71/71 Vitest, 90/90 local Playwright, 21/21 production smoke (182/182 combined).

## [0.5.0] - Phase 05 (Hash Generator & Integrity Verification)

- Added native Web Crypto SHA-256/384/512 Hash Generator and Integrity Verification.
- Verified: 62/62 Vitest, 87/87 local Playwright, 18/18 production smoke (167/167 combined).

## [0.4.0] - Phase 04 (Metadata Removal)

- Added lossless metadata inspection and removal for JPEG/JPG, PNG, WebP, and PDF with minimal orientation-only EXIF preservation.
- Verified: 56/56 Vitest, 78/78 local Playwright, 15/15 production smoke (149/149 combined).

## [0.3.0] - Phase 03 / 03A / 03B (PDF Protection & Unlocking)

- Added AES-256 Revision 6 PDF Protection and Unlocking with `@wasm-zoo/qpdf@0.1.2` (QPDF 12.4.3).
- Verified: 44/44 Vitest, 72/72 local Playwright, 9/9 production smoke (125/125 combined).

## [0.2.0] - Phase 02 / 02A (File Encryption & Decryption)

- Added native Web Crypto AES-256-GCM / PBKDF2-HMAC-SHA-256 `.cipherex` v1 file encryption and decryption.
- Verified: 33/33 Vitest, 60/60 local Playwright (93/93 combined).

## [0.1.0] - Phase 01 (UI Foundation)

- Initial Vite-based modular architecture, Architectural Blueprint UI, Triangular Cipher logo, Keystone Lock animation, and 12 workspaces.
- Verified: 14/14 Vitest, 39/39 local Playwright (53/53 combined).
