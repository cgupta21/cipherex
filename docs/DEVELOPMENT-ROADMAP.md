# CIPHEREX Development Roadmap

Version: `0.4.0`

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

## Phase 04 — Metadata Removal (Owner-Verified: 134/134 Combined, `v0.4.0`)

- Lossless, format-aware metadata inspection and removal for **JPEG/JPG** (including progressive/multi-scan JPEGs), **PNG**, **WebP**, and **PDF** (`25 MiB` limit) inside `src/workers/metadata.worker.js` with zero new runtime dependencies.
- Minimal 26-byte orientation-only EXIF preservation (`Tag 0x0112`) for `Orientation=2..8` without pixel re-encoding; complete EXIF removal for `Orientation=1`.
- Complete PDF `/Info` (including `ModDate`) and Catalog `/Metadata` XMP removal verified at raw-byte level, plus explicit QPDF `--user-password=` / `--owner-password=` / `--bits=256` flag fix for leading-hyphen passwords.
- Owner-verified `134/134` local executions (`56/56` Vitest + `26/26` Chromium + `26/26` Firefox + `26/26` WebKit in `46.2s`, `0` failures/skips/retries).
- Remaining 7 tools stay disabled.

## Phase 05 — Hashing, Integrity & Password Generation (Planned)

- **Hash Generator**, **Integrity Verification**, **Password Generator**, **Permanent Redaction**, **Secure Archives**, **Digital Signatures**, and **Batch Processing**.
