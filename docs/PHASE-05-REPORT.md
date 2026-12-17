# CIPHEREX Phase 05 — Hash Generator & Integrity Verification Report

Version: `0.5.0` (Owner-Verified: 149/149 Local Coverage)

## Summary

Phase 05 activates **Hash Generator** (`#tool/hash`) and **Integrity Verification** (`#tool/integrity`) inside a dedicated Web Worker (`src/workers/hash.worker.js`) using native `crypto.subtle.digest()` with zero new runtime dependencies. Seven of twelve tools are now active (`encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`, `metadata`, `hash`, `integrity`), and five remain unavailable (`password`, `archive`, `sign`, `redact`, `batch`).

## Implemented Functionality

- **Hash Engine** ([hash-engine.js](file:///C:/CG_PROJECT/CIPHEREX/src/hash/hash-engine.js)) & **Hash Worker** ([hash.worker.js](file:///C:/CG_PROJECT/CIPHEREX/src/workers/hash.worker.js)):
  - Strict allowlist: `SHA-256` (default), `SHA-384`, `SHA-512`; rejects `MD5`, `SHA-1`, and unknown algorithms.
  - `50 MiB` file limit (including empty `0 B` files) and `5 MiB` UTF-8 text limit (no silent trimming or Unicode normalization).
  - Lowercase hexadecimal output, constant-time checksum comparison (`constantTimeHexEqual`), and sequential buffer handling.
- **Hash Generator Workspace**: File mode (drag-and-drop) and Text mode (exact UTF-8), multi-algorithm selection (`SHA-256`, `SHA-384`, `SHA-512`) over the same input, copy-to-clipboard, `.txt` checksum report download, cancellation, and reset.
- **Integrity Verification Workspace**:
  - **Mode A (Expected checksum)**: Validates hexadecimal format and exact length (`64`/`96`/`128`), accepts uppercase or lowercase hex, displays `MATCH` or `MISMATCH`, and supports copying/downloading the report.
  - **Mode B (Compare two files)**: Compares original and comparison files sequentially to bound peak memory.

## Independent Known-Answer & Unit Verification

- **Vitest**: `11` test files, `62` tests passed (including `6` new tests in [hash.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/hash.test.js)).
- **Owner Local Playwright Run (Initial)**: `84/87` passed in `51.1s` (`9/9` Phase 05 Hash & Integrity browser tests passed). Three identical failures occurred at `tests/e2e/cipherex.spec.js:80` because the workspace navigation test still expected `#field-password` in every active workspace other than `metadata`.
- **Corrective Change**: Updated [cipherex.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/cipherex.spec.js) without production code changes to assert `#field-password` only for `encrypt`, `decrypt`, `pdf-protect`, and `pdf-unlock`, and to assert the actual functional controls for `metadata`, `hash`, and `integrity`. Confirmed [production-smoke.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/production-smoke.spec.js) did not contain the outdated `#field-password` assumption.
- **Targeted Owner Browser Verification**: `3/3` passed in `8.7s` (`87/87` local browser coverage across initial and corrected runs).
- **Owner Production Playwright Run (`https://cipherex.pages.dev/`)**: `18/18` passed (`6/6` Chromium, `6/6` Firefox, `6/6` WebKit, `25.1s`, `0` failures or retries).
- **Combined Verified Coverage**: **`167/167`** (`62/62` Vitest + `87/87` local browser + `18/18` production browser).
- **Prepared Production Smoke Suite**: `18` tests in [production-smoke.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/production-smoke.spec.js) (`6` Chromium, `6` Firefox, `6` WebKit), covering both SHA-256 hash generation and integrity verification (`MATCH` and `MISMATCH`).
- Verified against NIST SHA-256, SHA-384, and SHA-512 known-answer vectors (`""`, `"abc"`) and independent Node.js `node:crypto` digests across binary files, Unicode, significant whitespace, single-byte modification, `50 MiB` boundary, and `MD5`/`SHA-1` rejection.

## Node.js Measured Hashing Benchmarks (Node v26.15.0)

| Size     | `SHA-256`  | `SHA-384`  | `SHA-512`   |
| -------- | ---------- | ---------- | ----------- |
| `1 MiB`  | `8.56 ms`  | `2.44 ms`  | `2.35 ms`   |
| `10 MiB` | `13.48 ms` | `21.99 ms` | `21.73 ms`  |
| `50 MiB` | `58.31 ms` | `97.84 ms` | `100.91 ms` |

_(Note: Node.js measurements above reflect server-side V8/OpenSSL timings; browser timings are verified via the prepared 50 MiB Playwright test.)_
