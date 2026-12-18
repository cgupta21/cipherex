# CIPHEREX Phase 07 — Secure Archives & Batch Processing Report

Version: `0.7.0` (Owner-Verified: 178/178 Combined Local)

## Summary

Phase 07 activates **Secure Archives** (`#tool/archive`) and **Batch Processing** (`#tool/batch`). Ten of twelve tools are now active (`encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`, `metadata`, `hash`, `integrity`, `password`, `archive`, `batch`), and two remain unavailable (`sign`, `redact`).

## Dependency Addition

- **`fflate@0.8.4`** (MIT, exact pinned, zero transitive dependencies) for bounded browser-native ZIP creation and streaming decompression with Central Directory pre-validation.

## Verification & Benchmarks (Node v26.15.0)

- **Vitest**: `14` test files, `81` tests passed (including `6` in [archive.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/archive.test.js) and `4` in [batch.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/batch.test.js)).
- **ZIP Structural & Independent Interop Hardening**: Added Local File Header filename/compression consistency checks, entry byte-range boundary validation, and non-overlapping interval verification in [zip-engine.js](file:///C:/CG_PROJECT/CIPHEREX/src/archive/zip-engine.js). Verified `createValidatedZip` output with an independent raw Central Directory + Node.js `zlib.inflateRawSync` reader (without `fflate`) and verified all-or-nothing rejection when a multi-entry archive has a bad CRC-32 on entry 2.
- **Batch Retained-Output & Retry Verification**: Verified `80 MiB` retained-output cap, cancellation stopping active/pending items, `Retry failed` not duplicating already-completed items, and zero persistent storage.
- **40 MiB Incompressible Random Binary Benchmark (Node v26.15.0)**:
  - `40 MiB` (`41,943,040 B` random bytes): ZIP `983.4 ms` (`41,951,682 B`), Encrypt `114.3 ms` (`41,951,826 B`), Decrypt `102.9 ms`, Extract `119.3 ms` (`41,943,040 B` restored).
- **Node.js Archive + CIPHEREX v1 Benchmarks** (incompressible/patterned bytes, `bench-pw`):
  - `1 MiB`: ZIP `21.9 ms`, Encrypt `83.1 ms`, Decrypt `80.0 ms`, Extract `12.6 ms` (`10,192 B` ZIP / `10,333 B` `.cipherex`)
  - `10 MiB`: ZIP `104.1 ms`, Encrypt `82.4 ms`, Decrypt `81.4 ms`, Extract `50.0 ms` (`91,244 B` ZIP / `91,385 B` `.cipherex`)
  - `25 MiB`: ZIP `258.5 ms`, Encrypt `87.4 ms`, Decrypt `81.8 ms`, Extract `156.1 ms` (`226,332 B` ZIP / `226,474 B` `.cipherex`)
  - `40 MiB` (max): ZIP `525.1 ms`, Encrypt `80.2 ms`, Decrypt `82.6 ms`, Extract `198.6 ms` (`361,437 B` ZIP / `361,579 B` `.cipherex`)
- **Prepared Local Playwright Tests**: `96` total (`32` Chromium, `32` Firefox, `32` WebKit) including [archive.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/archive.spec.js) and [batch.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/batch.spec.js).
- **Owner Local Browser Run (Initial)**: `89/96` passed (`30/32` Chromium, `30/32` Firefox, `29/32` WebKit; `170/177` combined; `59.4s`).
  - **Issue 1 (`batch.spec.js:44`, all 3 browsers)**: Genuine production defect in [batch-workspace.js](file:///C:/CG_PROJECT/CIPHEREX/src/ui/batch-workspace.js) where `id: 'batch-download-zip'` was passed at the top level of `createSafeElement` instead of inside `attrs`. Fixed in `batch-workspace.js`, added unit regression check in [batch.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/batch.test.js), and added ZIP content verification (`PK` + `unzipSync`) in [batch.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/batch.spec.js).
  - **Issue 2 (`cipherex.spec.js:224`, all 3 browsers)**: Searching `"Hash"` legitimately matches both `Hash Generator` (`#tool/hash`) and `Batch Processing` (`#tool/batch`, description includes `"hashing"`). Updated [cipherex.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/cipherex.spec.js) to assert both matched cards explicitly.
  - **Issue 3 (`archive.spec.js:76`, WebKit)**: WebKit reports same-origin `blob:http://127.0.0.1:4173/...` download URLs via `page.on('request')`. Updated [archive.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/archive.spec.js) to allow same-origin `blob:` URLs while still rejecting external and cross-origin `blob:` URLs. Confirmed [production-smoke.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/production-smoke.spec.js) already allows same-origin `blob:` URLs and does not contain the outdated search count.
  - **Issue 4 (`batch.spec.js:80`, all 3 browsers, `93/96` rerun)**: The test targeted `#cancel`, whereas the workspace cancel button in [index.html](file:///C:/CG_PROJECT/CIPHEREX/index.html) is `#cancel-op`, and the `1 KiB` test payloads could finish before cancellation. Fixed [batch.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/batch.spec.js) to target `#cancel-op` with `4 × 1 MiB` payloads and verify post-cancellation recovery. Added a deterministic batch cancellation & recovery unit test in [batch.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/batch.test.js) (`82/82` Vitest). No production code changes were required for this fix.
- **Final Targeted Owner Browser Verification**: `3/3` passed in `6.5s` without retries (`32/32` Chromium, `32/32` Firefox, `32/32` WebKit = `96/96` local scenarios verified across runs).
- **Owner Production Playwright Verification (`https://cipherex.pages.dev/`)**: `24/24` passed in `30.2s` (`8/8` Chromium, `8/8` Firefox, `8/8` WebKit).
- **Combined Verified Coverage**: **`202/202`** (`82/82` Vitest + `96/96` local browser + `24/24` production browser).
- **Prepared Production Smoke Tests**: `24` total (`8` Chromium, `8` Firefox, `8` WebKit) in [production-smoke.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/production-smoke.spec.js).
