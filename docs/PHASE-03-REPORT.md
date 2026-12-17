# CIPHEREX Phase 03 — PDF Protection & Unlocking Report

Version: `0.2.0` (Phase 02 milestone; Phase 03 pending owner approval before `v0.3.0`)

## Summary

Phase 03 integrates `@neslinesli93/qpdf-wasm@0.3.1` (upstream QPDF `12.2.0`) inside a dedicated, lazy-loaded Web Worker to power **PDF Protection** and **PDF Unlocking**. Four of twelve tools are now active (`encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`), and eight remain disabled.

## Verification & Bundle Summary

Phase 03 passed owner verification with **108 total passing executions** and **zero failures or skips**:

- **Vitest**: `7` test files, `39` tests passed (`33` Phase 01–02A + `6` Phase 03 QPDF WASM tests).
- **Chromium (Playwright)**: `23` passed.
- **Firefox (Playwright)**: `23` passed.
- **WebKit (Playwright)**: `23` passed.
- **ESLint**: `0` errors, `0` warnings.
- **Prettier**: Passed.
- **npm audit**: `0` vulnerabilities.
- **Initial Main Bundle**: `index-D_QY6_ud.js` (`32.79 kB` / `11.06 kB` gzip) + `index-CXbPBvMC.css` (`13.48 kB` / `3.65 kB` gzip).
- **Lazy-Loaded PDF Worker & WASM**: `pdf.worker-BsXJ7i2l.js` (`8.86 kB`), `qpdf-DihChsbZ.js` (`43.44 kB`), `qpdf-B7vamGNu.wasm` (`1,334.29 kB` / `450.36 kB` gzip).
- **Prepared Playwright Tests**: `69` total (`23` Chromium, `23` Firefox, `23` WebKit) across `cipherex.spec.js`, `crypto-hardening.spec.js`, and `pdf-security.spec.js`.

## Measured PDF Benchmarks (Node v26.15.0, QPDF WASM 12.2.0)

| PDF Input Size            | Protect (`AES-256 R=6` + Verify) | Unlock (Decrypt + Verify) |
| ------------------------- | -------------------------------- | ------------------------- |
| `1 MiB` (`1,048,400 B`)   | `178.8 ms`                       | `83.2 ms`                 |
| `5 MiB` (`5,242,772 B`)   | `224.4 ms`                       | `76.4 ms`                 |
| `10 MiB` (`10,485,237 B`) | `332.7 ms`                       | `73.9 ms`                 |
| `25 MiB` (`26,213,631 B`) | `667.7 ms`                       | `74.9 ms`                 |

## CSP Adjustment

Updated [index.html](file:///C:/CG_PROJECT/CIPHEREX/index.html) CSP to `script-src 'self' 'wasm-unsafe-eval'` and `connect-src 'self'` so same-origin `qpdf.wasm` fetching and WebAssembly compilation succeed without enabling general `'unsafe-eval'` or external network connections.
