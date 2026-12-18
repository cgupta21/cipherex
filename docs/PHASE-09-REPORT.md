# CIPHEREX Phase 09 — Digital Signatures Report

Version: `0.9.0` (`12/12` Tools Active, `0` Unavailable)

## Summary

Phase 09 activates **Digital Signatures** (`#tool/sign`), the twelfth and final CIPHEREX tool:

- **Generate Key Pair**: native Web Crypto ECDSA P-256 key generation; canonical SPKI PEM public key; SHA-256 fingerprint over DER SPKI; PKCS#8 private key encrypted inside a CIPHEREX v1 `.cipherex` container with password confirmation, visibility toggle, fingerprint copy, explicit regenerate confirmation, cancel/reset, and key-loss/decryption/trust warnings. No plaintext private-key export and no automatic private-key copying.
- **Sign File**: signs exact original file bytes locally in a dedicated signing worker using `ECDSA` + `SHA-256` (no manual prehash, no custom crypto); detached `64`-byte IEEE P1363 `.sig` download; `0 B`–`50 MiB` including empty files, arbitrary binary data, and Unicode filenames; sanitized download filenames; cancellation/reset.
- **Verify Signature**: requires original file, detached `.sig`, and independently supplied SPKI PEM public key; displays SHA-256 DER SPKI fingerprint; reports clear `VALID` / `INVALID` distinct from malformed-input/operational errors; downloads a plain-text report with trust, identity, timestamp, metadata, encryption, and non-X.509/CMS/PAdES/OpenPGP/certificate limitations. Reports never contain private keys or passwords.
- **Boundary & lifecycle**: all four signing operations (`sign-keygen`, `sign-inspect-public-key`, `sign-sign`, `sign-verify`) route to `src/workers/sign.worker.js` through the existing worker boundary; operation IDs, stale response rejection, render/mode/inspection tokens, immediate `worker.terminate()` cancellation, navigation cleanup, blob URL revocation, and `90,000 ms` timeouts are preserved. Ordinary signing never loads PDF.js, PDF-lib, or QPDF.
- **All 12 tools active**: `encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`, `metadata`, `hash`, `integrity`, `password`, `archive`, `batch`, `redact`, `sign`. `0` unavailable.

## Dependencies & Environment

- **New dependencies in Phase 09**: **none** (zero new runtime or development dependencies; native Web Crypto only).
- **Runtime dependencies (unchanged)**: `@wasm-zoo/qpdf@0.1.2`, `fflate@0.8.4`, `pdf-lib@1.17.1`, `pdfjs-dist@6.5.438`.
- **Installed development tooling**: `@eslint/js@9.39.5`, `@playwright/test@1.66.0`, `eslint@9.39.5`, `globals@16.5.0`, `jsdom@26.1.0`, `prettier@3.10.3`, `vite@6.4.6`, `vitest@5.1.2`.
- **Environment**: Node.js `v26.15.0`, npm `11.21.3`, Windows host.
- `npm audit`: `0` vulnerabilities.

## Interoperability Results

- **Node.js → browser**: independent `node:crypto` ECDSA P-256/SHA-256 signatures created with `dsaEncoding: 'ieee-p1363'` verify successfully in the CIPHEREX engine and in the signed browser workflow across Chromium, Firefox, and WebKit.
- **Browser → Node.js**: signatures generated in the browser/engine (64 bytes, raw IEEE P1363) verify with `node:crypto` using `dsaEncoding: 'ieee-p1363'`; key generation output is independently decrypted in Node using `pbkdf2Sync` + `aes-256-gcm` over the CIPHEREX v1 container and checked as valid ECDSA P-256 PKCS#8.
- **Known vector**: SPKI PEM `MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7J12evpcXkIZwGyHeZ+pJXF7JSkG3ZoxOcpsF1icTzMB20aCtQSRX6SZJsiTqYYalbNpObyzhnJ729NIf+XmuQ==` produces SHA-256 DER SPKI fingerprint `593e7e7a14c9ae1ef9f5758d4e2b1d40b4a1a98082115d9286288e9d59400261`, matching Node.js `crypto.createHash('sha256')` over the decoded SPKI DER bytes.
- **KDF/container compatibility**: the encrypted private key container is standard CIPHEREX v1 (`PBKDF2-HMAC-SHA-256`, `600,000` iterations, `AES-256-GCM` with header AAD, encrypted inner metadata), independently decryptable with Node.js primitives and rejected on wrong password/tamper by both the engine and Node checks.
- **Encoding**: detached `.sig` is raw `r || s` (32 + 32 bytes), not ASN.1 DER; `.sig` length is exactly `64` bytes and scalar range `[1, n-1]` is validated before verification.

## Verification Results

### Unit & Integration (Vitest)

- **`18` test files, `109/109` tests passed** in `4.31s`.
- New Phase 09 coverage:
  - `tests/unit/signature.test.js` (`12` tests): known Node vector and fingerprint; strict PEM/DER validation; unsupported RSA/P-384/Ed25519/off-curve/wrong-usage keys; strict PKCS#8 validation; encrypted-container wrong password/tamper/oversized/non-PKCS#8 rejection; non-extractable key usages; empty/binary/Unicode file signing; malformed/wrong-length/out-of-range signatures; `50 MiB` boundary and `50 MiB + 1` rejection; report formatting/no secrets; bidirectional Node.js `ieee-p1363` interoperability and independent Node container decryption.
  - `tests/unit/signature-workspace.test.js` (`5` tests): `.sig` filename sanitization; keygen UI password confirmation visibility/regenerate/reset; sign validation/empty/oversize/wrong password/sanitized `.sig`; verify stale-inspection response rejection, `VALID`/`INVALID`/malformed distinction and report contents; cancellation/navigation cleanup.
  - `tests/unit/worker.test.js`: signing worker routing/validation/cancel/stale-response coverage extended alongside existing workers.
  - `tests/unit/app.test.js`, `tests/unit/registry.test.js`, `tests/unit/security.test.js`: updated for 12 active tools and `0` unavailable.
- All pre-existing Phase 01–08 unit assertions remain passing (no weakened checks).

### Local Browser (Playwright)

- **`117/117` passed in `1.1m`** across Chromium, Firefox, and WebKit (`39/39` each; `0` failures/skips/retries).
- New dedicated suite `tests/e2e/digital-signatures.spec.js` (`4` tests × 3 browsers = `12` scenarios):
  1. Key generation, fingerprint, encrypted PKCS#8 container independently checked with Node.js, password visibility toggle, regenerate confirmation/cancel/reset, worker termination.
  2. Detached signing of exact binary bytes with Unicode filename and Node.js verification of browser signature; Node-generated signature verified in browser; `VALID`/`INVALID` (tampered file/signature/wrong key); verification report download content and limitations.
  3. Empty-file signing/verification; wrong password/tampered/garbage/oversized key containers; malformed/wrong-length/out-of-range/oversized signatures as operational errors; malformed/unsupported/oversized public keys; zero external/WASM/PDF requests; dedicated `sign.worker` usage.
  4. Exact `50 MiB` sign + verify boundary and `50 MiB + 1` rejection (disk-backed test files); cancellation; navigation during key generation cleanup; zero external requests.
- Existing suites updated to 12 active tools across all browsers while preserving Phase 08 acceptance behavior.

### Benchmarks (Actual Measured Results)

Environment: Node.js `v26.15.0` and Playwright browsers on the same Windows host. Values are medians of `3` runs (`5` runs for raw Node key generation) at `1 MiB`, `10 MiB`, and `50 MiB` random-access binary buffers (`0x5A` filled with distinct first/last bytes).

**Node.js (`node:crypto.webcrypto` + CIPHEREX signature engine):**

| Operation                                                    | 1 MiB   | 10 MiB  | 50 MiB   |
| ------------------------------------------------------------ | ------- | ------- | -------- |
| Raw Web Crypto ECDSA P-256/SHA-256 sign (ms)                 | `0.92`  | `7.70`  | `34.46`  |
| Raw Web Crypto ECDSA P-256/SHA-256 verify (ms)               | `0.92`  | `8.25`  | `34.64`  |
| Engine sign incl. CIPHEREX container unlock/import (ms)      | `79.13` | `84.15` | `106.20` |
| Engine verify incl. SPKI parse/import (ms)                   | `1.22`  | `8.80`  | `39.93`  |
| Raw ECDSA keygen + SPKI/PKCS#8 export (median ms)            | `0.47`  | —       | —        |
| Full keygen incl. SPKI/PKCS#8 export + PBKDF2 container (ms) | `73.91` | —       | —        |

**Browser workspace end-to-end (Playwright UI click → result link visible, including worker startup, file read/transfer, `600,000`-iteration PBKDF2 key unlock or container encryption, native Web Crypto, DOM rendering, and Playwright polling):**

| Browser  | Keygen (ms) | Sign 1 MiB | Sign 10 MiB | Sign 50 MiB | Verify 1 MiB | Verify 10 MiB | Verify 50 MiB |
| -------- | ----------- | ---------- | ----------- | ----------- | ------------ | ------------- | ------------- |
| Chromium | `229.01`    | `234.25`   | `234.92`    | `232.95`    | `66.30`      | `83.87`       | `134.19`      |
| Firefox  | `335.50`    | `61.19`    | `116.93`    | `230.27`    | `54.87`      | `79.38`       | `170.88`      |
| WebKit   | `863.94`    | `860.46`   | `858.69`    | `849.59`    | `76.69`      | `123.58`      | `295.18`      |

Notes: Browser signing measurements include the fixed cost of unlocking the encrypted private key container (PBKDF2 `600,000` iterations), which is why Chromium signing is approximately flat (~233 ms UI/worker overhead) and WebKit is dominated by container unlock (~850 ms). Node.js raw Web Crypto numbers isolate native signing/verification throughput; Node engine sign/verify include container unlock / public-key import overhead. Browser numbers are not direct comparisons to Node raw crypto primitives. Temporary benchmark scripts were removed after measurement.

### Bundle Size Changes (`v0.8.0` → `v0.9.0`)

Fresh production builds of baseline commit `071b419` (`v0.8.0`) and current `v0.9.0` (excluding `dist/pdfjs` assets unchanged):

- **Total `dist/`**: `209` files / `7,951,703` bytes → `210` files / `7,996,630` bytes (**+1 file, +44,927 bytes, +0.56%** including `_headers`).
- **Excluding `_headers`**: `208` files / `7,951,210` bytes → `209` files / `7,996,143` bytes (**+1 file, +44,933 bytes**).
- **Main JS**: `index-uMohQ06x.js` `131,517` B (`44.01 kB` gzip in Vite output) → `index-CoV2jOBT.js` `154,551` B (`50.22 kB` gzip; `+23,034` B raw, `~+6.2 kB` gzip).
- **Main CSS**: `index-CRjF2Nj9.css` `16,801` B (`4.31 kB` gzip) → `index-DXn2sBkO.css` `17,826` B (`4.50 kB` gzip; `+1,025` B raw).
- **New worker**: `assets/sign.worker-BeWt6P0u.js` `21,058` B (`6,434` B gzip).
- **`index.html`**: `8,109` B → `7,930` B (`-179` B); **`_headers`**: `493` B → `487` B (`-6` B).
- No PDF.js runtime assets or WASM files changed; no new dependencies were added.

### Tooling Checks

- `npm run format:check`: passed (all matched files use Prettier code style).
- `npm run lint`: passed (`0` errors/warnings).
- `npm test`: passed (`18` files / `109` tests, `4.31s`).
- Dedicated browser suite: `12/12` passed (Chromium `4/4`, Firefox `4/4`, WebKit `4/4`) across the targeted run and full local run.
- Full local Playwright: `117/117` passed in `1.1m`.
- `npm run build`: passed (`vite build`, `221` modules, `3.08s`).
- `npm audit`: `0` vulnerabilities.
- `git diff --check`: passed (only CRLF working-copy notices from Git on Windows).
- Deployment verification: `209/209` live asset SHA-256 matches, `5/5` `application/wasm` MIME, live CSP/security headers, production Playwright `30/30` (`48.5s`).

## Failures Found & Corrected

No production security validation was weakened. Issues found and corrected during Phase 09:

1. **Password field selectors in browser tests**: signing password inputs are generated by the shared password field helper with DOM ids `#field-sign-keygen-password`, `#field-sign-keygen-confirm-password`, and `#field-sign-sign-password` (not `#sign-*`). Test selectors were corrected to the actual ids; production markup matches accessible `<label for>` associations.
2. **Non-canonical base64 unit fixture**: an initial test mutation (`mvQ==`) was actually valid canonical base64 for the mutated DER, so it did not exercise non-canonical rejection. The mutation was replaced with an invalid character mutation (`uR==`) that reliably triggers strict base64 rejection; strict parser behavior was not relaxed.
3. **Report file-size assertion**: the browser verification-report assertion was aligned with the `19`-byte original test fixture (`File Size: 19 bytes`); empty `0`-byte signing/verification remains separately asserted with `VALID` output.
4. **Public-key limit label**: UI reports the `16 KiB` limit as `16.0 KiB` via `formatByteSize`; test text updated to exact displayed label.
5. **INVALID result styling**: cryptographic `INVALID` uses the existing `work-result work-result-error` styling class (consistent with integrity `MISMATCH`) while retaining `data-verdict="invalid"` and distinct from operational errors (heading `Operation failed`, no `data-verdict`); test expectation updated.
6. **Playwright `50 MiB` buffer limit**: `setInputFiles` rejects in-memory buffers larger than `50 MiB`; boundary E2E tests now use disk-backed temporary files for exact `50 MiB` and `50 MiB + 1` cases, retaining exact boundary assertions.
7. **ESLint `no-control-regex`**: the filename sanitization test assertion was rewritten to inspect code points explicitly instead of using a control-character regex, preserving all forbidden-character checks without lint suppression.
8. **Benchmark harness only**: temporary benchmark script initially used a wrong selector and mismatched download filename; fixed in the temporary script, results captured, and the script removed. No production code issue.

## Modified / Added Files

- **New source**: `src/signature/signature-constants.js`, `src/signature/signature-engine.js`, `src/signature/signature-report.js`, `src/ui/signature-workspace.js`, `src/workers/sign.worker.js`.
- **Updated source**: `src/core/registry.js` (`sign` active, `SIGNING_FILE_LIMITS`), `src/security/worker-boundary.js` (4 signing ops routing/validation), `src/ui/workspace.js` (signing lifecycle/render/download/cancel/stale guards), `src/styles/main.css` (signing styles).
- **UI/versions**: `index.html` (`v0.9.0`, Phase 09, 12 active tools), `package.json`, `package-lock.json`.
- **New tests**: `tests/unit/signature.test.js`, `tests/unit/signature-workspace.test.js`, `tests/e2e/digital-signatures.spec.js`.
- **Updated tests**: `tests/unit/app.test.js`, `tests/unit/registry.test.js`, `tests/unit/security.test.js`, `tests/unit/worker.test.js`, `tests/e2e/cipherex.spec.js`, `tests/e2e/production-smoke.spec.js`.
- **Docs**: `README.md`, `docs/ARCHITECTURE.md`, `docs/DEVELOPMENT-ROADMAP.md`, `docs/SECURITY-THREAT-MODEL.md`, `docs/PHASE-08-REPORT.md` (post-Phase-08 note preserving historical records), new `docs/DIGITAL-SIGNATURE-DESIGN.md`, new `docs/PHASE-09-REPORT.md`.

## Deployment & Production Verification

- **Release commit**: `fb682f5e8fb08da9bc07e27f87d7832e1e301c89` (`feat: release CIPHEREX v0.9.0 with digital signatures`) pushed to `origin/main`; local `HEAD` and `origin/main` matched exactly (`fb682f5e8fb08da9bc07e27f87d7832e1e301c89`). No release tag was created.
- **Live deployment**: `https://cipherex.pages.dev/` serves `CIPHEREX v0.9.0 · 12 security tools active` and references `assets/index-CoV2jOBT.js` + `assets/index-DXn2sBkO.css`, matching the local production build.
- **Asset integrity**: all **`209/209`** deployed files (excluding `_headers`; `7,996,143` bytes locally) matched local `dist/` SHA-256 digests byte-for-byte (`0` mismatches, `0` fetch failures), including the new `assets/sign.worker-BeWt6P0u.js` worker.
- **WASM MIME**: all `5/5` deployed `.wasm` assets (`assets/qpdf-core-B7LJa5Rp.wasm`, `pdfjs/wasm/{jbig2,openjpeg,qcms_bg,quickjs-eval}.wasm`) returned `200` with `Content-Type: application/wasm` (unchanged from Phase 08).
- **Security headers**: production responses include strict CSP (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; worker-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`), `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and restrictive `Permissions-Policy` (`accelerometer=(), browsing-topics=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`).
- **Production Playwright smoke**: **`30/30` passed in `48.5s`** on `https://cipherex.pages.dev/` via `npx playwright test --config=playwright.prod.config.js --reporter=list` (`10/10` Chromium, `10/10` Firefox, `10/10` WebKit; `0` failures/retries). The new production signing smoke test generates a key pair, signs a file, verifies `VALID`/`INVALID`, and confirms zero external requests across all three browsers; all Phase 08 production redaction/PDF/metadata/encryption/archive/hash/password checks remain passing.
- **Combined verified coverage**: **`256/256`** (`109` Vitest + `117` local Playwright + `30` production Playwright). Historical Phase 08 acceptance records (`91/91` unit, `105/105` local, `27/27` production, `223/223` combined, `208/208` deployed matches) remain preserved in [PHASE-08-REPORT.md](PHASE-08-REPORT.md).

## Known Limitations

- **Trust/identity**: `VALID` proves the signature matches the exact file bytes and selected public key (possession of private key + integrity), not signer identity, ownership, signing time, certificate status, or legal validity. Public keys must be trusted via an independently confirmed SHA-256 fingerprint.
- **Unauthenticated metadata**: filenames, timestamps, and external metadata are not signed/authenticated unless included in the signed file bytes.
- **No encryption**: detached signatures do not encrypt or modify the original file.
- **Format scope**: detached IEEE P1363 ECDSA P-256/SHA-256 `.sig` only; not X.509, CMS, PAdES, OpenPGP, or certificate signatures. No timestamp authority/revocation/certificate chain support.
- **Key/password recovery**: lost private keys or passwords cannot be recovered. Decrypting the `.cipherex` private-key container with the general File Decryption tool exposes the raw PKCS#8 private key. Offline password guessing against the container is possible; use strong unique passphrases.
- **Memory lifetime**: JavaScript/Web Crypto cannot guarantee physical RAM erasure; `clearBuffer()` zeroing is best-effort only.
- **Input size**: original signing/verification files limited to `50 MiB`; Web Crypto and worker messaging require full buffers in memory.
- **Browser differences**: ECDSA P-256/SHA-256 Web Crypto is native, but performance (notably PBKDF2 key-container unlock on WebKit) varies by browser and host.
- **Audit status**: no independent third-party cryptographic audit has been performed.

## Remaining Roadmap

- Phase 01–09 delivered; all `12` CIPHEREX tools are active (`0` unavailable).
- No Phase 10 work was started. No release tags were created.
