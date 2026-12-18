# CIPHEREX Phase 11 Report — Security Audit and Hardening

Version: `v0.11.0`  
Baseline: `v0.10.0` (commit `43f276a`)  
Previous version: `v0.10.0`  
Production: https://cipherex.pages.dev/  
Repository: https://github.com/cgupta21/cipherex

## Summary

Phase 11 performed a comprehensive AI-assisted internal security audit of
CIPHEREX and implemented remediation for every confirmed finding, with
regression tests and updated security documentation. No Critical or High
findings were confirmed. Ten defects were confirmed and fixed (4 Medium, 6
Low), plus two informational documentation/release-hygiene issues. The Low
availability defect CX-SEC-11-12 was discovered during production deployment
verification (Cloudflare redirects `/index.html` to `/`) and fixed before
final release verification.

Full details:

- [`docs/SECURITY-AUDIT-REPORT.md`](SECURITY-AUDIT-REPORT.md)
- [`docs/SECURITY-FINDINGS.md`](SECURITY-FINDINGS.md)
- [`SECURITY.md`](../SECURITY.md)

## Security Changes

- **Service worker fail-closed integrity** (`public/sw.js`): runtime asset hash
  verification uses shared `sha256Hex()`; any Web Crypto/hash error or digest
  mismatch returns `504 Offline` instead of accepting the asset. Removed the
  fail-open inner `try/catch`.
- **Security header preservation** (`public/offline-core.js`, `public/sw.js`):
  added `SECURITY_HEADER_ALLOWLIST` and `buildAssetHeaders()`; cached and
  reconstructed asset responses preserve CSP, `X-Content-Type-Options`,
  `Referrer-Policy`, `X-Frame-Options`, and `Permissions-Policy` from the
  validated network response while dropping unlisted headers.
- **Binary MIME policy** (`public/offline-core.js`): removed non-binary
  `application/manifest+json` from the empty-Content-Type allowlist; documented
  that empty-MIME tolerance applies only to explicitly allowlisted binary types
  after manifest identity, exact size, and SHA-256 verification.
- **Per-client active-operation tracking** (`public/sw.js`,
  `src/ui/offline-ui.js`): replaced the shared boolean with a client-keyed
  `Set`; UI broadcasts `SET_ACTIVE` to active, waiting, and controller workers.
- **Update handoff** (`src/ui/offline-ui.js`, `public/sw.js`): exported
  `selectWorkerForMessage()` routes `APPLY_UPDATE` to `registration.waiting`
  first; worker replies `UPDATE_ACCEPTED` / `UPDATE_BLOCKED` /
  `CACHE_CLEAR_BLOCKED`; UI resets `pendingReload` on blocked/failed replies.
- **Multi-tab-safe update activation** (`public/sw.js`): install defers state
  promotion to activation; activation records the immediate previous build's
  caches in `retainedCaches`, retains them for open tabs, prunes older
  non-retained CIPHEREX caches, claims clients, and promotes state.
  `matchRetainedAsset()` serves previous-build non-navigation assets;
  `refreshCachedUrls()` includes retained caches with a buildId guard.
- **Redirect-safe offline shell bootstrap** (`public/offline-core.js`,
  `public/sw.js`): added `assetFetchUrl()` so the canonical `index.html` entry
  is fetched from the same-origin scope root (`./`) while cached under
  `index.html`; this avoids Cloudflare Pages' `/index.html` → `/` `308`
  redirect. Redirect, opaque, MIME, size, SHA-256, and header verification are
  unchanged. Production smoke now requires `navigator.serviceWorker.ready` and
  the expected fresh-visitor offline status.
- **ZIP hardening** (`src/archive/zip-engine.js`): null-prototype entry map so
  `__proto__` entries round-trip safely; Unicode NFC normalization for
  duplicate/case-collision checks in create and inspect paths.
- **PDF owner password** (`src/pdf/qpdf-engine.js`): `generateSecureOwnerPassword()`
  now produces the documented 32-character URL-safe password from 32 CSPRNG
  bytes (unbiased modulo over a 64-character alphabet).
- **Redaction PDF metadata** (`src/redaction/redaction-engine.js`): added
  `clearPdfDocumentMetadata()` to remove pdf-lib default `/Info` fields
  (`Producer`, `CreationDate`, `ModDate`, etc.) and trailer `/Info` before
  saving reconstructed image-only PDFs.
- **Version and docs**: bumped version to `0.11.0` in `package.json`,
  `package-lock.json` (also corrected stale root version), `index.html`, and
  build-generated offline manifest; added `SECURITY.md` and Phase 11 reports;
  updated README, threat model, architecture, offline architecture, roadmap,
  performance baseline, and design docs; fixed pre-existing formatting drift.

No encrypted-file format, cryptographic algorithm/KDF parameter, CSP
allowance, input validation, archive/PDF limit, or test assertion was weakened
or removed. No dependency versions changed.

## Findings Summary

| Severity      | Count | Status |
| ------------- | ----- | ------ |
| Critical      | 0     | —      |
| High          | 0     | —      |
| Medium        | 4     | Fixed  |
| Low           | 6     | Fixed  |
| Informational | 2     | Fixed  |

See `docs/SECURITY-FINDINGS.md` for full IDs, root causes, attack conditions,
impact, reproduction, remediation, and regression-test references.

## Test and Verification Results (Local)

- Unit/integration tests: **142/142 passing** (Vitest, 20 files; baseline 127
  - 15 new regression tests).
- Local Playwright (Chromium, Firefox, WebKit): **129/129 passing** (43 per
  browser), 0 failures/retries.
- Production smoke: **36/36** (12 tests x 3 browsers) - verified against the
  deployed v0.11.0 release (see deployment section below).
- Combined coverage: **307/307** (142 unit + 129 local browser + 36 production
  smoke).
- ESLint: clean.
- Prettier `format:check`: clean.
- Vite production build: succeeds.
- Full `npm audit` (not only `--omit=dev`): **0 vulnerabilities** across 229
  dependencies.
- `git diff --check`: clean.
- Additional production verification: live version/buildId, uncached asset
  SHA-256/size/MIME integrity, production security headers, and real offline
  production functionality (enable full offline, go offline, reload, verify
  application shell/tool grid) — results recorded below.

## Build and Performance Measurements

- Local buildId: `713cf97b168bbb93` (deployed buildId recorded below).
- Offline manifest: **216 assets / 8,035,051 bytes (~7.66 MiB)**, shell 7
  assets, version `0.11.0`.
- Main JS: **165,346 B raw / 53.48 kB gzip** (`index-DOknBItk.js`), +448 B raw
  vs v0.10.0.
- Main CSS: **20,371 B raw / 4.99 kB gzip** (`index-C2PGWTqQ.css`), unchanged.
- Startup requests: 3 (index.html, JS, CSS).
- Local Chromium run: DOMContentLoaded 100 ms, load 102 ms, FCP 132 ms, LCP
  132 ms, initial transfer ~59.1 kB.
- Heavy modules remain lazy-loaded; no new runtime dependencies.

## Dependency Changes

- None. Runtime dependencies remain exact-pinned `@wasm-zoo/qpdf@0.1.2`,
  `fflate@0.8.4`, `pdf-lib@1.17.1`, `pdfjs-dist@6.5.438`.
- Dev dependencies unchanged.
- Lockfile root version corrected from `0.9.0` to `0.11.0`; no resolved
  versions or integrity hashes changed.

## Commit SHA and Deployment Status

- Initial Phase 11 audit/hardening commit on `main`:
  `a789df218a8a8a3b4a3a45f1325112ea994f9444`
  (`security: complete CIPHEREX Phase 11 audit and hardening`).
- Follow-up production offline fix and report update commit on `main`:
  `318d481294194231fd65b6caf709c1cdaa4e9db8`
  (`security: complete CIPHEREX Phase 11 audit and hardening`), fixing
  CX-SEC-11-12 and strengthening the production smoke test.
- This report was finalized in a follow-up documentation commit on `main`;
  local and remote `main` were verified in parity after each push.
- Deployment: **Succeeded**. Cloudflare Pages deployed the follow-up commit and
  https://cipherex.pages.dev/ serves `v0.11.0`, buildId
  `713cf97b168bbb93`, 216 assets / 8,035,051 bytes (~7.66 MiB), 7 shell assets,
  and footer `Phase 11 - Security Audit & Hardening` / `CIPHEREX v0.11.0 - 12
security tools active`. (The initial deployment of `a789df2` served buildId
  `329ec91329079d8e` and exposed CX-SEC-11-12; it was superseded by the fix
  deployment.)
- Production security headers verified live on `/`: `Content-Security-Policy`
  (matching `public/_headers`), `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and the configured
  `Permissions-Policy`.
- Uncached asset integrity: **216/216** deployed manifest assets matched
  expected byte size, SHA-256, and MIME type (0 failures), using no-cache
  requests; deployed `sw.js` and `offline-core.js` matched local `dist/`
  byte-for-byte.
- Production Playwright smoke suite: **36/36 passing** (12 tests x Chromium,
  Firefox, WebKit; 55.1 s), including the strengthened service-worker readiness
  assertion in the offline-readiness test.
- Real offline production check (single Chromium session, non-intrusive):
  enabled full offline mode, verified `cipherex-shell-713cf97b168bbb93` (7
  entries) and `cipherex-full-713cf97b168bbb93` (216 entries), confirmed a
  cached asset retained all five allowlisted security headers, switched the
  browser context offline, reloaded successfully with 12 tool cards and status
  `Offline - full offline ready`, generated a 24-character password offline,
  and observed zero external requests.
- Combined final verification: **307/307** (142 Vitest + 129 local Playwright
  - 36 production smoke), plus real offline production verification.

## Known Limitations and Residual Risks

- See `docs/SECURITY-AUDIT-REPORT.md` for residual risks and areas recommended
  for independent human/third-party review.
- This was an AI-assisted internal audit, not an independent third-party
  certification or penetration test; CIPHEREX is not claimed to be
  vulnerability-free.
- Existing limitations remain: offline password guessing, no password recovery,
  best-effort memory zeroization, metadata removal vs permanent redaction
  distinctions, signature trust limitations, browser storage eviction, and
  service-worker secure-context requirement.
