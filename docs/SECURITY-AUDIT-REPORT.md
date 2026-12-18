# CIPHEREX Phase 11 Security Audit Report

Version: `0.11.0`  
Audit date: 2026-12-19  
Audit type: **AI-assisted internal security audit** (source, configuration,
dependency, and isolated local adversarial testing)  
Auditor: internal maintainer session with AI assistance  
Baseline: `v0.10.0`, commit `43f276a`  
Production: https://cipherex.pages.dev/  
Repository: https://github.com/cgupta21/cipherex

> This report is an internal, AI-assisted engineering assessment. It is not an
> independent third-party security audit, certification, or penetration test.
> CIPHEREX makes no claim of being vulnerability-free. See
> [Residual Risks](#residual-risks) and
> [Areas Recommended for Independent Review](#areas-recommended-for-independent-review).

## Executive Summary

Phase 11 audited the complete CIPHEREX `v0.10.0` baseline across cryptographic
containers, ECDSA signatures, permanent redaction, PDF/WASM processing,
ZIP/archive/batch handling, password/hash engines, service-worker/offline
security, frontend XSS/DOM handling, privacy/storage boundaries, dependency
supply chain, and production headers/assets.

The audit confirmed **10 defects** (4 Medium, 6 Low) and **2 informational
hygiene/documentation issues**; no Critical or High findings were confirmed.
All 10 defects were remediated with regression tests, and the informational
issues were corrected. One Low availability defect (CX-SEC-11-12) was found
during production deployment verification and fixed before final release
verification. False positives and accepted design decisions are documented in
`docs/SECURITY-FINDINGS.md`.

Key remediations:

1. Service-worker asset hash verification now fails closed on any Web Crypto
   or hash error.
2. Cached/reconstructed responses preserve the allowlisted production security
   headers (CSP, `X-Content-Type-Options`, `Referrer-Policy`,
   `X-Frame-Options`, `Permissions-Policy`).
3. Reconstructed redaction PDFs now have all pdf-lib default `/Info` metadata
   cleared.
4. Offline update/cache-mutation gating is per browser tab rather than a shared
   boolean.
5. `APPLY_UPDATE` is routed to the waiting service worker with explicit
   acknowledgement and blocked-state handling.
6. Update activation retains the immediate previous build's caches for open
   tabs and prunes older non-retained caches.
7. Empty-MIME tolerance is restricted to explicitly allowlisted binary types.
8. ZIP entry maps use a null prototype and duplicate/collision checks normalize
   Unicode NFC.
9. Generated PDF owner passwords are now the documented 32 characters.
10. Offline shell installation maps the canonical `index.html` entry to a
    same-origin scope-root fetch when a host redirects `/index.html` to `/`,
    while still rejecting redirected, wrong-MIME, wrong-size, or wrong-hash
    responses.
11. Security documentation, lockfile version metadata, and formatting were
    corrected without weakening CSP, cryptography, validation, or tests.

No encrypted-file format change, cryptographic primitive change, KDF parameter
change, dependency version change, CSP broadening, validation removal, or test
disablement occurred.

## Scope and Methodology

### Audited Components

| Area                            | Files / artifacts reviewed                                                                               | Result                                                      |
| ------------------------------- | -------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| `.cipherex` v1 container crypto | `src/crypto/cipherex-v1.js`, `src/workers/crypto.worker.js`, `tests/unit/crypto*.test.js`                | No new defect; format/crypto unchanged                      |
| ECDSA P-256 signatures          | `src/signature/*.js`, `src/workers/sign.worker.js`, `src/ui/signature-workspace.js`, signature tests     | No new defect found                                         |
| Permanent redaction             | `src/redaction/*.js`, `src/ui/redaction-workspace.js`, redaction tests                                   | CX-SEC-11-03 fixed                                          |
| PDF / QPDF WASM                 | `src/pdf/qpdf-engine.js`, `src/workers/pdf.worker.js`, `src/metadata/pdf-metadata.js`, PDF tests         | CX-SEC-11-09 fixed; no other defect                         |
| ZIP / archives / batch          | `src/archive/zip-engine.js`, `src/workers/archive.worker.js`, `src/batch/batch-engine.js`, archive tests | CX-SEC-11-08 fixed                                          |
| Password and hash engines       | `src/password/password-engine.js`, `src/hash/hash-engine.js`, `src/workers/hash.worker.js`, tests        | No defect found                                             |
| Service worker / offline cache  | `public/sw.js`, `public/offline-core.js`, `src/ui/offline-ui.js`, offline/update tests, offline E2E      | CX-SEC-11-01/02/04/05/06/07/12 fixed                        |
| Frontend XSS / DOM              | `src/ui/*.js`, `src/core/*.js`, `index.html`, CSP meta/header, DOM sink scan                             | No XSS sink or injection defect found                       |
| Privacy and browser storage     | `theme.js`, `state.js`, `guards.js`, offline UI, production storage smoke tests                          | Only `cipherex-theme` persisted; no sensitive storage found |
| Dependencies / supply chain     | `package.json`, `package-lock.json`, full `npm audit`, registry/integrity review                         | 0 vulnerabilities; no dependency changes                    |
| Production headers/assets       | `public/_headers`, `vite.config.js`, `dist/offline-manifest.json`, live deployment checks                | Headers/asset integrity verified; CX-SEC-11-12 fixed        |
| Documentation / release hygiene | `README.md`, `docs/*.md`, `package-lock.json`, Prettier/ESLint                                           | CX-SEC-11-10/11 fixed                                       |

### Method

- Read existing architecture, threat model, cryptographic/format/offline
  designs, and Phase 01-10 reports to reuse prior evidence and avoid repeating
  completed investigations.
- Performed source-level review of all security-relevant modules and UI
  handlers, including DOM sink searches (`innerHTML`, `eval`, `new Function`,
  `document.write`, storage APIs, `postMessage`).
- Inspected build-generated offline manifest MIME distribution, production
  header policy, service-worker cache/update logic, and Vite build plugins.
- Created synthetic unit fixtures and isolated local adversarial tests
  (service-worker cache mocks, malformed ZIP names, hash mismatch/Web Crypto
  failure, PDF metadata byte checks, header preservation).
- Ran formatting, ESLint, full Vitest unit/integration suite, full local
  Playwright suite across Chromium/Firefox/WebKit, production build, full
  `npm audit` (not only `--omit=dev`), `git diff --check`, and production
  smoke/header/asset/offline verification.
- Deployment verification exercised real service-worker registration, full
  offline preparation, and offline reload on production in one Chromium
  session; this uncovered CX-SEC-11-12 (host `/index.html` redirect), which was
  fixed and re-verified.
- Did not attack the shared production site with intrusive or resource-heavy
  testing; adversarial cases were exercised locally with synthetic fixtures.

## Findings by Severity

| Severity      | Count  | IDs                                                                                |
| ------------- | ------ | ---------------------------------------------------------------------------------- |
| Critical      | 0      | —                                                                                  |
| High          | 0      | —                                                                                  |
| Medium        | 4      | CX-SEC-11-01, CX-SEC-11-02, CX-SEC-11-03, CX-SEC-11-04                             |
| Low           | 6      | CX-SEC-11-05, CX-SEC-11-06, CX-SEC-11-07, CX-SEC-11-08, CX-SEC-11-09, CX-SEC-11-12 |
| Informational | 2      | CX-SEC-11-10, CX-SEC-11-11                                                         |
| **Total**     | **12** |                                                                                    |

Detailed root cause, attack conditions, impact, reproduction, remediation,
regression tests, and status for every finding are in
[`docs/SECURITY-FINDINGS.md`](SECURITY-FINDINGS.md).

### Confirmed Medium Findings

- **CX-SEC-11-01** — Service-worker asset hash verification failed open if
  `crypto.subtle.digest()` threw. Fixed to fail closed (`504 Offline`) via
  shared `sha256Hex()`; mismatch and thrown-crypto tests added.
- **CX-SEC-11-02** — Service-worker-constructed/cached responses dropped
  production security headers. Fixed with an explicit allowlist copied from the
  validated network response.
- **CX-SEC-11-03** — Reconstructed redaction PDFs retained pdf-lib default
  `/Info` (`Producer`, `CreationDate`, `ModDate`). Fixed by clearing `/Info` and
  trailer `/Info` before saving.
- **CX-SEC-11-04** — Single shared active-operation boolean raced across tabs.
  Fixed with per-client `Set` keyed by source client id and UI broadcast to
  active/waiting/controller workers.

### Confirmed Low Findings

- **CX-SEC-11-05** — `APPLY_UPDATE` targeted the active worker instead of the
  waiting worker; added waiting-worker routing, acknowledgement, and blocked
  reply handling.
- **CX-SEC-11-06** — Activation deleted previous-build caches immediately,
  breaking open-tab lazy loads. Fixed by retaining the immediate previous build
  and pruning only older caches, with retained-cache fallback for
  non-navigation requests.
- **CX-SEC-11-07** — Empty-MIME allowlist included non-binary
  `application/manifest+json`. Removed from the binary allowlist.
- **CX-SEC-11-08** — ZIP `__proto__` entry map and missing Unicode NFC
  collision normalization. Fixed with a null-prototype map and NFC
  normalization in create/inspect paths.
- **CX-SEC-11-09** - Generated PDF owner password was 24 characters despite
  documented 32. Fixed to 32 CSPRNG bytes / 32 URL-safe characters.
- **CX-SEC-11-12** - Cloudflare Pages redirects `/index.html` to `/` with
  `308`, causing fail-closed rejection during service-worker shell install and
  disabling offline mode in production (also present in the v0.10.0 baseline).
  Fixed by fetching the scope root for the canonical `index.html` entry while
  caching under `index.html` and preserving redirect/MIME/size/hash checks.
  Production smoke now asserts `navigator.serviceWorker.ready` and fresh
  offline status.

### Informational

- **CX-SEC-11-10** — Security documentation inaccuracies (`connect-src 'none'`
  vs actual same-origin `'self'`; "zero runtime dependencies" wording;
  contradictory Phase 10 README notes). Corrected; CSP kept at `'self'` because
  offline same-origin fetches require it.
- **CX-SEC-11-11** — Stale lockfile root version (`0.9.0`) and pre-existing
  Prettier drift in four docs. Corrected; dependency versions/hashes unchanged.

## False Positives and Dismissed Items

The following were investigated and are not confirmed vulnerabilities:

1. **`connect-src 'self'`**: Required for same-origin offline manifest/asset
   fetches; external origins are blocked and verified by production smoke tests
   (`fetch('https://example.com/')` is blocked; zero external requests during
   normal flows). Tightening to `'none'` would break offline support.
2. **Empty-MIME tolerance for binary assets**: Intentionally retained for an
   explicit binary allowlist, bounded by manifest identity, exact size, and
   SHA-256 verification; non-binary `application/manifest+json` was removed.
3. **DOM XSS**: No `innerHTML`, `outerHTML`, `insertAdjacentHTML`,
   `document.write`, `eval`, or `new Function` usage in application source;
   dynamic content uses `textContent`/DOM APIs and sanitized filenames.
4. **Sensitive storage**: Only the non-sensitive `cipherex-theme` preference
   is persisted in `localStorage`; no IndexedDB/sessionStorage/cookies hold
   user data, and production storage smoke tests confirm this.
5. **Retained-cache fallback**: Limited to non-navigation requests from
   validated same-origin CIPHEREX versioned caches listed in
   `state.retainedCaches`; arbitrary external content cannot enter these
   caches.
6. **ECDSA P-256**: Native Web Crypto with strict SPKI/PKCS#8/curve/scalar
   validation, non-extractable keys, and bidirectional Node.js
   interoperability; no defect found.
7. **`.cipherex` v1**: AES-256-GCM, PBKDF2-HMAC-SHA-256 600,000 iterations,
   16-byte salt, 12-byte IV, AAD-authenticated header, pre-KDF validation;
   independent Node.js fixture passes. No format change made.
8. **QPDF/PDF.js/PDF-lib**: QPDF pinned to patched `@wasm-zoo/qpdf@0.1.2`
   (QPDF 12.4.3) in a lazy worker with output verification; PDF.js
   `isEvalSupported: false`, XFA disabled, self-hosted assets. No new defect
   beyond CX-SEC-11-03.
9. **Password generator**: CSPRNG with rejection sampling and unbiased
   candidate rejection; no modulo bias or persistence defect found.
10. **Dependencies/supply chain**: Full `npm audit` reports 0 vulnerabilities;
    lockfile resolved URLs all point to `registry.npmjs.org` and entries carry
    integrity hashes.
11. **Production headers**: All five configured security headers are present
    on the deployed site (see below).

## Remediation Status

All confirmed Medium and Low findings are **Fixed** with regression tests.
All informational items are **Fixed**. Details and test names are in
`docs/SECURITY-FINDINGS.md`.

Regression tests added/extended in Phase 11:

- `tests/unit/sw-update-handoff.test.js` - expanded from 2 to 11 tests:
  activation retention/pruning, non-pending activation, retained fallback,
  fail-closed crypto error, hash mismatch rejection, header preservation on
  fetch and cache hits, per-client active-operation race, apply
  acknowledgement, waiting-worker message routing, root-document fetch alias,
  and redirected-root rejection.
- `tests/unit/offline-cache.test.js` - 19 tests including security-header
  preservation, `application/manifest+json` empty-MIME rejection, root-document
  fetch alias, and redirected-root rejection.
- `tests/e2e/production-smoke.spec.js` - offline readiness test now requires
  `navigator.serviceWorker.ready` and the expected fresh-visitor status.
- `tests/unit/archive.test.js` — 7 tests including `__proto__` round-trip and
  NFC/NFD duplicate rejection.
- `tests/unit/pdf-security.test.js` — 8 tests including 32-character owner
  password generation.
- `tests/unit/redaction.test.js` — 8 tests including clearing pdf-lib default
  PDF metadata.

## Dependency and Supply-Chain Audit

- Full `npm audit` (including dev dependencies): **0 vulnerabilities** across
  **229 total dependencies** (production 9, dev 209, optional 65 per npm audit
  metadata).
- `package-lock.json` resolved URLs all target `https://registry.npmjs.org/`
  and entries include integrity hashes.
- No dependency versions, resolutions, or integrity hashes changed in Phase 11.
  `package.json` and lockfile root version were bumped to `0.11.0`.
- Runtime libraries remain exact-pinned: `@wasm-zoo/qpdf@0.1.2`,
  `fflate@0.8.4`, `pdf-lib@1.17.1`, `pdfjs-dist@6.5.438`.

## Production Headers and Asset Integrity

Configured in `public/_headers` (copied to `dist/_headers`):

- `Content-Security-Policy`: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; worker-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: no-referrer`
- `X-Frame-Options: DENY`
- `Permissions-Policy`: `accelerometer=(), browsing-topics=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`

Deployment verification results (live URL, buildId, uncached asset integrity,
headers, smoke tests, and offline production check) are recorded in
[`docs/PHASE-11-REPORT.md`](PHASE-11-REPORT.md).

## Performance Measurements

Measured on the local production build with Chromium (Playwright), same
methodology as `docs/PERFORMANCE-BASELINE.md`:

- Main JS: **165,346 bytes raw / 53.48 kB gzip** (`+448 B raw / +0.26 kB gzip`
  vs v0.10.0).
- Main CSS: **20,371 bytes raw / 4.99 kB gzip** (unchanged).
- Startup requests: **3** (index.html, JS, CSS); no new startup requests.
- Local run: DOMContentLoaded **100 ms**, load **102 ms**, FCP **132 ms**,
  LCP **132 ms**, initial resource transfer **~59.1 kB**.
- Offline manifest: **216 assets / 8,035,051 bytes (~7.66 MiB)**, shell **7
  assets**, local buildId `713cf97b168bbb93` (`+2,235 bytes` vs v0.10.0 from
  hardened service worker/offline core, redirect-safe root-document fetch, and
  footer/version updates).
- Heavy modules (PDF.js, QPDF WASM, PDF-lib) remain lazy-loaded; cryptographic
  parameters and limits are unchanged.

## Verification Results (Local)

- `npm test` (Vitest): **142/142 passing** across **20 files**.
- `npm run lint` (ESLint): clean.
- `npm run format:check` (Prettier): clean.
- `npm run build` (Vite): succeeds.
- `npm audit` (full, not `--omit=dev`): **0 vulnerabilities**.
- `git diff --check`: clean.
- Local Playwright (Chromium, Firefox, WebKit): **129/129 passing** (43 per
  browser), 0 failures/retries.
- Combined local + production coverage: **307/307** (142 unit + 129 local
  browser + 36 production smoke).

## Residual Risks

1. **Client-side trust boundary**: A compromised hosting provider, TLS
   interception, malicious browser extension, or compromised device/browser
   can alter or observe client code and data regardless of CSP or service
   worker integrity checks.
2. **Offline password guessing**: Anyone with a `.cipherex` file or encrypted
   key container can attempt offline password guessing; strong unique
   passphrases are required and forgotten passwords cannot be recovered.
3. **JavaScript/WASM memory lifetime**: Best-effort zeroization cannot
   guarantee physical RAM erasure; browser/OS copies may persist.
4. **Metadata limitations**: Metadata removal is not permanent redaction;
   redaction is pixel-destructive for the supported formats but does not
   protect against external copies or screenshots. Redacted PDFs now contain no
   `/Info` metadata, but PDF viewers/print pipelines may add their own metadata
   later.
5. **Signature trust**: `VALID` proves cryptographic consistency between file,
   signature, and supplied public key; it does not establish signer identity,
   timestamp, revocation, or legal non-repudiation.
6. **Offline cache/update transition**: Browser storage may be evicted at any
   time. A tab that crashes while active can conservatively block update apply
   or cache clear until the service worker restarts. Responses cached by an
   older build may lack newly preserved security headers until repopulated.
7. **No independent audit**: This assessment is AI-assisted and internal. It
   does not substitute for independent human review, third-party penetration
   testing, or formal cryptographic review.

## Areas Recommended for Independent Review

- Independent cryptographic review of `.cipherex` v1 and ECDSA signing/format
  handling, including cross-implementation interoperability and key-container
  parsing.
- Human source review of PDF/QPDF/PDF.js/PDF-lib parsing boundaries and
  permanent redaction correctness on adversarial PDFs.
- Human review of ZIP/archive parser edge cases (Unicode, header overlaps,
  decompression bounds) and batch-processing state isolation.
- Browser-specific service-worker update/multi-tab/cache-retention behavior
  across Chromium, Firefox, and WebKit, including real-device offline eviction
  and upgrade scenarios.
- External penetration test focused on cache poisoning, MIME confusion, CSP
  bypass, DOM XSS, and production header behavior.
- Supply-chain provenance and reproducible-build review of the deployed
  Cloudflare Pages artifact and pinned dependencies.
- Accessibility and privacy/UX review of disclosures and sensitive-data
  handling in browser memory and downloads.

## Release Readiness Recommendation

**Ready for release as `v0.11.0`** with the Phase 11 commit and production
deployment verified (see `docs/PHASE-11-REPORT.md` for the live verification
record). All confirmed findings are fixed with regression tests; local
formatting, lint, unit/integration, browser, build, and full dependency audits
pass, and production smoke plus real offline verification pass. No
Critical/High findings remain known. This recommendation is bounded by the
residual risks above and does not constitute a claim of being
vulnerability-free.
