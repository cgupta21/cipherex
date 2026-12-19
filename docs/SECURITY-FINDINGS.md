# CIPHEREX Phase 11 Security Findings

> Maintenance update: independent AI-assisted verification of v1.0.0 identified
> six further findings (three Medium, three Low). All six corrections are
> included in v1.0.1. See [Independent Verification Report](INDEPENDENT-VERIFICATION-REPORT.md)
> and [v1.0.1 Maintenance Report](V1.0.1-MAINTENANCE-REPORT.md). The Phase 11
> findings below remain a historical record.

Version: `0.11.0`  
Audit type: AI-assisted internal source and configuration audit (not an
independent third-party assessment)  
Baseline audited: `v0.10.0` (`43f276a`)  
Status legend: **Fixed** = remediated and covered by regression tests;
**Informational** = documentation/process correction, not an exploitable
vulnerability.

## Summary by Severity

| ID           | Severity      | Title                                                               | Status |
| ------------ | ------------- | ------------------------------------------------------------------- | ------ |
| CX-SEC-11-01 | Medium        | Service worker asset hash verification failed open                  | Fixed  |
| CX-SEC-11-02 | Medium        | Offline/cached asset responses dropped security headers             | Fixed  |
| CX-SEC-11-03 | Medium        | PDF redaction output retained default `/Info` metadata              | Fixed  |
| CX-SEC-11-04 | Medium        | Shared active-operation boolean raced across browser tabs           | Fixed  |
| CX-SEC-11-05 | Low           | Update handoff targeted the active worker instead of waiting worker | Fixed  |
| CX-SEC-11-06 | Low           | Activation deleted previous-build caches still needed by open tabs  | Fixed  |
| CX-SEC-11-07 | Low           | Empty-MIME allowlist included non-binary manifest JSON              | Fixed  |
| CX-SEC-11-08 | Low           | ZIP `__proto__` entry handling and NFC collision checks             | Fixed  |
| CX-SEC-11-09 | Low           | Generated PDF owner password was 24 characters, not documented 32   | Fixed  |
| CX-SEC-11-10 | Informational | Security documentation inaccuracies (`connect-src`, dependencies)   | Fixed  |
| CX-SEC-11-11 | Informational | Stale lockfile root version and pre-existing formatting drift       | Fixed  |
| CX-SEC-11-12 | Low           | Offline shell bootstrap failed on hosts redirecting `/index.html`   | Fixed  |

- Confirmed Critical findings: **0**
- Confirmed High findings: **0**
- Confirmed Medium findings: **4**
- Confirmed Low findings: **6**
- Informational findings: **2**

No encrypted-file format, cryptographic primitive, KDF parameter, CSP
allowance, or test assertion was weakened or removed during remediation.

---

## CX-SEC-11-01 — Service worker asset hash verification failed open

- **Severity**: Medium (CVSS 3.1: 4.2, `AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N`)
- **Location**: `public/sw.js` (`handleFetch` network validation path)
- **Root cause**: SHA-256 verification was wrapped in `try/catch`; if
  `crypto.subtle.digest()` threw (for example Web Crypto unavailable in the
  service worker context), the catch block skipped the hash comparison and
  accepted the response after only MIME and size checks. The response was then
  cached.
- **Attack conditions**: A service worker running in a context where Web Crypto
  fails or is unavailable, combined with a same-origin response that has a
  valid status, MIME type, and exact expected byte length but different
  content (for example a corrupted or mismatched CDN response).
- **Impact**: Violated the documented fail-closed integrity guarantee for
  runtime-fetched offline assets and could persist an unverified asset in
  Cache Storage.
- **Reproduction**: Unit test stubs `crypto.subtle.digest` to reject and
  requests a manifest asset not yet cached. Before the fix, the response was
  served with status 200; after the fix it returns `504` with
  `{"error":"offline"}`.
- **Remediation**: Replaced the ad-hoc digest logic with the shared
  `sha256Hex()` helper and removed the inner fail-open `try/catch`. Any hash
  error or mismatch now propagates to the outer catch, which returns the safe
  `offlineResponse()` (HTTP 504). A hash-mismatch case is also rejected.
- **Regression tests**: `tests/unit/sw-update-handoff.test.js` —
  "fails closed when SHA-256 verification throws in the service worker" and
  "rejects a fetched asset whose SHA-256 does not match the manifest".
- **Status**: Fixed.

## CX-SEC-11-02 — Offline/cached asset responses dropped security headers

- **Severity**: Medium (CVSS 3.1: 4.2, `AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`)
- **Location**: `public/offline-core.js` (`prepareEntries`,
  `buildAssetHeaders`) and `public/sw.js` (`handleFetch`)
- **Root cause**: Responses reconstructed and cached by the service worker were
  given only `Content-Type`, `Content-Length`, and `Cache-Control`. Security
  headers configured in `public/_headers` (CSP, `X-Content-Type-Options`,
  `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`) were discarded,
  so cached/offline asset and navigation responses lacked them.
- **Attack conditions**: A user runs the installed/offline application (or a
  service-worker-controlled navigation) and a response is served from the
  service worker cache. The meta CSP in `index.html` still applied to the
  document, but header-only protections such as `frame-ancestors` /
  `X-Frame-Options`, `nosniff`, and referrer policy were absent on cached
  responses.
- **Impact**: Reduced defense-in-depth for offline-served pages and assets,
  including potential framing of offline navigations and MIME sniffing on
  directly opened cached resources.
- **Reproduction**: Unit test fetches an allowlisted asset whose response
  includes all five production security headers plus an unlisted header; after
  caching, both the network-path response and the subsequent cache hit now
  preserve the five allowlisted headers and drop the unlisted one.
- **Remediation**: Added an explicit `SECURITY_HEADER_ALLOWLIST` mirroring
  `public/_headers` and `buildAssetHeaders()`. Both `prepareEntries()` and the
  service worker network-fetch path copy only allowlisted non-empty header
  values from the validated network response; `Content-Type`,
  `Content-Length`, and `Cache-Control: no-store` remain controlled by the
  manifest entry.
- **Regression tests**: `tests/unit/offline-cache.test.js` — security header
  preservation test; `tests/unit/sw-update-handoff.test.js` — "preserves
  allowlisted security headers on fetched and cached SW responses".
- **Status**: Fixed. Responses cached by an older build remain in retained
  old caches until the old release is superseded; a reloaded current build
  repopulates caches with headers.

## CX-SEC-11-03 — PDF redaction output retained default `/Info` metadata

- **Severity**: Medium (CVSS 3.1: 3.1, `AV:L/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`)
- **Location**: `src/redaction/redaction-engine.js` (`redactPdfToImagePdf`)
- **Root cause**: `pdf-lib`'s `PDFDocument.create()` adds a default `/Info`
  dictionary containing `Producer` and creation/modification timestamps.
  Redaction rebuilt a brand-new image-only PDF but did not clear those
  defaults before saving, so exported redacted PDFs contained metadata despite
  the zero-metadata disclosure and the redaction design's claim of no
  metadata.
- **Attack conditions**: A user redacts a sensitive PDF and shares the exported
  file. A recipient inspects the PDF `/Info` dictionary and learns the
  generating library and processing timestamp.
- **Impact**: Privacy leakage (processing timestamp and tool identifier) in a
  tool whose purpose is permanent removal of sensitive content and metadata;
  contradicted product disclosures.
- **Reproduction**: Node/Vitest creates a `pdf-lib` document, clears metadata
  via `clearPdfDocumentMetadata()`, saves with `useObjectStreams: false`, and
  asserts the raw PDF bytes contain no `Producer`, `CreationDate`, `ModDate`,
  or `/Info` entries.
- **Remediation**: Added `clearPdfDocumentMetadata(pdfDoc, PDFName)` which
  deletes `Producer`, `CreationDate`, `ModDate`, `Creator`, `Title`, `Author`,
  `Subject`, and `Keywords` from `/Info` and clears
  `pdfDoc.context.trailerInfo.Info`. It is invoked immediately after
  `PDFDocument.create()` in `redactPdfToImagePdf()`.
- **Regression tests**: `tests/unit/redaction.test.js` — "clears pdf-lib
  default Producer and timestamps from reconstructed redaction PDFs".
- **Status**: Fixed.

## CX-SEC-11-04 — Shared active-operation boolean raced across browser tabs

- **Severity**: Medium (CVSS 3.1: 4.2, `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:L`)
- **Location**: `public/sw.js` (`SET_ACTIVE`, `applyUpdate`, `handleClear`) and
  `src/ui/offline-ui.js` (`postActiveState`)
- **Root cause**: The service worker tracked whether a security operation was
  active with one boolean. Any tab that finished or reported inactivity set it
  to `false`, even while another tab was still processing. The UI only
  notified the active controller, so a waiting worker could miss state.
- **Attack conditions**: Two tabs are open; tab A starts a long encryption,
  decryption, signing, redaction, or other operation, then tab B completes an
  operation or updates its state. An update apply or cache clear can then
  proceed while tab A is still active.
- **Impact**: Availability and integrity risk of interrupting an active
  operation (service worker cache mutation/activation while another tab relies
  on it), and bypass of the documented operation-aware gate.
- **Reproduction**: Unit test sends `SET_ACTIVE active:true` from `tab-a` and
  `SET_ACTIVE active:false` from `tab-b`, then `APPLY_UPDATE` from `tab-c`.
  The worker must reply `UPDATE_BLOCKED` and must not call `skipWaiting()`.
- **Remediation**: Replaced the boolean with a `Set` of active client IDs keyed
  by `event.source.id`; `hasActiveOperation()` checks whether the set is
  non-empty. The offline UI broadcasts `SET_ACTIVE` to the registration's
  active, waiting, and controller workers.
- **Regression tests**: `tests/unit/sw-update-handoff.test.js` — "keeps
  per-client active-operation state so another tab cannot clear it" and
  "accepts APPLY_UPDATE only when no client has an active operation".
- **Status**: Fixed. A crashed tab that never sends `SET_ACTIVE active:false`
  can still leave its entry until the worker is restarted (same operational
  trade-off as the previous conservative boolean); reloading/reopening the tab
  and reporting inactivity clears it.

## CX-SEC-11-05 — Update handoff targeted the active worker instead of the waiting worker

- **Severity**: Low (CVSS 3.1: 3.1, `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Location**: `src/ui/offline-ui.js` (`selectWorkerForMessage`, `send`,
  `applyUpdate`) and `public/sw.js` (`applyUpdate`)
- **Root cause**: `send()` always selected `registration.active` first. An
  `APPLY_UPDATE` message therefore went to the already-active old worker
  rather than the waiting new worker that needed to call `skipWaiting()`. In
  addition, the worker sent no acknowledgement for an accepted apply, and the
  UI only reset `pendingReload` on rejection, so a blocked/ignored apply could
  leave the UI stuck.
- **Attack conditions**: A new service worker is installed and waiting; the
  user clicks "Apply update" while a tab has an active operation or the old
  worker receives the message.
- **Impact**: Update handoff could fail silently or leave the UI permanently
  in a pending state; users might remain on an older release with known fixes.
- **Reproduction**: Unit tests verify `selectWorkerForMessage()` routes
  `APPLY_UPDATE` to `registration.waiting` first (falling back to active,
  installing, controller) while status messages go to active. The worker test
  verifies `UPDATE_ACCEPTED` and `UPDATE_BLOCKED` replies with `requestId`.
- **Remediation**: Added exported `selectWorkerForMessage(registration,
controller, type)`. `APPLY_UPDATE` is sent to the waiting worker. The worker
  acknowledges accepted applies with `UPDATE_ACCEPTED`; the UI clears
  `pendingReload` on `UPDATE_BLOCKED` or `CACHE_CLEAR_BLOCKED` and on rejected
  sends. Reload still occurs only on activation/controller change.
- **Regression tests**: `tests/unit/sw-update-handoff.test.js` — update
  message routing tests and `UPDATE_ACCEPTED` test.
- **Status**: Fixed.

## CX-SEC-11-06 — Activation deleted previous-build caches still needed by open tabs

- **Severity**: Low (CVSS 3.1: 2.5, `AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:N/A:L`)
- **Location**: `public/sw.js` (`install`, `activate`, `matchRetainedAsset`,
  `refreshCachedUrls`)
- **Root cause**: On activation with `pendingApply`, the new worker immediately
  deleted all versioned caches other than its own. Open tabs from the previous
  build could still request lazy chunks or workers that only existed in the
  previous build's cache, causing failed loads until reload. Install also
  promoted state prematurely, so the previous active worker could see
  new-build state while still serving old content.
- **Attack conditions**: A user has one or more tabs open on build N, a new
  build N+1 is deployed and applied, and an old tab attempts to lazy-load an
  asset not present in N+1 before reloading.
- **Impact**: Availability failure in open tabs and potential mixed-state
  behavior during handoff (not a confidentiality or authentication break).
- **Reproduction**: Unit test activates the new worker with old shell/full
  caches, an older ancient cache, and `pendingApply: true`; it asserts the
  previous-build shell and full caches are retained, the ancient cache is
  pruned, state is promoted to the new build with `retainedCaches`, and a
  request for a previous-build chunk is served from the retained cache.
- **Remediation**: Install now only precaches the new shell and defers state
  promotion to activation. Activation records the immediate previous build's
  versioned caches in `retainedCaches`, deletes only older non-retained
  CIPHEREX versioned caches when applying, claims clients, and promotes state.
  `matchRetainedAsset()` serves non-navigation previous-build assets from
  retained caches; `refreshCachedUrls()` includes retained caches with a
  buildId guard on the full cache.
- **Regression tests**: `tests/unit/sw-update-handoff.test.js` — retention,
  pruning, non-pending activation, and retained-fallback tests.
- **Status**: Fixed.

## CX-SEC-11-07 — Empty-MIME allowlist included non-binary manifest JSON

- **Severity**: Low (CVSS 3.1: 3.1, `AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Location**: `public/offline-core.js` (`BINARY_MEDIA_TYPES`, `mimeMatches`)
- **Root cause**: `application/manifest+json` was included in the binary
  media-type set used to tolerate an empty server `Content-Type`. It is a
  text/JSON type, not a binary type, and the documented policy allowed
  empty-MIME tolerance only for binary assets.
- **Attack conditions**: A preview host or intermediary omits `Content-Type`
  for the web app manifest; strict MIME validation would be bypassed for that
  asset (identity, size, and SHA-256 verification still applied).
- **Impact**: Narrow policy deviation; no direct exploit path because the
  manifest is same-origin, hash/size verified, and cannot execute script, but
  it weakened the documented MIME policy.
- **Reproduction**: Unit test asserts `mimeMatches('',
'application/manifest+json')` is `false` while `mimeMatches('',
'application/wasm')` remains `true`.
- **Remediation**: Removed `application/manifest+json` from
  `BINARY_MEDIA_TYPES`; kept the explicit `application/json` compatibility
  match for non-empty responses. Added a policy comment documenting that
  empty-MIME tolerance applies only to binary allowlisted types after manifest
  identity, exact size, and SHA-256 verification.
- **Regression tests**: `tests/unit/offline-cache.test.js` — manifest+json
  empty-MIME rejection test.
- **Status**: Fixed.

## CX-SEC-11-08 — ZIP `__proto__` entry handling and NFC collision checks

- **Severity**: Low (CVSS 3.1: 2.5, `AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Location**: `src/archive/zip-engine.js` (`createValidatedZip`,
  `inspectAndValidateZipStructure`)
- **Root cause**: `createValidatedZip()` built the `fflate` input as a plain
  object (`{}`). An entry named `__proto__` could interact with the prototype
  chain and be silently dropped or mishandled by `for...in` iteration.
  Duplicate/case-collision checks used `toLowerCase()` without Unicode NFC
  normalization, so visually identical names encoded differently could evade
  the duplicate check and create ambiguous archives.
- **Attack conditions**: A user creates or opens a crafted archive containing
  an entry named `__proto__`, or two names that differ only by NFC/NFD Unicode
  normalization.
- **Impact**: Integrity/availability of user archives (dropped or ambiguous
  entries); no prototype pollution was found in the extraction path, which
  uses an array, and no code execution was demonstrated.
- **Reproduction**: Unit test creates and extracts a ZIP containing a
  `__proto__` entry and verifies exact round-trip; another test verifies NFC
  and NFD forms of `café.txt` are rejected as duplicates.
- **Remediation**: Use `Object.create(null)` for the ZIP entry map, and apply
  `.normalize('NFC').toLowerCase()` in both creation and inspection duplicate
  collision checks.
- **Regression tests**: `tests/unit/archive.test.js` — round-trip
  `__proto__` and NFC duplicate rejection test.
- **Status**: Fixed.

## CX-SEC-11-09 — Generated PDF owner password length mismatch

- **Severity**: Low (CVSS 3.1: 2.5, `AV:L/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N`)
- **Location**: `src/pdf/qpdf-engine.js` (`generateSecureOwnerPassword`)
- **Root cause**: The function generated 24 characters from 24 random bytes
  despite its JSDoc and the PDF security design stating a 32-character random
  owner password. Entropy was 144 bits instead of the specified 192 bits.
- **Attack conditions**: A user protects a PDF without supplying an owner
  password; the generated owner password is shorter than documented.
- **Impact**: Reduced (still very strong) owner-password entropy and a
  documentation/implementation mismatch; no practical break of the generated
  password was demonstrated.
- **Reproduction**: Unit test calls `generateSecureOwnerPassword()` twice and
  asserts both outputs match `/^[A-Za-z0-9_-]{32}$/` and differ.
- **Remediation**: Generate 32 random bytes via `crypto.getRandomValues()` and
  map each byte modulo the 64-character URL-safe alphabet (unbiased because
  the alphabet size is 64).
- **Regression tests**: `tests/unit/pdf-security.test.js` — 32-character
  URL-safe owner password test.
- **Status**: Fixed.

## CX-SEC-11-10 - Security documentation inaccuracies

- **Severity**: Informational (no direct exploitability)
- **Location**: `docs/SECURITY-THREAT-MODEL.md`, `docs/ARCHITECTURE.md`,
  `README.md`
- **Root cause**: The threat model and architecture described `connect-src
'none'` while the enforced CSP is `connect-src 'self'`; the architecture
  also described "zero runtime dependencies" while the application ships
  bundled/self-hosted runtime dependencies (`pdf-lib`, `pdfjs-dist`,
  `@wasm-zoo/qpdf`, `fflate`). `README.md` contained contradictory Phase 10
  verification notes.
- **Attack conditions**: None directly; misleading security documentation can
  cause operators or reviewers to misunderstand guarantees or CSP behavior.
- **Impact**: Documentation/assurance gap only.
- **Reproduction**: Compare `public/_headers` / `index.html` CSP with the old
  wording in the docs.
- **Remediation**: Updated the threat model, architecture, offline
  architecture, README, roadmap, and design documents to accurately describe
  `connect-src 'self'` (same-origin only, no external origins), the actual
  dependency/self-hosting model, Phase 11 results, and residual risks.
  `connect-src 'self'` was retained because it is required for the service
  worker to fetch the same-origin offline manifest and assets; tightening it
  to `'none'` would break offline support.
- **Regression tests**: Production smoke test continues to assert that an
  intentional `https://example.com/` fetch is blocked by CSP and that no
  external requests occur during normal startup/tool use.
- **Status**: Fixed (documentation).

## CX-SEC-11-11 — Stale lockfile root version and pre-existing formatting drift

- **Severity**: Informational (no direct exploitability)
- **Location**: `package-lock.json`, `docs/ARCHITECTURE.md`,
  `docs/PERFORMANCE-BASELINE.md`, `docs/PHASE-10-REPORT.md`, `README.md`
- **Root cause**: The lockfile root `version` remained `0.9.0` while
  `package.json` was `0.10.0`, and four documentation files failed Prettier
  checks from earlier phases.
- **Attack conditions**: None.
- **Impact**: Release hygiene/assurance issue; lockfile metadata did not match
  the package version, and `format:check` could not pass on a clean checkout.
- **Reproduction**: `npm run format:check` failed on four files before Phase
  11; `package-lock.json` root version read `0.9.0`.
- **Remediation**: Updated `package.json` and `package-lock.json` root version
  to `0.11.0`; formatted all documentation; rewrote corrupted historical
  formatting where needed. No dependency versions or integrity hashes changed.
- **Regression tests**: `npm run format:check`, `npm run lint`, full
  `npm audit`, and `git diff --check` in Phase 11 verification.
- **Status**: Fixed.

## CX-SEC-11-12 - Offline shell bootstrap failed on hosts redirecting `/index.html`

- **Severity**: Low (availability/reliability defect; no confidentiality or
  integrity impact)
- **Location**: `public/offline-core.js` (`assetFetchUrl`, `prepareEntries`)
  and `public/sw.js` (`handleFetch`)
- **Root cause**: The offline manifest's canonical shell URL is `index.html`.
  Cloudflare Pages (the production host) normalizes requests for
  `/index.html` to `/` with an HTTP `308` redirect. The service worker and
  offline preparation code correctly reject redirected asset responses, so
  service-worker installation and full offline preparation aborted in
  production. Local `vite preview` served `/index.html` directly with `200`,
  so local browser tests did not expose the mismatch, and the Phase 10
  production smoke test only checked that the offline panel was visible rather
  than that the service worker became ready.
- **Attack conditions**: None directly. The defect triggers on any static host
  that normalizes `/index.html` to the scope root; it was discovered during
  Phase 11 production deployment verification.
- **Impact**: Offline mode was unavailable on the deployed production site
  (service-worker registration did not become active; the UI reported offline
  support unavailable). Fail-closed redirect rejection worked as designed; no
  unverified content was cached or served.
- **Reproduction**: An uncached request to
  `https://cipherex.pages.dev/index.html` returns `308` with `Location: /`.
  In the deployed baseline, `navigator.serviceWorker.ready` did not resolve and
  the registration disappeared after installation failed. The strengthened
  production smoke test now fails if the service worker does not become ready.
- **Remediation**: Added `assetFetchUrl()` to map only the canonical
  `index.html` manifest entry to the same-origin scope root (`./`) for fetching,
  while keeping the canonical cache key `index.html` and existing verification
  behavior. `prepareEntries()` and the service-worker fetch path use the alias;
  redirect, opaque-response, MIME, size, SHA-256, and security-header checks are
  unchanged. The production smoke test now requires
  `navigator.serviceWorker.ready` and the expected "Offline not prepared"
  status for a fresh visitor.
- **Regression tests**: `tests/unit/offline-cache.test.js` - "fetches
  index.html from the scope root while caching the canonical shell URL" and
  "rejects a redirected root document response for index.html";
  `tests/unit/sw-update-handoff.test.js` - "fetches the root document for
  index.html and caches the canonical shell URL" and "rejects a redirected root
  document response in the service worker"; strengthened production smoke test
  in `tests/e2e/production-smoke.spec.js`.
- **Status**: Fixed and verified on the deployed production site.

---

## Reviewed and Dismissed (Not Confirmed Vulnerabilities)

The following items were investigated during the Phase 11 audit and are
recorded as false positives / accepted design decisions rather than
vulnerabilities:

1. **`connect-src 'self'` instead of `'none'`**: Required for same-origin
   service worker manifest/asset fetches and offline operation. No external
   origin is allowed; production smoke tests assert that outbound requests are
   blocked and zero external requests occur. Documentation was corrected.
2. **Empty `Content-Type` tolerance for binary assets**: Intentionally
   retained only for an explicit binary allowlist (`application/octet-stream`,
   `application/vnd.iccprofile`, `application/x-font-type1`, `font/ttf`,
   `font/woff2`, `application/wasm`) so preview hosts that omit MIME headers
   can still install verified assets. Identity is bound to the build manifest
   and every asset is checked for exact size and SHA-256 before acceptance.
   `application/manifest+json` was removed because it is not binary.
3. **No DOM XSS sink found**: `src/` and `public/` use `textContent` /
   `createElement` / `createElementNS`; no `innerHTML`, `outerHTML`,
   `insertAdjacentHTML`, `document.write`, `eval`, or `new Function` usage was
   found in application code. Dynamic filenames are sanitized and rendered as
   text.
4. **Sensitive data in browser storage**: Only the non-sensitive
   `cipherex-theme` preference is stored in `localStorage`. No IndexedDB,
   sessionStorage, cookies, or service-worker caches hold user files,
   passwords, keys, signatures, or outputs. Browser tests assert this after
   sensitive operations.
5. **Retained previous-build cache fallback**: `matchRetainedAsset()` only
   serves non-navigation responses from validated `cipherex-shell-*` /
   `cipherex-full-*` caches that were created by the same-origin application
   and recorded in `retainedCaches`; arbitrary external content cannot enter
   these caches.
6. **ECDSA P-256 implementation**: Uses native Web Crypto (`generateKey`,
   `sign`, `verify`) with strict SPKI/PKCS#8/curve/scalar validation and
   non-extractable keys. No custom cryptography or signature-validation defect
   was found.
7. **`.cipherex` v1 container cryptography**: AES-256-GCM, PBKDF2-HMAC-SHA-256
   with 600,000 iterations, 16-byte salt, 12-byte IV, 44-byte AAD header, and
   pre-KDF header validation remain unchanged; independent Node.js
   interoperability tests pass. No format or crypto change was made.
8. **QPDF/PDF.js/PDF-lib processing**: QPDF is pinned to patched
   `@wasm-zoo/qpdf@0.1.2` (QPDF 12.4.3), lazy-loaded in a dedicated worker,
   with output verification; PDF.js uses `isEvalSupported: false`, disabled
   XFA, and self-hosted worker/assets. No additional confirmed defect was
   found beyond the redaction metadata issue above.
9. **Password generator**: Uses CSPRNG with rejection sampling and unbiased
   candidate rejection; no modulo bias or persistence defect was found.
10. **Dependency/supply chain**: Full `npm audit` reports 0 vulnerabilities;
    all lockfile resolved URLs point to `registry.npmjs.org` and entries carry
    integrity hashes. No dependency versions were changed in Phase 11.
11. **Production headers**: CSP, `X-Content-Type-Options: nosniff`,
    `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, and
    `Permissions-Policy` are configured in `public/_headers` and verified on
    the deployed site (see `docs/SECURITY-AUDIT-REPORT.md`).
