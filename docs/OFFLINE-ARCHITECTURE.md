# CIPHEREX Offline Architecture

## Overview

CIPHEREX v0.11.0 supports offline operation through a production service worker backed by a build-generated, revisioned manifest of explicitly approved static application resources. The design uses **zero additional runtime dependencies** and only native browser APIs (Cache Storage, Service Workers, Web App Manifest, Web Crypto).

## Guarantees

- Only allowlisted, same-origin static application assets are cached.
- User files, encrypted/decrypted content, passwords, signing keys, generated signatures, redacted documents, processing results, blob/data URLs, external requests, and arbitrary navigation responses are **never cached**.
- No IndexedDB or persistent application state is used for sensitive user data. Legitimate theme preferences (`cipherex-theme` in localStorage) are preserved.
- Full offline readiness is never claimed based solely on `navigator.onLine` or service-worker registration; it requires verified cache integrity.
- Runtime asset integrity checks fail closed: a MIME, size, hash, redirect/opaque, or Web Crypto error returns a safe `504 Offline` response instead of serving or caching unverified content.
- Cached and reconstructed asset responses preserve the allowlisted production security headers.

## Asset manifest

`dist/offline-manifest.json` is generated at build time by the Vite `offlineManifestPlugin` from actual build output. It contains:

- `app`, `version`, `buildId` (16-hex SHA-256 of all asset URLs+sizes+hashes).
- `shell`: app-shell assets required for startup (`index.html`, entry JS/CSS, logo, manifest, offline-core, icons).
- Host URL normalization: the canonical `index.html` entry is fetched from the same-origin scope root (`./`) because static hosts such as Cloudflare Pages redirect `/index.html` to `/`; it is still cached under the canonical `index.html` key and redirect responses are still rejected.
- `assets`: every explicit static resource required for full offline operation, each with `url`, `size`, `sha256`, and `mime`.

The production service worker embeds the same generated manifest so its build identity and asset checks survive termination and restart without a network request.

Covered resource classes:

- HTML, CSS, JavaScript (entry chunk, lazy chunks, workers).
- Local fonts and branding (logo SVG, PNG icons).
- Crypto, hash, metadata, archive, signature, and PDF workers.
- QPDF WASM and supporting modules.
- PDF.js rendering assets: CMaps, standard fonts, ICC profiles, WASM fallbacks.
- PDF-LIB and other lazy-loaded processing modules.

Excluded: source maps (`*.map`), test fixtures, development artifacts, `_headers`, `sw.js`, `offline-manifest.json`, and unrelated files. Hashed asset filenames are never hardcoded; they are read from build output.

Manifest validation rejects non-relative URLs, path traversal, duplicate assets, missing `index.html`, invalid sizes/hashes/MIME types, and unclassified assets.

## Service worker (`public/sw.js`)

Registered on secure contexts (HTTPS/localhost) in production. Scope `./`, type `module`.

### Install

Precaches the app shell (`cipherex-shell-<buildId>`) using the same verification as full preparation. The canonical `index.html` entry is fetched from the scope root via `assetFetchUrl()` to avoid host `/index.html` → `/` redirects, while caching under `index.html`; redirects remain rejected. Install does **not** promote offline state; state promotion happens on activation so an active previous-build worker and open tabs keep their current build state until handoff.

### Runtime fetch handling

Only `GET` same-origin `http:`/`https:` requests are considered; `Range` requests and non-GET methods pass through to network.

For an allowlisted asset:

1. Check Cache Storage (full cache for the current build, then shell cache) for a cached copy.
2. Verify current-build cache hits against the embedded manifest before returning them. Delete corrupt entries and try a valid cached copy or verified network recovery.
3. If not cached (online), fetch, validate status (200), reject redirects/opaque responses, validate MIME type, size, and SHA-256 against the manifest, then store and return.
4. Any validation failure or hash/Web Crypto error returns a safe `504 Offline` JSON response rather than serving unexpected content.

For navigations, the cached `index.html` shell is served when available; otherwise network is attempted, falling back to `504 Offline`.

Non-allowlisted non-navigation requests are checked against retained previous-build caches (see Safe version updates) before passing through to the network. Arbitrary requests not present in a CIPHEREX cache pass through (and fail offline as expected).

### Cache security

- No `cache-all` or arbitrary runtime caching.
- Redirects, partial responses, HTML fallbacks for binary assets, and invalid MIME types are rejected.
- Application caches use `cipherex-shell-<buildId>`, `cipherex-full-<buildId>`, `cipherex-meta`, and `cipherex-active` for live-client operation markers.
- `clearOfflineCaches` deletes only CIPHEREX-prefixed caches and never touches unrelated origin caches.
- Reconstructed/cached responses use `buildAssetHeaders()`: `Content-Type`, `Content-Length`, and `Cache-Control: no-store` are set from the validated manifest entry, and only the allowlisted security headers (`Content-Security-Policy`, `X-Content-Type-Options`, `Referrer-Policy`, `X-Frame-Options`, `Permissions-Policy`) are copied from the validated network response. Unlisted headers are dropped.
- Empty server `Content-Type` is tolerated only for explicitly allowlisted binary asset types (`application/octet-stream`, `application/vnd.iccprofile`, `application/x-font-type1`, `font/ttf`, `font/woff2`, `application/wasm`) and only after manifest identity, exact size, and SHA-256 verification succeed. Text and JSON types remain strict; `application/json` is accepted for a non-empty manifest JSON response.

## Offline setup and readiness (two levels)

### Basic application cache

Service worker installs and caches the app shell automatically on first visit. This gives lightweight startup resilience but **not** full offline operation.

### Full offline mode

Triggered by an explicit "Enable Full Offline Mode" action in the offline panel:

1. Downloads all `manifest.assets` into `cipherex-full-<buildId>`.
2. Reports actual byte and file-count progress via `OFFLINE_PROGRESS` messages.
3. Supports cancel (`CANCEL_PREPARATION` aborts the fetch signal) and retry.
4. Verifies complete cache integrity (`verifyEntries`) before declaring readiness.
5. Writes state (`version`, `buildId`, `fullCache`, `fullReady`, `totalBytes`, `totalFiles`) to `cipherex-meta`.

Readiness states displayed: online/offline connection, offline readiness, preparing, incomplete, full offline ready, update available, cached asset size.

First-time visitors without cached assets cannot use the application offline.

## Safe version updates

- Versioned caches keyed by `buildId` prevent mixed-version HTML, scripts, workers, and WASM.
- A failed update never destroys the previous complete working offline release (old caches are retained until explicitly replaced).
- No unconditional `skipWaiting()` or `clients.claim()`. `skipWaiting()` is invoked only after an explicit "Apply update" action, and only when no operation is active (`UPDATE_BLOCKED` otherwise). The UI routes `APPLY_UPDATE` to the waiting worker and the worker acknowledges accepted applies with `UPDATE_ACCEPTED`.
- New service worker waits until the user applies it; active clients are not interrupted mid-processing.
- Active-operation tracking is per client (`SET_ACTIVE` keyed by client id) so one tab finishing cannot clear another tab's active state. The active worker records only browser client IDs and active markers in shared Cache Storage. Both active and waiting workers check live clients against these records, including after worker restart.
- On apply/activation, the immediate previous build's versioned caches are recorded in `state.retainedCaches` and retained so open old tabs can still load lazy chunks/workers; older non-retained CIPHEREX versioned caches are pruned, clients are claimed, and state is promoted to the new build with `pendingApply: false`.
- Retained previous-build assets are served only for non-navigation requests from validated `cipherex-shell-*` / `cipherex-full-*` caches. `refreshCachedUrls()` includes retained caches with a buildId guard on the full cache.
- Safe update notification + explicit reload. Handles multiple tabs, interrupted updates, stale caches, and deployment rollback.

## Progressive Web App

`public/manifest.webmanifest`:

- Name: CIPHEREX, standalone display, scope `./`, start_url `./`.
- Theme-aware (`#10110e`), standard + maskable icons (192, 512, 180, maskable-512, SVG).
- Install action surfaced via `beforeinstallprompt`; installability is not claimed on unverified platforms.

## Offline management UI (`src/ui/offline-ui.js`, `index.html` panel)

Compact non-cluttering controls:

- Enable Full Offline Mode / Re-prepare
- Offline preparation progress (bytes + files + percent)
- Retry incomplete preparation
- Update available / Apply update safely
- Clear offline cache (with confirmation dialog)
- Storage usage estimate (`navigator.storage.estimate`) where supported
- Explainer: browser-managed storage can be evicted/cleared by browser or user; user files are not cleared.

Operation-aware: offline cache mutations are blocked while an operation is active. Blocked apply/clear replies reset pending UI state instead of leaving the UI stuck.

## Cache-security & privacy verification

Unit tests (`tests/unit/offline-cache.test.js`) cover manifest validation, ordered download/verify, resume skip-verified, corrupt re-download, abort, quota mapping, missing/corrupt detection, security header preservation, MIME policy, and state round-trip. `tests/unit/sw-update-handoff.test.js` covers activation retention/pruning, retained-cache fallback, fail-closed hashing, header preservation, per-client active-operation state, apply acknowledgement, and waiting-worker message routing. E2E/production smoke tests check browser storage after sensitive operations. Cache Storage contains application assets and offline state, while localStorage contains the theme preference. User document contents, passwords, keys, and processing outputs must remain in memory or explicit user downloads.

## Known limitations

- First-time visitors cannot use the app offline until assets are prepared while online.
- Browser-managed storage may be evicted under storage pressure; full offline readiness must be re-verified after eviction.
- Service workers require a secure context (HTTPS or localhost).
- Large full-offline download (~8.0 MB v0.11.0) may exceed quota on low-storage devices; quota exhaustion is handled gracefully.
- A crashed tab can leave an active marker in Cache Storage until the next operation-state check. The worker reconciles stored markers against live browser clients, removes markers for closed clients and preserves those for active windows.
- Responses cached by an older build may lack the newly preserved security headers until the current build repopulates its caches.
