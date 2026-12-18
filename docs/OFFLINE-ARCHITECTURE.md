# CIPHEREX Offline Architecture

## Overview

CIPHEREX v0.10.0 supports offline operation through a production service worker backed by a build-generated, revisioned manifest of explicitly approved static application resources. The design targets **zero additional dependencies** and uses only native browser APIs (Cache Storage, Service Workers, Web App Manifest, Web Crypto).

## Guarantees

- Only allowlisted, same-origin static application assets are cached.
- User files, encrypted/decrypted content, passwords, signing keys, generated signatures, redacted documents, processing results, blob/data URLs, external requests, and arbitrary navigation responses are **never cached**.
- No IndexedDB or persistent application state is used for sensitive user data. Legitimate theme preferences (`cipherex-theme` in localStorage) are preserved.
- Full offline readiness is never claimed based solely on `navigator.onLine` or service-worker registration; it requires verified cache integrity.

## Asset manifest

`dist/offline-manifest.json` is generated at build time by the Vite `offlineManifestPlugin` from actual build output. It contains:

- `app`, `version`, `buildId` (16-hex SHA-256 of all asset URLs+sizes+hashes).
- `shell`: app-shell assets required for startup (`index.html`, entry JS/CSS, logo, manifest, offline-core, icons).
- `assets`: every explicit static resource required for full offline operation, each with `url`, `size`, `sha256`, and `mime`.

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

Precaches the app shell (`cipherex-shell-<buildId>`) and records `shellReady`.

### Runtime fetch handling

Only `GET` same-origin `http:`/`https:` requests are considered; `Range` requests and non-GET methods pass through to network.

For an allowlisted asset:

1. Check Cache Storage (shell then full cache) for a cached copy.
2. If cached, return it **without** re-verifying on every hit (performance).
3. If not cached (online), fetch, validate status (200), reject redirects/opaque responses, validate MIME type, size, and SHA-256 against the manifest, then store and return.
4. Any validation failure returns a safe `504 Offline` JSON response rather than serving unexpected content.

For navigations, the cached `index.html` shell is served when available; otherwise network is attempted, falling back to `504 Offline`.

Non-allowlisted requests pass through to the network (and fail offline as expected).

### Cache security

- No `cache-all` or arbitrary runtime caching.
- Redirects, partial responses, HTML fallbacks for binary assets, and invalid MIME types are rejected.
- Only caches whose names start with `cipherex-shell-` or `cipherex-full-` (plus `cipherex-meta`) are ever created or deleted.
- `clearOfflineCaches` deletes only CIPHEREX-prefixed caches and never touches unrelated origin caches.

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
- No unconditional `skipWaiting()` or `clients.claim()`. `skipWaiting()` is invoked only after an explicit "Apply update" action, and only when no operation is active (`UPDATE_BLOCKED` otherwise).
- New service worker waits until the user applies it; active clients are not interrupted mid-processing.
- On apply, obsolete `cipherex-shell-*` / `cipherex-full-*` caches are deleted; only CIPHEREX caches are removed.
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

Operation-aware: offline cache mutations are blocked while an operation is active.

## Cache-security & privacy verification

Unit tests (`tests/unit/offline-cache.test.js`) cover manifest validation, ordered download/verify, resume skip-verified, corrupt re-download, abort, quota mapping, missing/corrupt detection, and state round-trip. E2E/production smoke tests assert that after sensitive operations, Cache Storage/localStorage/sessionStorage/IndexedDB/cookies contain only the theme preference and that no document contents, passwords, keys, or outputs persist.

## Known limitations

- First-time visitors cannot use the app offline until assets are prepared while online.
- Browser-managed storage may be evicted under storage pressure; full offline readiness must be re-verified after eviction.
- Service workers require a secure context (HTTPS or localhost).
- Large full-offline download (~7.7 MB v0.10.0) may exceed quota on low-storage devices; quota exhaustion is handled gracefully.
