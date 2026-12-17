# CIPHEREX Phase 03B — Initial Deployment Verification Report

- **Production URL**: https://cipherex.pages.dev/
- **Repository**: https://github.com/cgupta21/cipherex
- **Version**: `v0.3.0`

## 1. Git Commit Parity

- **Local `HEAD`**: `1bb1fa537a65a1be4f3b1a086cef206c8b29d8b7`
- **Remote `origin/main`**: `1bb1fa537a65a1be4f3b1a086cef206c8b29d8b7`
- Local and remote commit hashes match exactly.

## 2. Live Production Asset & WASM Verification

Every deployed asset on `https://cipherex.pages.dev/` returned `HTTP 200 OK` and matched the local `dist/` SHA-256 digest byte-for-byte:

| Asset                            | Status | MIME Type                  | Size          | SHA-256 Match |
| -------------------------------- | ------ | -------------------------- | ------------- | ------------- |
| `/` (`index.html`)               | `200`  | `text/html; charset=utf-8` | `7,850 B`     | Match         |
| `assets/logo-Dmd4OCRT.svg`       | `200`  | `image/svg+xml`            | `284 B`       | Match         |
| `assets/index-EDPG1lQb.js`       | `200`  | `application/javascript`   | `32,793 B`    | Match         |
| `assets/index-CXbPBvMC.css`      | `200`  | `text/css; charset=utf-8`  | `13,484 B`    | Match         |
| `assets/pdf.worker-DEoxKqWN.js`  | `200`  | `application/javascript`   | `9,491 B`     | Match         |
| `assets/qpdf-core-B7LJa5Rp.wasm` | `200`  | `application/wasm`         | `2,200,791 B` | Match         |

## 3. Security Headers & Cloudflare Edge Header Review

### Configured Application Security Headers (`public/_headers`)

- `Content-Security-Policy`: `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; worker-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`
- `X-Content-Type-Options`: `nosniff`
- `Referrer-Policy`: `no-referrer`
- `X-Frame-Options`: `DENY`
- `Permissions-Policy`: `accelerometer=(), browsing-topics=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` (updated in Phase 03B to also opt out of `browsing-topics=()`).

### Cloudflare Edge Headers & Privacy Implications

- **`access-control-allow-origin: *`**: Injected by Cloudflare Pages for static assets. Because CIPHEREX has no server-side sessions, cookies, or private user endpoints, wildcard CORS does not expose user secrets, though it allows third-party origins to fetch CIPHEREX's public static assets.
- **`nel` and `report-to` (`https://a.nel.cloudflare.com/report/v4?...`, `success_fraction: 0.0`)**: Injected at Cloudflare's edge for Network Error Logging. When a client browser fails at the network layer to connect to `cipherex.pages.dev`, the browser may send a network-error report (client IP and connection failure metadata, never file contents or passwords) to Cloudflare's NEL endpoint. On standard Cloudflare Pages, edge NEL/CORS headers are platform-managed unless overridden via Cloudflare dashboard/Transform Rules.

## 4. Production Playwright Smoke Suite & Initial Run Diagnostics

Prepared in [tests/e2e/production-smoke.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/production-smoke.spec.js) with [playwright.prod.config.js](file:///C:/CG_PROJECT/CIPHEREX/playwright.prod.config.js) (`9` total tests: `3` Chromium, `3` Firefox, `3` WebKit) using synthetic test payloads only.

### Initial Owner Run (`5` passed, `3` failed, `1` flaky)

1. **`starts cleanly with production CSP...` (`3` failed — Chromium, Firefox, WebKit)**:
   - **Root cause**: The test itself executed `await fetch('https://example.com/')` to verify CSP blocking, which intentionally triggered two `securitypolicyviolation` (`connect-src`) events (one from the HTTP `Content-Security-Policy` header and one from the `<meta>` tag). `externalRequests` was `[]`, confirming zero Cloudflare analytics or application outbound requests.
   - **Fix**: Separated startup/navigation violation assertions from the intentional `https://example.com/` probe and captured full `securitypolicyviolation` metadata (`blockedURI`, `effectiveDirective`, `violatedDirective`, `sourceFile`, `lineNumber`, `disposition`, `originalPolicy`).
2. **`protects and unlocks synthetic PDF...` (`1` flaky — Firefox)**:
   - **Root cause**: Default `30,000 ms` Playwright test timeout was shorter than the `35,000 ms` assertion timeout while Firefox fetched `qpdf-core-B7LJa5Rp.wasm` (`2.20 MB`) on a cold cache and ran protect + wrong-password + unlock steps, and `page.waitForEvent('download')` was registered prematurely before `encLink` became visible.
   - **Fix**: Set `test.setTimeout(120000)` (aligned with the `90,000 ms` PDF worker limit), registered `waitForEvent('download')` immediately before clicking the visible download link, and added explicit error-state assertions.

### Final Owner Production Verification (`9/9` Passed, `0` Retries, `10.8s`)

- **Chromium**: `3/3` passed
- **Firefox**: `3/3` passed
- **WebKit**: `3/3` passed
- **Failures / Flaky / Retries**: `0`
- **Execution time**: `10.8 seconds`
- **Combined verified coverage**: **`125/125`** (`44` Vitest + `72` local Playwright + `9` production Playwright)
