# CIPHEREX Phase 04 — Metadata Removal Report

Version: `0.4.0` (Owner-Verified: 134/134 Passing)

## Summary

Phase 04 activates **Metadata Removal** (`#tool/metadata`) for **JPEG/JPG**, **PNG**, **WebP**, and **PDF** inside a dedicated Web Worker (`src/workers/metadata.worker.js`) with zero new runtime dependencies. Five of twelve tools are now active (`encrypt`, `decrypt`, `pdf-protect`, `pdf-unlock`, `metadata`), and seven remain disabled.

## Targeted Corrections & Hardening

1. **Minimal Orientation-Only EXIF Preservation**:
   - When an image has EXIF `Orientation` between `2` and `8`, CIPHEREX now writes a deterministic 26-byte little-endian TIFF/EXIF structure containing only `Orientation` (`Tag 0x0112`) across JPEG (`APP1`), PNG (`eXIf` with CRC-32), and WebP (`EXIF` chunk with `VP8X` bit `0x08`), stripping all camera make/model, GPS, software, dates, XMP, and IPTC data.
   - `Orientation=1` strips EXIF completely (`orientationRetained: false`).
   - Invalid EXIF orientation values (`< 1` or `> 8`) and unpreservable orientation structures (e.g., WebP containing EXIF orientation `> 1` without a `VP8X` chunk) are rejected cleanly without silent rotation, mirroring, or recompression.
   - Retained orientation tags are explicitly disclosed in the workspace metadata panel and summary.
2. **JPEG Structural Hardening**:
   - Added full progressive/multi-scan JPEG handling (`SOF2` + multiple `SOS` entropy-coded scans with `RST0`..`RST7` and `0xFF 0x00` byte stuffing).
   - Strips unsupported metadata-bearing segments (`APP3..APP12`, `APP15`, `COM`, `APP1`, `APP13`) while preserving `APP0` (JFIF), `APP2` (`ICC_PROFILE`), and `APP14` (Adobe).
   - Rejects unexpected trailing data after `EOI` (`0xFF 0xD9`).
3. **Independent Raw-Byte Verification**:
   - [metadata-hardening.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/metadata-hardening.test.js) verifies raw TIFF IFD0 tag tables, PNG chunk CRCs, WebP `VP8X` flags, and raw output PDF bytes to confirm removed `/Info` and `/Metadata` XMP strings are completely absent everywhere in the output PDF (including unreachable objects).
4. **Firefox PDF Regression Investigation & Fix**:
   - **Owner Run**: `55/55` unit tests and `77/78` local browser tests passed (`132/133` combined), with all `6/6` Phase 04 metadata browser tests passing. One failure occurred in Firefox at `tests/e2e/pdf-security.spec.js:67` (`Test timeout of 30000ms exceeded` on `page.waitForEvent('download')`).
   - **Root Cause**: Inspection of `error-context.md` revealed `#work-result` displayed `Failed to encrypt the PDF document.` (`PROTECT_FAILED`). `generateSecureOwnerPassword()` in [qpdf-engine.js](file:///C:/CG_PROJECT/CIPHEREX/src/pdf/qpdf-engine.js) draws from an alphabet containing `-` (`1/64` chance of a leading `-`), and `protectPdf` passed positional `--encrypt <user> <owner> 256` arguments to QPDF. Whenever the generated owner password (or a user-supplied password) started with `-`, QPDF's CLI parser rejected it as an unknown option flag. Additionally, `pdf-security.spec.js:67` registered `waitForEvent('download')` before verifying link visibility and used the default `30000ms` test timeout.
   - **Corrective Changes**:
     - Updated `protectPdf` in [qpdf-engine.js](file:///C:/CG_PROJECT/CIPHEREX/src/pdf/qpdf-engine.js) to use QPDF's explicit key-value syntax (`--user-password=...`, `--owner-password=...`, `--bits=256`), supporting any password text including leading hyphens.
     - Added a unit test in [pdf-security.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/pdf-security.test.js) verifying leading-hyphen user and owner passwords.
     - Updated [pdf-security.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/pdf-security.spec.js) to align the test timeout (`120000ms`) with the `90s` PDF worker timeout, wait for download link visibility (failing fast with workspace error diagnostics if `.work-result-error` appears), and register `waitForEvent('download')` immediately before clicking.

## Verification & Bundle Summary

- **Vitest**: `10` test files, `56` tests passed (`45` Phase 01–03B + `6` in [metadata.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/metadata.test.js) + `5` in [metadata-hardening.test.js](file:///C:/CG_PROJECT/CIPHEREX/tests/unit/metadata-hardening.test.js)).
- **Owner Local Playwright Run**: `78/78` passed (`26/26` Chromium, `26/26` Firefox, `26/26` WebKit; `0` failures, `0` skips, `0` retries; `46.2s`) including [metadata.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/metadata.spec.js) and [pdf-security.spec.js](file:///C:/CG_PROJECT/CIPHEREX/tests/e2e/pdf-security.spec.js).
- **Owner Production Playwright Run (`https://cipherex.pages.dev/`)**: `15/15` passed (`5/5` Chromium, `5/5` Firefox, `5/5` WebKit; `0` failures, `0` skips, `0` retries; `32.2s`).
- **Combined Owner Verification**: **`149/149`** executions passed.
- **ESLint**: `0` errors, `0` warnings.
- **Prettier**: Passed.
- **npm audit**: `0` vulnerabilities.
- **Initial main bundle**: `index-C5e7ALm7.js` (`36.85 kB` / `12.23 kB` gzip) + `index-CMycAmru.css` (`13.95 kB` / `3.73 kB` gzip).
- **Metadata Worker & Lazy PDF Chunks**: `metadata.worker-V9lR5p0p.js` (`16.33 kB`), `pdf-metadata-CpgdjTTF.js` (`7.32 kB`), `qpdf-core-B7LJa5Rp.wasm` (`2,200.79 kB` / `684.78 kB` gzip, loaded only for PDFs).
- **Prepared Local Playwright Tests**: `78` total (`26` Chromium, `26` Firefox, `26` WebKit) — all `78/78` owner-verified passing.

## Remaining Metadata Sanitization Limitations

- **Not Permanent Redaction**: Removing PDF `/Info` and `/Metadata` XMP does not redact sensitive page text, vector graphics, annotations, attachment metadata, embedded-image metadata, or hidden object streams.
- **Image Visual Content**: Lossless stripping preserves pixel data, so burned-in watermarks, visible text, and camera sensor noise remain intact.
- **Orientation Disclosure**: Images with EXIF `Orientation=2..8` retain a 26-byte orientation-only EXIF tag (`Tag 0x0112`) to preserve visual appearance without pixel re-encoding; this is disclosed in the workspace UI and summary.

## Measured Benchmarks (Node v26.15.0)

- `1 MiB` JPEG lossless metadata removal: `1.12 ms`
- `1 MiB` PDF metadata removal + QPDF verification: `178.1 ms`
