# CIPHEREX PDF Security Design (Phase 03)

Version: `0.3.0` (Phase 03 / 03A finalized)

## Selected Engine & Provenance

- **Package**: `@wasm-zoo/qpdf@0.1.2` (pinned exact version, `dependencies: {}`)
- **Upstream QPDF**: `12.4.3` (compiled from official `qpdf-12.4.3.tar.gz`, commit `ef1d5e746fff340928cbc8ee4dffe82074abbbc7`, using `emscripten/emsdk:6.0.8` with `threads: false`, `simd: false`)
- **Provenance**: Published via GitHub Actions OIDC with SLSA v1 provenance attestation (`provenance.json`, `sbom.cdx.json`); `qpdf-core.wasm` SHA-256 `9d44c99cc46f95f8f6aac5d5a370123218ad534f9ad4d656aae87e679785b40d`; `0` npm audit vulnerabilities.
- **Loading Model**: Lazy-loaded exclusively inside `src/workers/pdf.worker.js` when **PDF Protection** or **PDF Unlocking** is executed. All JS and `qpdf-core.wasm` (`2,200.79 kB` raw, `684.78 kB` gzip) are self-hosted with zero external CDN requests and zero `blob:` workers.

## Supported Encryption & Limits

- **Standard**: PDF `AES-256` Revision `6` (`ISO 32000-2`, `AESv3` stream, string, and file encryption).
- **Metadata Encryption**: Enabled by default; weaker RC4 and legacy schemes are not offered.
- **Password Encoding Limit**: Up to `127` UTF-8 bytes per ISO 32000-2 R=6; longer passwords are rejected rather than silently truncated.
- **Owner Password**: Optional separate owner password; if omitted, a random 32-character owner password is generated via `crypto.getRandomValues()` from 32 random bytes over a 64-character URL-safe alphabet (unbiased modulo; 192 bits). Empty owner passwords are never used. Phase 11 aligned the implementation with this documented 32-character length.
- **File Size Limit**: `25 MiB` (`26,214,400` bytes) conservative PDF input limit.
- **Signed PDFs**: Digitally signed PDFs (`/FT /Sig`, `/Type /Sig`, `/SigFlags`, `/ByteRange`) are detected and rejected by default because rewriting invalidates existing signatures.
- **Processing Timeout**: Bounded `90,000 ms` worker timeout.

## Permission Controls

Optional checkboxes for Printing, Copying content, Document modification, and Annotations map to QPDF flags (`--print`, `--extract`, `--modify`, `--annotate`). Permission flags rely on PDF viewer compliance and are **not** DRM or a substitute for document-opening encryption.

## Output Verification & Preservation

1. Every protected PDF is verified with `qpdf --check`, inspected with `--json` to confirm `R = 6`, `bits = 256`, and preserved `pageCount`, and tested against both missing and wrong passwords.
2. Every unlocked PDF is verified with `qpdf --check` and `--json` to confirm `encrypted === false` and preserved `pageCount`.
3. Unencrypted PDFs passed to **PDF Unlocking** are rejected with `"This PDF is not password-protected. No unlocking is required."`
4. PDFs are never rasterized; page dimensions, text, images, rotation, bookmarks, links, annotations, and AcroForm fields are preserved by QPDF.
5. Restored PDFs are downloaded as `application/octet-stream` so browsers do not auto-render or execute embedded PDF JavaScript.

## Comparison with `.cipherex` v1 Containers

PDF AES-256 Revision 6 encryption protects PDF objects and metadata according to ISO 32000-2, whereas `.cipherex` v1 provides whole-file `AES-256-GCM` authenticated encryption (`PBKDF2-HMAC-SHA-256`, `600,000` iterations) with an AAD-authenticated 44-byte header for arbitrary files.
