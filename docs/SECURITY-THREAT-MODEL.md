# CIPHEREX Security Threat Model

Version: `0.1.0` (Phase 02)

## Security Objectives

1. **Zero Server Exposure**: User files, filenames, passwords, and keys never leave the browser.
2. **Authenticated Confidentiality**: `.cipherex` v1 encrypts both file bytes and file metadata (name, MIME type, size) under `AES-256-GCM` with AAD covering the entire 44-byte public header.
3. **Untrusted Input Isolation**: Filenames, MIME types, and `.cipherex` containers are treated as adversarial.
4. **Minimal Attack Surface**: Zero runtime dependencies, no external fonts/CDNs, and strict CSP (`connect-src 'none'`, `worker-src 'self'`).

## Implemented Controls (Phase 01 + Phase 02)

| Threat                                          | Mitigation                                                                                                                                                                             |
| ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Cross-Site Scripting (XSS) via filenames or DOM | No `innerHTML` anywhere in `src/`; `sanitizeFilename()` strips control chars, BiDi overrides, and path separators; strict CSP (`script-src 'self'`).                                   |
| Unintended data exfiltration                    | CSP `connect-src 'none'`, `form-action 'none'`, `object-src 'none'`, `base-uri 'none'`.                                                                                                |
| Header or ciphertext tampering                  | Public 44-byte header is authenticated as AES-GCM AAD; any modification causes tag verification failure with a uniform error message.                                                  |
| Oracle / padding / error-distinction attacks    | Wrong password and tampered container both return `"Incorrect password or the encrypted file has been modified."` with no partial plaintext.                                           |
| Denial of Service via malformed KDF parameters  | Version `1` strictly requires `600,000` PBKDF2 iterations and rejects any other value before key derivation runs.                                                                      |
| Plaintext filename leakage                      | Encrypted metadata is stored inside the AES-GCM payload; default encrypted download filename is generic (`encrypted-file.cipherex`).                                                   |
| Execution of decrypted content                  | Restored downloads always use `application/octet-stream` and are never auto-rendered or executed.                                                                                      |
| Credential or file retention                    | Passwords are never persisted; input fields clear on completion/error; temporary buffers are best-effort zeroed; Blob URLs are revoked on reset/navigation.                            |
| Rapid navigation / reset race conditions        | `workspaceRenderToken` guards async worker stage/result/error handlers so cancelled in-flight operations never mutate a newly rendered workspace.                                      |
| Cross-implementation format drift               | Verified bidirectionally against an independent Node.js `node:crypto` fixture (`tests/fixtures/cipherex-v1-node-fixture.json`).                                                        |
| PDF viewer permission reliance                  | UI explicitly states that PDF permission flags depend on viewer enforcement and are not DRM or a substitute for encryption.                                                            |
| Signed PDF invalidation                         | Digitally signed PDFs are detected and rejected before rewriting so existing signatures are never silently invalidated.                                                                |
| QPDF <= 12.4.2 parser & linearization CVEs      | Upgraded embedded QPDF WASM engine from `12.2.0` to patched upstream `12.4.3` (`@wasm-zoo/qpdf@0.1.2`), remediating GHSA-32m2-2vwh-qvhw, GHSA-248r-xqc3-9538, and GHSA-8gqx-h23j-2xx8. |
| Malformed PNG/JPEG/WebP parser abuse            | Enforces magic-signature detection, chunk/segment length bounds, PNG CRC-32 checks, `32,768` px / `100M` px limits, and `25 MiB` input cap inside `metadata.worker.js`.                |
| Unintended PDF ModDate or XMP retention         | `removePdfMetadata` clears `/Info` and Catalog `/Metadata` via QPDF `--update-from-json` and verifies absence via a post-removal `--json` pass.                                        |
| Malformed PNG/JPEG/WebP parser abuse            | Enforces magic-signature detection, chunk/segment length bounds, PNG CRC-32 checks, `32,768` px / `100M` px limits, and `25 MiB` input cap inside `metadata.worker.js`.                |
| Unintended PDF ModDate or XMP retention         | `removePdfMetadata` clears `/Info` and Catalog `/Metadata` via QPDF `--update-from-json` and verifies absence via a post-removal `--json` pass.                                        |

## Known Limitations & Residual Risks

1. **Offline Password-Guessing Risk**: Anyone possessing a `.cipherex` file can attempt offline brute-force or dictionary attacks against PBKDF2-HMAC-SHA-256 (`600,000` iterations). Users must choose long, unique passphrases.
2. **No Password Recovery**: Forgotten passwords cannot be recovered by CIPHEREX or any third party.
3. **Browser Memory Lifetime**: JavaScript and WebAssembly heaps cannot guarantee physical RAM erasure; `Uint8Array.fill(0)` is best-effort only, and garbage-collected copies or `File`/Blob backing stores may persist until reclaimed by the browser/OS.
4. **Ciphertext Length Leakage**: `.cipherex` container size reveals the approximate original plaintext file size.
5. **Compromised Hosting or Malicious Extensions**: A compromised static host, MITM on non-HTTPS origins, or privileged browser extension can alter client code or inspect DOM/memory regardless of CSP.
6. **No Independent Security Audit**: CIPHEREX has not undergone an independent third-party cryptographic audit and makes no claim of "unbreakable" security.
