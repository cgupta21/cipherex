# CIPHEREX Cryptographic Design (Phase 02)

Version: `0.1.0` (format version), audited in `0.11.0` (Phase 11; no cryptographic or container-format changes)

## Primitives (Native Web Crypto API Only)

- **Symmetric Authenticated Encryption**: `AES-256-GCM` with `128`-bit authentication tag (`tagLength: 128`).
- **Key Derivation Function**: `PBKDF2-HMAC-SHA-256` with `600,000` iterations for format version `1`.
- **Salt**: `16` bytes (`128` bits) generated per encryption via `crypto.getRandomValues()`.
- **IV / Nonce**: `12` bytes (`96` bits) generated per encryption via `crypto.getRandomValues()`.
- **Derived Key Properties**: Non-extractable `CryptoKey` (`extractable: false`) scoped to `['encrypt']` or `['decrypt']`.
- **Secure Context Requirement**: Requires `window.isSecureContext`, `crypto.subtle`, and `crypto.getRandomValues`. Fails closed if unavailable.

## Password Handling

- Passwords are encoded as exact UTF-8 bytes via `new TextEncoder().encode(password)`.
- CIPHEREX **never** trims, truncates, or Unicode-normalizes passwords. Leading/trailing spaces, multiple spaces, and Unicode characters are preserved verbatim.
- Passwords must be non-empty (`password.length > 0`).
- Passwords are never persisted to `localStorage`, `sessionStorage`, `IndexedDB`, or logs, and input elements are cleared immediately after operation completion or failure.
- No password recovery mechanism exists; forgotten passwords cannot be recovered.

## Independent Verification & Pre-KDF Rejection

- Pre-KDF header validation (`parseAndValidateContainerV1`) rejects invalid magic, unsupported versions, unknown algorithms/KDFs, non-zero flags, and non-`600,000` iteration counts before `crypto.subtle.deriveKey()` is invoked.
- Cross-implementation interoperability is verified against Node.js `node:crypto` via `tests/fixtures/cipherex-v1-node-fixture.json`.

## Nonce & Key Reuse Prevention

- Every encryption generates a fresh random `16`-byte salt and fresh random `12`-byte IV via `crypto.getRandomValues()`.
- Even when encrypting identical files with the same password, the derived AES-256-GCM key and IV differ on every encryption.

## Output & Download Safety

- **Encrypted output filename**: Defaults to `encrypted-file.cipherex` to avoid leaking the original filename.
- **Decrypted output filename**: Restored from authenticated inner metadata and passed through `sanitizeFilename()` to strip control characters, BiDi overrides, and path separators.
- **Download MIME type**: Always `application/octet-stream` so browsers treat restored files as inert binary downloads rather than rendering or executing them.
