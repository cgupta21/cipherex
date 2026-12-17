# CIPHEREX Hash & Integrity Design (Phase 05)

Version: `0.5.0` (Owner-Verified: 149/149 Local Coverage)

## Supported Algorithms & Encoding

- **Engine**: Native Web Crypto API `crypto.subtle.digest()` running inside a dedicated Web Worker (`src/workers/hash.worker.js`). QPDF WASM is never loaded for hashing operations.
- **Strict Algorithm Allowlist**:
  - `SHA-256` (default, `256` bits, `64` lowercase hexadecimal characters)
  - `SHA-384` (`384` bits, `96` lowercase hexadecimal characters)
  - `SHA-512` (`512` bits, `128` lowercase hexadecimal characters)
- **Rejected Algorithms**: `MD5`, `SHA-1`, and any non-allowlisted identifier are rejected (`UNSUPPORTED_ALGORITHM`).
- **Input Limits & Exact Encoding**:
  - **File mode / Integrity**: `0` bytes (empty files supported) up to `50 MiB` (`52,428,800` bytes). Exact raw file bytes are hashed without modification.
  - **Text mode**: Up to `5 MiB` (`5,242,880` bytes) UTF-8 encoded via `TextEncoder.encode()` without silent trimming or Unicode normalization.

## Memory & Sequential Processing

- Native `SubtleCrypto.digest()` requires the full input `ArrayBuffer` in memory; CIPHEREX does not claim streaming hashing support.
- When generating multiple digests (`SHA-256`, `SHA-384`, `SHA-512`) from one input, `computeMultipleDigests()` hashes the same `Uint8Array` sequentially without creating simultaneous full-size buffer copies.
- When comparing two files (`Mode B`), `hash.worker.js` reads and digests File A, releases its buffer reference, and then reads and digests File B sequentially to bound peak memory.

## Security Guarantees & Limitations

- **One-Way Fingerprints**: Cryptographic hashes are not encryption and provide no confidentiality.
- **Password Storage**: General-purpose SHA digests (`SHA-256`/`384`/`512`) are fast and unsuitable for password storage.
- **Trust & Authenticity**: A matching checksum provides extremely strong evidence of matching content against the supplied digest, not absolute proof of identical bytes, authorship, ownership, or malware safety. A checksum obtained from an untrusted source does not prove authenticity; digital signature verification remains a separate future feature.
