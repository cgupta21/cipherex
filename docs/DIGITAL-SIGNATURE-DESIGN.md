# CIPHEREX Digital Signatures Design (Phase 09)

Version: `0.9.0`

## Scope & Tool Modes

Digital Signatures (`#tool/sign`) is the twelfth active CIPHEREX tool and provides three local-only modes:

1. **Generate Key Pair**: generates an ECDSA P-256 key pair, exports a canonical SPKI PEM public key and a password-encrypted CIPHEREX v1 private-key container, and displays the SHA-256 fingerprint of the DER SPKI public key.
2. **Sign File**: signs the exact original file bytes with an encrypted private key container and writes a detached 64-byte `.sig` file. The original file is never modified or encrypted.
3. **Verify Signature**: verifies a detached `.sig` over the exact original file bytes using an independently supplied SPKI PEM public key, reports clear `VALID` / `INVALID` results, and offers a downloadable plain-text verification report.

## Cryptographic Algorithm & Formats

- **Signature algorithm**: ECDSA over NIST P-256 (`prime256v1`) with SHA-256, implemented exclusively through the native Web Crypto API (`SubtleCrypto.generateKey`, `importKey`, `exportKey`, `sign`, `verify`). No custom cryptographic primitives, prehash routines, or new dependencies are used.
- **Message input**: the exact original file bytes are passed directly to `SubtleCrypto.sign()` / `verify()`, which performs SHA-256 hashing internally. Original bytes are never text-decoded, normalized, or trimmed. Empty (`0`-byte) files and arbitrary binary bytes are supported.
- **Detached signature (`.sig`)**: raw IEEE P1363 ECDSA signature, exactly `64` bytes (`r || s`, 32-byte big-endian scalars). This matches Web Crypto's native ECDSA signature output and Node.js `dsaEncoding: 'ieee-p1363'`. It is not an ASN.1/DER encoded ECDSA-Sig-Value.
- **Public key (`.pem`)**: strict SubjectPublicKeyInfo (SPKI) DER encoded as canonical PEM (`-----BEGIN PUBLIC KEY-----`). Only id-ecPublicKey (`1.2.840.10045.2.1`) with curve prime256v1 (`1.2.840.10045.3.1.7`) and an uncompressed 65-byte EC point (`0x04 || X || Y`) are accepted.
- **Public key fingerprint**: lowercase SHA-256 hex digest (`64` hex characters) over the raw DER SPKI bytes, computed with native `crypto.subtle.digest('SHA-256', spkiDer)`. The fingerprint identifies the public key bytes only; it does not establish trust or identity.
- **Private key storage (`.cipherex`)**: PKCS#8 DER private key encrypted inside a standard authenticated CIPHEREX v1 container (`AES-256-GCM`, `PBKDF2-HMAC-SHA-256` with `600,000` iterations, random `16`-byte salt, random `12`-byte IV, `128`-bit tag, AAD over the public header, encrypted inner metadata). The encrypted filename is `cipherex-signing-private-key-encrypted.cipherex`, the public key filename is `cipherex-signing-public-key.pem`, and inner metadata name is `cipherex-signing-private-key.pkcs8`.
- **Signing compatibility**: the `.sig` format is interoperable both ways with Node.js `node:crypto` ECDSA P-256/SHA-256 using `dsaEncoding: 'ieee-p1363'`. It is not an X.509, CMS, PAdES, OpenPGP, or certificate signature; no certificate chain, trusted timestamp, signer identity, or legal guarantee is provided.

## Key Validation, Import, and Handling

- **Strict PEM/DER validation**: PEM parsing accepts exactly one public key block, canonical base64 padding/bits, no binary NUL bytes, and no additional PEM blocks. DER parsing enforces definite lengths, exact algorithm OIDs, exact curve OID, exact SPKI bit-string layout, and uncompressed point bounds; Web Crypto performs full on-curve validation during `importKey()`.
- **PKCS#8 validation**: decrypted private keys are strictly parsed as PKCS#8 v0 (`version=0`), id-ecPublicKey with prime256v1, an inner ECPrivateKey with a 32-byte scalar in `[1, n-1]`, and only optional curve/public-key tags; unsupported algorithms/curves (e.g., RSA, P-384, Ed25519), malformed DER, out-of-range scalars, and non-PKCS#8 payloads are rejected.
- **Non-extractable keys**: imported public keys are non-extractable and restricted to `verify`; imported private keys are non-extractable and restricted to `sign`. Generated key pairs are extractable only long enough to export SPKI/PKCS#8 for key generation and are then dereferenced.
- **Temporary buffers**: the decrypted PKCS#8 bytes and raw PKCS#8 export buffer are cleared with `clearBuffer()` (`Uint8Array.fill(0)`) in `finally` blocks. JavaScript and Web Crypto cannot guarantee physical RAM erasure; garbage-collected copies or browser backing stores may persist until reclaimed, and this limitation is disclosed in the UI and docs.
- **Password handling**: key generation requires a non-empty password and confirmation in the UI; whitespace and Unicode are preserved verbatim. Passwords are used only for the local operation, cleared from input fields after completion/error/mode change/reset, and never persisted or logged.
- **No plaintext private key export**: the workspace never offers a plaintext PKCS#8 private key download and never auto-copies private keys or passwords. Users are warned that decrypting the `.cipherex` container with the general File Decryption tool exposes the raw PKCS#8 private key.
- **Key loss**: key generation warns that CIPHEREX cannot recover lost private keys or passwords; regenerating after generating a pair requires an explicit confirmation checkbox and explains that previous private keys cannot be recovered.

## Worker Boundary & Lifecycle

- **Dedicated worker**: `src/workers/sign.worker.js` handles four operations routed by `src/security/worker-boundary.js`:
  - `sign-keygen`: requires a non-empty password; no original file.
  - `sign-inspect-public-key`: requires a public key `Blob` up to `16 KiB`.
  - `sign-sign`: requires original file (`0`–`50 MiB`), encrypted private key container (`64 KiB` max), and password.
  - `sign-verify`: requires original file (`0`–`50 MiB`), signature (`1 KiB` max, validated as exactly `64` bytes with `r`/`s` in `[1, n-1]`), and public key (`16 KiB` max).
- **No PDF stack**: ordinary signing operations never load PDF.js, PDF-LIB, or QPDF.
- **Existing lifecycle controls**: operation IDs, stale response rejection, render-token guards, `worker.terminate()` cancellation, navigation/reset cleanup, mode-change stale-result guards, blob URL revocation, and default `90,000 ms` timeout are inherited from the existing worker boundary.
- **Public key inspection races**: public-key fingerprint inspection increments a token and ignores stale responses when the user selects another key, resets, navigates, or disposes the workspace.
- **Input bounds**: original file `50 MiB` maximum (`0 B` minimum); encrypted private-key container `64 KiB`; public key `16 KiB`; signature input `1 KiB` with exact `64`-byte validation; decrypted PKCS#8 `4 KiB`.
- **Output filename sanitization**: `.sig` downloads use `sanitizeFilename(originalName)` plus `.sig` (empty names become `file.sig`); verification reports are generated plain text via `formatSignatureVerificationReport()` and contain no passwords or private keys.

## UI & Disclosures

- **Mode controls**: `#sign-mode-keygen`, `#sign-mode-sign`, `#sign-mode-verify`; password fields use the shared show/hide password control; mode switches clear passwords and results.
- **Keygen result**: displays canonical public-key fingerprint, public-key download, encrypted-private-key download, copy-fingerprint action, and key-loss/decryption/trust warnings.
- **Sign result**: displays stage status, download link for `<sanitized-original>.sig`, and cancellation/reset controls.
- **Verify result**: distinguishes cryptographically `INVALID` from malformed input/operational errors. Malformed signatures, unsupported keys, oversized inputs, wrong passwords, and corrupt containers produce operational error messaging without a `data-verdict` attribute; a structurally valid signature that fails verification produces `data-verdict="invalid"` and an `INVALID` report. `VALID` produces `data-verdict="valid"`.
- **Verification report**: includes verdict, algorithm, signature format, sanitized original filename, file size, signature size, SPKI PEM format, public-key fingerprint, verification scope, and explicit limitations (no identity/ownership/timestamp/legal proof; trust the public key fingerprint via an independent channel; filenames/timestamps/metadata are unauthenticated unless included in signed bytes; detached signatures do not encrypt or modify the original; not X.509/CMS/PAdES/OpenPGP/certificate; report never contains private keys or passwords).

## Trust Model & Limitations

- `VALID` proves the detached signature matches the exact file bytes and the selected public key, demonstrating possession of the corresponding private key and integrity of the signed bytes. It does not prove who signed, that the public key belongs to an expected party, when signing occurred, or legal validity.
- Verifiers must obtain the public key and confirm its SHA-256 fingerprint through an independent trusted channel. A public key bundled with a file or signature must not be treated as identity proof.
- Filenames, timestamps, and external metadata are not authenticated unless they are explicitly part of the signed file bytes.
- Detached signatures do not encrypt files and do not modify the original file.
- Key containers rely on the password strength model of CIPHEREX v1: anyone with the `.cipherex` file can attempt offline password guessing; strong unique passphrases are required, and forgotten passwords cannot be recovered.
- JavaScript/Web Crypto cannot guarantee physical RAM erasure; temporary buffers are zeroed best-effort only.
- No independent third-party cryptographic audit has been performed.

## Interoperability & Verification

- **Independent Node.js checks**: unit tests use `node:crypto` with `dsaEncoding: 'ieee-p1363'` in both directions (browser/engine signature verified by Node; Node signature verified by the browser engine), verify the known SPKI/fingerprint fixture, and independently decrypt the CIPHEREX v1 key container using Node `pbkdf2Sync` + `aes-256-gcm` to validate the PKCS#8 key structure, algorithm, and scalar.
- **Browser checks**: dedicated Playwright tests across Chromium, Firefox, and WebKit exercise key generation, fingerprinting, encrypted container decryption, detached signing/verification, empty/binary/Unicode files, exact `50 MiB` boundary, invalid vs malformed inputs, cancellation, navigation, zero external requests, no PDF/WASM loading for signing, and dedicated `sign.worker` execution.
- Benchmark and final verification results are recorded in [PHASE-09-REPORT.md](PHASE-09-REPORT.md).
