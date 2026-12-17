# CIPHEREX Encrypted File Format v1 (`.cipherex`)

Version: `1` (`0x01`)

## Design Goals

- Deterministic big-endian binary framing.
- Authenticated public header via AES-GCM Additional Authenticated Data (AAD).
- Zero plaintext filename or MIME metadata leakage in the public header.
- Strict pre-KDF validation of magic, version, algorithm, KDF, flags, iteration count, and container bounds.

## Binary Layout

| Byte Offset | Length    | Type        | Field                      | Value / Description                           |
| ----------- | --------- | ----------- | -------------------------- | --------------------------------------------- |
| `0..7`      | `8 B`     | ASCII       | Magic                      | `"CIPHEREX"` (`0x43 49 50 48 45 52 45 58`)    |
| `8`         | `1 B`     | `uint8`     | Format Version             | `0x01` (strictly v1)                          |
| `9`         | `1 B`     | `uint8`     | Algorithm ID               | `0x01` (`AES-256-GCM`, 128-bit tag)           |
| `10`        | `1 B`     | `uint8`     | KDF ID                     | `0x01` (`PBKDF2-HMAC-SHA-256`)                |
| `11`        | `1 B`     | `uint8`     | Reserved Flags             | `0x00` (must be `0x00` in v1)                 |
| `12..15`    | `4 B`     | `uint32 BE` | PBKDF2 Iterations          | `600000` (`0x000927C0`)                       |
| `16..31`    | `16 B`    | `bytes`     | Salt                       | `crypto.getRandomValues(new Uint8Array(16))`  |
| `32..43`    | `12 B`    | `bytes`     | Initialization Vector (IV) | `crypto.getRandomValues(new Uint8Array(12))`  |
| `44..end`   | `>= 22 B` | `bytes`     | Ciphertext + Auth Tag      | AES-256-GCM output (ciphertext + 16-byte tag) |

Total Public Header Length: **44 bytes** (`0..43`).

## Inner Authenticated Payload (Plaintext before AES-GCM)

| Byte Offset            | Length        | Type        | Field           | Description                                                                  |
| ---------------------- | ------------- | ----------- | --------------- | ---------------------------------------------------------------------------- |
| `0..3`                 | `4 B`         | `uint32 BE` | Metadata Length | UTF-8 JSON byte length (`1 .. 16,384` bytes)                                 |
| `4..(4 + metaLen - 1)` | `metaLen B`   | UTF-8 JSON  | File Metadata   | `{ "name": string, "type": string, "size": number, "lastModified": number }` |
| `(4 + metaLen)..end`   | `0 .. 50 MiB` | `bytes`     | File Bytes      | Exact original file bytes (`0` to `52,428,800` bytes)                        |

## Size Bounds & Privacy Note

- **Minimum valid container**: `44 + 4 + 2 + 16 = 66 bytes`.
- **Maximum plaintext file**: `50 MiB` (`52,428,800` bytes).
- **Maximum metadata**: `16 KiB` (`16,384` bytes).
- **Maximum valid container**: `52,445,248` bytes.
- **Size leakage disclosure**: AES-GCM is a stream-like authenticated cipher without padding; `.cipherex` container length reveals the approximate original file size (plus `44` bytes header, `16` bytes tag, `4` bytes metadata length, and serialized metadata JSON length).

## Format Compatibility Verification

- Verified bidirectionally against an independent `node:crypto` implementation (`tests/fixtures/cipherex-v1-node-fixture.json`), confirming identical PBKDF2-HMAC-SHA-256 key derivation, 44-byte AAD header framing, AES-256-GCM encryption/tag verification, and inner metadata encoding.

## Validation & Rejection Rules

1. Reject containers `< 44` bytes or `> 52,445,248` bytes before reading/deriving keys.
2. Reject unknown magic, unsupported version (`!= 0x01`), unsupported algorithm (`!= 0x01`), unsupported KDF (`!= 0x01`), non-zero flags (`!= 0x00`), or any iteration count `!= 600000` before running PBKDF2.
3. Pass the exact `44`-byte public header (`0..43`) as `additionalData` to `AES-GCM`.
4. On any authentication failure (wrong password, modified header, modified ciphertext, or modified tag), return `"Incorrect password or the encrypted file has been modified."` without returning partial plaintext.
