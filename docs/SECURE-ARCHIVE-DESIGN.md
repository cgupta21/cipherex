# CIPHEREX Secure Archive Design (Phase 07)

Version: `0.7.0` (Owner-Verified: 178/178 Combined Local Coverage), hardened in `0.11.0` (Phase 11)

## Architecture & Container Compatibility

- **Pipeline**:
  - **Create**: Multiple flat files -> validated standard ZIP (`fflate@0.8.4`) -> existing CIPHEREX v1 `AES-256-GCM` encryption (`PBKDF2-HMAC-SHA-256`, `600,000` iterations) -> `archive.cipherex`.
  - **Open**: `archive.cipherex` -> authenticated `AES-256-GCM` decryption -> Central Directory pre-validation -> bounded streaming extraction -> individual file downloads + optional decrypted `archive.zip`.
- **Format Note**: Encrypted archives are standard `.cipherex` v1 containers wrapping a ZIP payload (`archive.zip`); they are **not** AES-encrypted ZIP files and never support legacy ZipCrypto.

## Dependency Selection

- **`fflate@0.8.4`** (MIT License, zero transitive dependencies, exact version pinned): Selected for its small footprint, browser-native ES module support, and streaming `Unzip` callback architecture that enables byte-count enforcement during decompression (remediating `GHSA-px8p-9vwx-vf98`).

## Limits & Extraction Safeguards

- **Max Entries**: `20` flat files.
- **Max Combined Original / Extracted Data**: `40 MiB` (`41,943,040` bytes).
- **Max Plaintext ZIP Size**: `50 MiB` (`52,428,800` bytes, matching CIPHEREX v1).
- **Rejected Structures**: Path traversal (`..`, `/`, `\`), drive prefixes (`C:`), control/BiDi characters, duplicate/case-colliding filenames (including Unicode NFC-normalized collisions), symbolic links (`0o120000`) & special Unix files, directory entries, encrypted ZIP entries (`gpFlag & 0x01` / `0x40`), ZIP64, multi-volume archives, CRC-32 mismatches, decompression bombs, and recursive nested archive extraction.
- **Entry Map Safety (Phase 11)**: ZIP creation uses a null-prototype map (`Object.create(null)`) so entries named `__proto__` cannot mutate the prototype chain or be silently dropped by `fflate`; duplicate/case-collision checks normalize names with Unicode NFC in both creation and inspection. Regression tests cover `__proto__` round-trip and NFC/NFD duplicate rejection.
