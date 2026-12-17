# CIPHEREX Batch Processing Design (Phase 07)

Version: `0.7.0` (Owner-Verified: 178/178 Combined Local Coverage)

## Supported Operations & Limits

- **Supported Operations**: `File Encryption`, `File Decryption`, `Metadata Removal`, and `Hash Generation` (one operation per batch, reusing existing workers: `crypto.worker.js`, `metadata.worker.js`, `hash.worker.js`). QPDF WASM is only loaded when a PDF is processed under `Metadata Removal`.
- **Queue Limits**: Maximum `20` files, maximum `100 MiB` combined input, plus existing per-operation limits (`50 MiB` encryption/hashing, `25 MiB` metadata removal).
- **Retained Output Limit**: `80 MiB` aggregate retained output allocation in browser memory.

## Execution & Output Semantics

- **Sequential Execution**: Files are processed one at a time in `src/ui/batch-workspace.js` to bound memory and keep the UI responsive.
- **Fresh Crypto Per File**: Batch encryption generates an independent random `16`-byte salt and `12`-byte IV per file.
- **Deterministic Deduplication**: Duplicate output filenames are renamed deterministically (`file (1).ext`, `file (2).ext`) so outputs never overwrite one another.
- **Partial Failures & Cancellation**: Failed items record per-file errors without aborting remaining items; overall batch status explicitly reports partial failures and supports `Retry failed`. Cancelling terminates the active worker and marks remaining `Pending` items `Cancelled`.
- **ZIP Packaging**: Successful binary outputs (when `<= 20` files and `<= 40 MiB` raw) can be downloaded as `cipherex-batch-outputs.zip`, with an explicit warning when outputs are unencrypted or decrypted.
