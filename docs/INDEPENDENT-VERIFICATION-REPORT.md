# CIPHEREX Independent AI-Assisted Verification

Verification date: 2026-12-19. Baseline: v1.0.0, release commit
`d8267a846766559f663aa49ab31ae91bea4e210e`, main commit
`524a18ad92844738b5a46a26da0dda2601b8a6c2`. This was an independent
AI-assisted source and functional review. It does not constitute professional
third-party security certification or exhaustive penetration testing.

## Original release verification

The annotated v1.0.0 tag, published release, remote main parity and initially
clean working tree were verified. The latest main commit changed README only.
The published production build `2fe8277979aa2bf2` matched the original local
build, with 216 assets and 8,034,784 bytes.

| Check                                | Original result            | Elapsed time |
| ------------------------------------ | -------------------------- | ------------ |
| Unit and integration                 | 142/142                    | 7.92 s       |
| Local Chromium, Firefox, WebKit      | 44/44 each (132/132)       | 102.96 s     |
| Production Chromium, Firefox, WebKit | 12/12 each (36/36)         | 82.12 s      |
| Combined                             | 310/310                    |              |
| Prettier                             | Passed                     | 5.77 s       |
| ESLint                               | Passed                     | 5.37 s       |
| Vite build                           | Passed                     | 9.37 s       |
| npm audit                            | 0 reported vulnerabilities | 2.20 s       |
| git diff --check                     | Passed                     |              |

All 12 tools were active. The verification covered container authentication,
Node.js interoperability, PDF security, metadata removal, signing, destructive
redaction, hash and integrity verification, password entropy, archive traversal,
batch isolation, worker cancellation and storage privacy. All 12 historical
Phase 11 remediations were revisited. Additional findings were discovered despite
the passing suite.

## Confirmed independent findings

No Critical or High findings were confirmed. Three Medium and three Low
findings were reproduced in isolated local environments using synthetic data.

| ID    | Severity | Source and reproduction                                                                                                                                                                                                 | v1.0.1 correction and regression                                                                                                                                                                                          |
| ----- | -------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FV-01 | Medium   | `public/sw.js`: prepared 216 assets, disconnected Chromium, stopped its service worker and reloaded. Original reload failed with `net::ERR_FAILED` because the manifest was only held in memory.                        | Build embeds the exact manifest; Chromium offline E2E forces a worker stop before reload and all-12-tool execution.                                                                                                       |
| FV-02 | Medium   | `public/sw.js`, `src/ui/offline-ui.js`: one tab signaled an active operation and another queried status. The original status changed from true to false after worker restart.                                           | Persist per-client active markers, check live windows, reconcile closed client markers and keep update/clear gates. Unit tests cover restart, multi-client independence and closed-client cleanup.                        |
| FV-03 | Medium   | `src/archive/zip-engine.js`: a 42,073-byte ZIP declared one extracted byte yet contained 41 MiB of compressed zeros. Rejection occurred after an observed increase of approximately 64.5 MiB in ArrayBuffer allocation. | Feed synchronous extraction in 4 KiB compressed chunks and stop on the first confirmed bound violation. A regression asserts bounded inflater input and early exit.                                                       |
| FV-04 | Low      | `public/sw.js`: deliberately altered cached CSS was returned with status 200 while offline. A corrupt current-build cache could bypass runtime integrity checking.                                                      | Revalidate current-build cached bytes, MIME and size using manifest SHA-256. Delete corrupt entries, use another valid copy or verified recovery. Test rejects tampered offline cache with HTTP 504.                      |
| FV-05 | Low      | `src/crypto/cipherex-v1.js`: an authenticated payload decoder accepted 52,428,801 plaintext bytes even though the documented maximum is 52,428,800.                                                                     | Reject oversized plaintext before copying it. Exact 50 MiB and over-limit regressions cover the boundary.                                                                                                                 |
| FV-06 | Low      | `src/pdf/qpdf-engine.js`: a valid 127-byte opening password failed because the appended wrong-password probe was truncated to the original effective password. Embedded null characters can truncate C-style arguments. | Use an independent 32-character ASCII probe distinct from both passwords, explicitly reject null characters and require actual invalid-password errors. Test exact 127-byte ASCII and multibyte user and owner passwords. |

The QPDF 12.4.3 implementation treats AES-256 passwords as UTF-8 bytes, with
no Unicode normalization performed by QPDF itself. With explicit input byte
bounds and null rejection, a distinct ASCII verification password cannot be
truncated to either accepted password. The verification must still demonstrate
rejection by QPDF. See [QPDF Unicode password documentation](https://qpdf.readthedocs.io/en/12.4/cli.html#unicode-passwords).

## Scope and residual risks

The six findings were corrected locally and re-tested. The original tag and
historical release report remain preserved. See
[v1.0.1 maintenance release report](V1.0.1-MAINTENANCE-REPORT.md) for the final
release verification results.

Legacy retained caches are isolated by versioned cache names, used only for
non-navigation resources absent from the current manifest, and do not provide
an independently persisted historical manifest for rehashing those old assets.
Other residual risks include compromised browsers or hosts, browser-managed
eviction, offline password guessing, best-effort memory clearing, untrusted
signer identity and the absence of exhaustive parser fuzzing.
