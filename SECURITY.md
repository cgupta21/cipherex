# CIPHEREX Security Policy

CIPHEREX is a privacy-first, client-side file security application. This policy
describes how security issues are handled and what is in scope for reports.

## Supported Versions

| Version | Status                  |
| ------- | ----------------------- |
| 1.0.x   | Security fixes accepted |
| 0.11.x  | Superseded              |
| < 0.11  | End of life             |

Only the latest published `main` branch and the production deployment at
https://cipherex.pages.dev/ are supported.

The v1.0.1 maintenance patch addresses six independently reproduced findings
from AI-assisted verification. See [independent verification](docs/INDEPENDENT-VERIFICATION-REPORT.md)
and [v1.0.1 maintenance report](docs/V1.0.1-MAINTENANCE-REPORT.md) for scope and results.

## Reporting a Vulnerability

Please use GitHub's private vulnerability reporting for this repository:

- https://github.com/cgupta21/cipherex/security/advisories/new

If private reporting is unavailable, open a minimal public issue asking the
maintainer to enable a private channel **without** including exploit details,
secrets, or user data. Do not publish proof-of-concept code or sensitive
findings publicly before a fix or coordinated disclosure is agreed.

No dedicated security email address is currently published; please do not send
unsolicited reports to addresses that are not listed in this document or in the
repository profile.

Please include, when possible:

- Affected version, commit, browser/OS, and deployment URL.
- A clear description of the issue and the security property affected.
- Minimal reproduction steps or a synthetic, non-sensitive test case.
- Potential impact and any known mitigations.
- Whether you intend to disclose publicly and any planned timeline.

Do **not** include real user files, passwords, private keys, or other sensitive
data in a report. Synthetic fixtures are preferred.

## What to Expect

This is a small, maintainer-led open-source project. Reports are reviewed on a
best-effort basis. The maintainer will aim to acknowledge receipt, validate the
finding, agree on a remediation and disclosure plan, and credit reporters who
wish to be acknowledged. No bug bounty or monetary compensation is offered.

## Scope

In scope:

- The application source in this repository (`src/`, `public/`, `index.html`,
  build configuration) and the production static deployment.
- Cryptographic handling of `.cipherex` v1 containers, ECDSA P-256 signatures,
  PDF protection/unlocking, metadata removal, permanent redaction, secure
  archives/batch processing, password generation, and hashing.
- Service worker, offline cache security, PWA update handoff, CSP/security
  headers, DOM/XSS handling, storage/privacy boundaries, and dependency/supply
  chain integrity.
- Documentation claims that materially misstate security properties.

Out of scope or generally not treated as vulnerabilities:

- Attacks requiring a compromised device, privileged browser extension,
  compromised browser, or control of the hosting provider that serves
  different application code.
- Loss of data or keys caused solely by a forgotten password, cleared browser
  storage, or browser eviction of offline caches.
- The inherent offline-guessing risk of password-protected files and the
  inability of JavaScript/WebAssembly to guarantee physical RAM erasure.
- Missing features, cosmetic issues, or reports against third-party browsers
  that are not reproducible in a supported current browser.
- Resource-exhaustion testing against the shared production site. Use a local
  build and synthetic fixtures for any adversarial testing.

## Disclosure and Audit Status

CIPHEREX Phase 11 (`v0.11.0`) included an **AI-assisted internal security
audit** documented in `docs/SECURITY-AUDIT-REPORT.md` and
`docs/SECURITY-FINDINGS.md`. This was not an independent third-party
certification or penetration test. CIPHEREX makes no claim of being
vulnerability-free. Areas recommended for independent human/third-party review
are listed in the audit report.
