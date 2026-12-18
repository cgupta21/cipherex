/**
 * Pure text report formatting for detached digital-signature verification.
 * Never includes passwords, private key material, or claim of signer identity.
 */

import { SIGNATURE_REPORT_ALGORITHM, SIGNATURE_REPORT_FORMAT } from './signature-constants.js';

export { SIGNATURE_REPORT_ALGORITHM, SIGNATURE_REPORT_FORMAT };

/**
 * Format a signature verification report as plain text.
 * @param {object} params
 * @param {boolean} params.valid
 * @param {string} params.fileName
 * @param {number} params.fileSize
 * @param {string} params.fingerprint SHA-256 hex of DER SPKI public key
 * @param {number} [params.signatureBytes]
 * @returns {string}
 */
export function formatSignatureVerificationReport({
  valid,
  fileName,
  fileSize,
  fingerprint,
  signatureBytes = 64,
}) {
  const verdict = valid ? 'VALID' : 'INVALID';
  return [
    'CIPHEREX Digital Signature Verification Report',
    `Result: ${verdict}`,
    `Algorithm: ${SIGNATURE_REPORT_ALGORITHM}`,
    `Signature Format: ${SIGNATURE_REPORT_FORMAT}`,
    `Original File: ${fileName}`,
    `File Size: ${fileSize} bytes`,
    `Signature Size: ${signatureBytes} bytes`,
    'Public Key Format: SPKI PEM',
    `Public Key SHA-256 Fingerprint (SPKI DER): ${fingerprint}`,
    'Verification Scope: Exact original file bytes only',
    '',
    valid
      ? 'Meaning: The detached signature matches the original file bytes and the selected public key. This proves possession of the corresponding private key and integrity of the file bytes.'
      : 'Meaning: The detached signature does NOT match the original file bytes and the selected public key. The file, signature, or public key may differ or have been modified.',
    '',
    'Important limitations:',
    '- VALID does not prove identity, ownership, key trustworthiness, or when the file was signed.',
    '- Trust the public key fingerprint only after verifying it through an independent trusted channel. A public key bundled with a file or signature is not identity proof.',
    '- Filenames, timestamps, and metadata are not authenticated unless explicitly included in the signed file bytes.',
    '- Detached signatures do not encrypt files and do not modify the original file.',
    '- This is not an X.509, CMS, PAdES, OpenPGP, or certificate signature. No certificate, trusted timestamp, identity verification, or legal guarantee is provided.',
    '- This report never contains private keys or passwords.',
    '',
  ].join('\n');
}
