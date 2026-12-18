/**
 * Shared lightweight constants for CIPHEREX Phase 09 Digital Signatures.
 * Safe to import from UI modules without pulling in cryptographic code.
 */

export const SIGNATURE_ALGORITHM_LABEL = 'ECDSA P-256 / SHA-256';
export const SIGNATURE_CURVE_LABEL = 'P-256 (prime256v1)';
export const SIGNATURE_FORMAT_LABEL = 'Detached IEEE P1363 ECDSA signature (64 bytes, raw r||s)';
export const SIGNATURE_BYTES = 64;
export const MAX_SIGNING_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB signing limit
export const MAX_PRIVATE_KEY_CONTAINER_BYTES = 64 * 1024;
export const MAX_PUBLIC_KEY_BYTES = 16 * 1024;
export const MAX_SIGNATURE_INPUT_BYTES = 1024;
export const MAX_PKCS8_BYTES = 4096;

export const PUBLIC_KEY_FILENAME = 'cipherex-signing-public-key.pem';
export const ENCRYPTED_PRIVATE_KEY_FILENAME = 'cipherex-signing-private-key-encrypted.cipherex';
export const PRIVATE_KEY_CONTAINER_METADATA_NAME = 'cipherex-signing-private-key.pkcs8';

export const SIGNATURE_REPORT_ALGORITHM = SIGNATURE_ALGORITHM_LABEL;
export const SIGNATURE_REPORT_FORMAT = SIGNATURE_FORMAT_LABEL;
