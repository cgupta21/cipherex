import { createAppError } from '../core/errors.js';

export const MAX_HASH_FILE_BYTES = 50 * 1024 * 1024; // 50 MiB
export const MAX_HASH_TEXT_BYTES = 5 * 1024 * 1024; // 5 MiB UTF-8

export const HASH_ALGORITHMS = Object.freeze({
  'SHA-256': Object.freeze({ id: 'SHA-256', bits: 256, hexLength: 64 }),
  'SHA-384': Object.freeze({ id: 'SHA-384', bits: 384, hexLength: 96 }),
  'SHA-512': Object.freeze({ id: 'SHA-512', bits: 512, hexLength: 128 }),
});

export const DEFAULT_HASH_ALGORITHM = 'SHA-256';
export const ALLOWED_HASH_ALGORITHMS = Object.freeze(Object.keys(HASH_ALGORITHMS));

const textEncoder = new TextEncoder();

/**
 * Validate a hash algorithm identifier against the strict allowlist.
 * @param {string} algorithm
 * @returns {'SHA-256'|'SHA-384'|'SHA-512'}
 */
export function assertSupportedHashAlgorithm(algorithm) {
  if (typeof algorithm !== 'string' || !Object.hasOwn(HASH_ALGORITHMS, algorithm)) {
    throw createAppError(
      'UNSUPPORTED_ALGORITHM',
      'Unsupported hash algorithm. Allowed: SHA-256, SHA-384, SHA-512.'
    );
  }
  return algorithm;
}

/**
 * Validate and deduplicate a non-empty list of hash algorithms.
 * @param {string[]} algorithms
 * @returns {string[]}
 */
export function normalizeAlgorithmList(algorithms) {
  if (!Array.isArray(algorithms) || algorithms.length === 0) {
    throw createAppError('UNSUPPORTED_ALGORITHM', 'Select at least one hash algorithm.');
  }
  const unique = [];
  for (const alg of algorithms) {
    const valid = assertSupportedHashAlgorithm(alg);
    if (!unique.includes(valid)) {
      unique.push(valid);
    }
  }
  return unique;
}

/**
 * Encode text as exact UTF-8 bytes without trimming or Unicode normalization.
 * @param {string} text
 * @returns {Uint8Array}
 */
export function encodeHashTextUtf8(text) {
  if (typeof text !== 'string') {
    throw createAppError('INVALID_INPUT', 'Text input must be a string.');
  }
  const encoded = textEncoder.encode(text);
  if (encoded.byteLength > MAX_HASH_TEXT_BYTES) {
    throw createAppError(
      'TEXT_TOO_LARGE',
      `Text input exceeds the ${MAX_HASH_TEXT_BYTES / (1024 * 1024)} MiB UTF-8 limit.`
    );
  }
  return encoded;
}

/**
 * Convert raw digest bytes into lowercase hexadecimal string.
 * @param {ArrayBuffer|Uint8Array} buffer
 * @returns {string}
 */
export function bufferToHex(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let hex = '';
  for (let i = 0; i < bytes.byteLength; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Validate an expected hexadecimal checksum for the chosen algorithm.
 * Accepts uppercase or lowercase hexadecimal; trims outer whitespace only.
 * @param {string} checksum
 * @param {string} algorithm
 * @returns {string} normalized lowercase hexadecimal checksum
 */
export function validateExpectedChecksum(checksum, algorithm) {
  const validAlg = assertSupportedHashAlgorithm(algorithm);
  const expectedLen = HASH_ALGORITHMS[validAlg].hexLength;
  if (typeof checksum !== 'string') {
    throw createAppError('INVALID_CHECKSUM', 'Expected checksum is required.');
  }
  const trimmed = checksum.trim();
  if (trimmed.length === 0) {
    throw createAppError('INVALID_CHECKSUM', 'Expected checksum is required.');
  }
  if (!/^[0-9a-fA-F]+$/.test(trimmed)) {
    throw createAppError(
      'INVALID_CHECKSUM',
      'Expected checksum must contain only hexadecimal characters (0-9, a-f).'
    );
  }
  if (trimmed.length !== expectedLen) {
    throw createAppError(
      'INVALID_CHECKSUM',
      `Expected ${validAlg} checksum must be exactly ${expectedLen} hexadecimal characters (got ${trimmed.length}).`
    );
  }
  return trimmed.toLowerCase();
}

/**
 * Constant-time comparison for equal-length lowercase hexadecimal strings.
 * @param {string} a
 * @param {string} b
 * @returns {boolean}
 */
export function constantTimeHexEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Compute a single cryptographic digest using native Web Crypto subtle.digest().
 * @param {ArrayBuffer|Uint8Array} data
 * @param {string} algorithm
 * @returns {Promise<string>} lowercase hex digest
 */
export async function computeDigestHex(data, algorithm = DEFAULT_HASH_ALGORITHM) {
  const validAlg = assertSupportedHashAlgorithm(algorithm);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.digest !== 'function') {
    throw createAppError(
      'CRYPTO_UNAVAILABLE',
      'Web Crypto subtle.digest() is unavailable in this browser context.'
    );
  }
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  if (view.byteLength > MAX_HASH_FILE_BYTES) {
    throw createAppError('FILE_TOO_LARGE', 'Input exceeds the 50 MiB hashing limit.');
  }
  const digestBuffer = await subtle.digest(validAlg, view);
  return bufferToHex(digestBuffer);
}

/**
 * Compute one or more digests sequentially over the same input buffer without duplicating it.
 * @param {ArrayBuffer|Uint8Array} data
 * @param {string[]} algorithms
 * @returns {Promise<Array<{ algorithm: string, hex: string }>>}
 */
export async function computeMultipleDigests(data, algorithms) {
  const list = normalizeAlgorithmList(algorithms);
  const results = [];
  for (const alg of list) {
    const hex = await computeDigestHex(data, alg);
    results.push({ algorithm: alg, hex });
  }
  return results;
}
