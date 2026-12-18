/**
 * CIPHEREX Phase 09 Digital Signature Engine.
 *
 * Native Web Crypto only:
 * - ECDSA over NIST P-256 with SHA-256.
 * - Detached IEEE P1363 raw 64-byte signatures (r || s, 32 bytes each).
 * - Public keys: strict SPKI DER imported/exported as PEM.
 * - Private keys: strict PKCS#8 DER protected inside a standard authenticated
 *   CIPHEREX v1 `.cipherex` container when stored by the workspace.
 *
 * No custom cryptographic primitives are implemented here. Manual DER/PEM
 * parsing exists only for strict structural validation and fingerprinting of
 * keys before they are handed to native Web Crypto.
 */

import { createAppError } from '../core/errors.js';
import {
  clearBuffer,
  decryptFileV1,
  encryptFileV1,
  requireWebCrypto,
} from '../crypto/cipherex-v1.js';
import {
  MAX_PKCS8_BYTES,
  MAX_PRIVATE_KEY_CONTAINER_BYTES,
  MAX_PUBLIC_KEY_BYTES,
  MAX_SIGNATURE_INPUT_BYTES,
  MAX_SIGNING_FILE_BYTES,
  PRIVATE_KEY_CONTAINER_METADATA_NAME,
  SIGNATURE_ALGORITHM_LABEL,
  SIGNATURE_BYTES,
  SIGNATURE_CURVE_LABEL,
  SIGNATURE_FORMAT_LABEL,
} from './signature-constants.js';

export {
  MAX_PKCS8_BYTES,
  MAX_PRIVATE_KEY_CONTAINER_BYTES,
  MAX_PUBLIC_KEY_BYTES,
  MAX_SIGNATURE_INPUT_BYTES,
  MAX_SIGNING_FILE_BYTES,
  PRIVATE_KEY_CONTAINER_METADATA_NAME,
  SIGNATURE_ALGORITHM_LABEL,
  SIGNATURE_BYTES,
  SIGNATURE_CURVE_LABEL,
  SIGNATURE_FORMAT_LABEL,
};

const textDecoder = new TextDecoder('utf-8', { fatal: true });

// DER encodings of the exact OIDs accepted for ECDSA P-256 SPKI/PKCS#8 keys.
const OID_EC_PUBLIC_KEY = Object.freeze([
  0x2a,
  0x86,
  0x48,
  0xce,
  0x3d,
  0x02,
  0x01, // 1.2.840.10045.2.1
]);
const OID_PRIME256V1 = Object.freeze([
  0x2a,
  0x86,
  0x48,
  0xce,
  0x3d,
  0x03,
  0x01,
  0x07, // 1.2.840.10045.3.1.7
]);

// Order n of NIST P-256 (FIPS 186-4): valid ECDSA scalars are in [1, n - 1].
const P256_ORDER = Object.freeze([
  0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
  0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
]);

const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

function fail(code, userMessage) {
  throw createAppError(code, userMessage);
}

function isUint8Array(value) {
  return (
    value instanceof Uint8Array ||
    (ArrayBuffer.isView(value) && value.constructor?.name === 'Uint8Array')
  );
}

function bytesEqual(a, b) {
  if (!a || !b || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

function encodeBase64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += BASE64_ALPHABET[(triple >>> 18) & 0x3f];
    out += BASE64_ALPHABET[(triple >>> 12) & 0x3f];
    out += i + 1 < bytes.length ? BASE64_ALPHABET[(triple >>> 6) & 0x3f] : '=';
    out += i + 2 < bytes.length ? BASE64_ALPHABET[triple & 0x3f] : '=';
  }
  return out;
}

function decodeBase64Strict(encoded) {
  if (!encoded || encoded.length % 4 !== 0) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM contains invalid base64 data.');
  }
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(encoded)) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM contains invalid base64 characters.');
  }
  const padding = encoded.endsWith('==') ? 2 : encoded.endsWith('=') ? 1 : 0;
  const dataLength = (encoded.length / 4) * 3 - padding;
  if (dataLength <= 0) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM is empty.');
  }

  const output = new Uint8Array(dataLength);
  let outPos = 0;
  for (let i = 0; i < encoded.length; i += 4) {
    const c0 = BASE64_ALPHABET.indexOf(encoded[i]);
    const c1 = BASE64_ALPHABET.indexOf(encoded[i + 1]);
    const c2Char = encoded[i + 2];
    const c3Char = encoded[i + 3];
    const c2 = c2Char === '=' ? 0 : BASE64_ALPHABET.indexOf(c2Char);
    const c3 = c3Char === '=' ? 0 : BASE64_ALPHABET.indexOf(c3Char);
    if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
      fail('INVALID_PUBLIC_KEY', 'Public key PEM contains invalid base64 data.');
    }
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
    if (outPos < dataLength) output[outPos++] = (triple >>> 16) & 0xff;
    if (outPos < dataLength) output[outPos++] = (triple >>> 8) & 0xff;
    if (outPos < dataLength) output[outPos++] = triple & 0xff;
  }

  // Reject non-canonical padding bits and malformed padding placements.
  if (encodeBase64(output) !== encoded) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM contains non-canonical base64 data.');
  }
  return output;
}

function decodePemText(input) {
  if (isUint8Array(input)) {
    if (input.byteLength > MAX_PUBLIC_KEY_BYTES) {
      fail('PUBLIC_KEY_TOO_LARGE', 'Public key file exceeds the 16 KiB limit.');
    }
    if (input.byteLength === 0) {
      fail('INVALID_PUBLIC_KEY', 'Public key PEM file is empty.');
    }
    try {
      return textDecoder.decode(input);
    } catch {
      fail('INVALID_PUBLIC_KEY', 'Public key PEM must be valid UTF-8 text.');
    }
  }
  if (typeof input === 'string') {
    if (new TextEncoder().encode(input).byteLength > MAX_PUBLIC_KEY_BYTES) {
      fail('PUBLIC_KEY_TOO_LARGE', 'Public key file exceeds the 16 KiB limit.');
    }
    if (input.length === 0) {
      fail('INVALID_PUBLIC_KEY', 'Public key PEM file is empty.');
    }
    return input;
  }
  fail('INVALID_PUBLIC_KEY', 'Public key must be provided as PEM text.');
}

/**
 * Parse and strictly decode a single SPKI PEM public key.
 * Rejects PKCS#7, certificate, EC PUBLIC KEY, private key, and multi-block PEM.
 * @param {Uint8Array|string} input
 * @returns {Uint8Array} SPKI DER bytes
 */
export function parsePublicKeyPem(input) {
  const text = decodePemText(input);
  if (text.includes('\u0000')) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM contains invalid binary data.');
  }
  const lines = text
    .replace(/\r\n?/g, '\n')
    .trim()
    .split('\n')
    .map((line) => line.trim());

  if (lines.length < 3 || !lines[0] || !lines[lines.length - 1]) {
    fail('INVALID_PUBLIC_KEY', 'Public key must be a PEM file with a public key block.');
  }
  if (lines[0] !== '-----BEGIN PUBLIC KEY-----') {
    fail(
      'UNSUPPORTED_PUBLIC_KEY_FORMAT',
      'Public key must be an SPKI PEM file beginning with -----BEGIN PUBLIC KEY-----.'
    );
  }
  if (lines[lines.length - 1] !== '-----END PUBLIC KEY-----') {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM block is missing its END PUBLIC KEY marker.');
  }

  const bodyLines = lines.slice(1, -1);
  if (bodyLines.length === 0 || bodyLines.some((line) => line.length === 0)) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM block is empty or contains blank lines.');
  }
  if (bodyLines.some((line) => line.includes('-----'))) {
    fail('INVALID_PUBLIC_KEY', 'Public key PEM must contain exactly one public key block.');
  }

  const spkiDer = decodeBase64Strict(bodyLines.join(''));
  validateSpkiDer(spkiDer);
  return spkiDer;
}

/**
 * Format SPKI DER bytes as canonical PEM.
 * @param {Uint8Array} spkiDer
 * @returns {string}
 */
export function formatPublicKeyPem(spkiDer) {
  validateSpkiDer(spkiDer);
  const base64 = encodeBase64(spkiDer);
  const lines = [];
  for (let i = 0; i < base64.length; i += 64) {
    lines.push(base64.slice(i, i + 64));
  }
  return `-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n`;
}

function derError(code = 'INVALID_PUBLIC_KEY', message = 'Public key DER structure is malformed.') {
  fail(code, message);
}

function readDerElement(bytes, offset, limit, expectedTag, errorCode, errorMessage) {
  if (offset >= limit) derError(errorCode, errorMessage);
  const tag = bytes[offset];
  if ((tag & 0x1f) === 0x1f) derError(errorCode, errorMessage);
  if (expectedTag !== undefined && tag !== expectedTag) derError(errorCode, errorMessage);

  let pos = offset + 1;
  if (pos >= limit) derError(errorCode, errorMessage);
  const firstLengthByte = bytes[pos++];
  let length;

  if (firstLengthByte < 0x80) {
    length = firstLengthByte;
  } else {
    const lengthBytes = firstLengthByte & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 2 || pos + lengthBytes > limit) {
      derError(errorCode, errorMessage);
    }
    if (bytes[pos] === 0) derError(errorCode, errorMessage);
    length = 0;
    for (let i = 0; i < lengthBytes; i++) {
      length = (length << 8) | bytes[pos++];
    }
    if (length < 0x80) derError(errorCode, errorMessage);
  }

  if (length > limit - pos) derError(errorCode, errorMessage);
  return {
    tag,
    start: offset,
    valueStart: pos,
    valueEnd: pos + length,
    end: pos + length,
  };
}

function readDerVersion(bytes, offset, limit, expectedVersion, errorCode, errorMessage) {
  const elem = readDerElement(bytes, offset, limit, 0x02, errorCode, errorMessage);
  if (elem.valueEnd - elem.valueStart !== 1 || bytes[elem.valueStart] !== expectedVersion) {
    derError(errorCode, errorMessage);
  }
  return elem;
}

function readAlgorithmIdentifier(bytes, offset, limit, errorCode, errorMessage) {
  const seq = readDerElement(bytes, offset, limit, 0x30, errorCode, errorMessage);
  const algOid = readDerElement(bytes, seq.valueStart, seq.valueEnd, 0x06, errorCode, errorMessage);
  if (
    algOid.start !== seq.valueStart ||
    !bytesEqual(bytes.subarray(algOid.valueStart, algOid.valueEnd), OID_EC_PUBLIC_KEY)
  ) {
    fail(
      'UNSUPPORTED_KEY_ALGORITHM',
      'Unsupported key algorithm. Only ECDSA P-256 keys are supported.'
    );
  }
  const curveOid = readDerElement(bytes, algOid.end, seq.valueEnd, 0x06, errorCode, errorMessage);
  if (!bytesEqual(bytes.subarray(curveOid.valueStart, curveOid.valueEnd), OID_PRIME256V1)) {
    fail(
      'UNSUPPORTED_KEY_ALGORITHM',
      'Unsupported EC curve. Only ECDSA P-256 (prime256v1) keys are supported.'
    );
  }
  if (curveOid.end !== seq.valueEnd) {
    derError(errorCode, errorMessage);
  }
  return { seq, curveOid };
}

function validateUncompressedPoint(bytes, start, end, errorCode, errorMessage) {
  if (end - start !== 65 || bytes[start] !== 0x04) {
    derError(errorCode, errorMessage);
  }
  // Reject the point at infinity encoding and a wholly zero coordinate pair;
  // Web Crypto performs the full on-curve validation during importKey().
  let anyNonZero = false;
  for (let i = start + 1; i < end; i++) {
    if (bytes[i] !== 0) {
      anyNonZero = true;
      break;
    }
  }
  if (!anyNonZero) derError(errorCode, errorMessage);
}

function validateSpkiDer(spkiDer) {
  if (!isUint8Array(spkiDer)) {
    fail('INVALID_PUBLIC_KEY', 'Public key must be provided as DER bytes.');
  }
  if (spkiDer.byteLength > MAX_PUBLIC_KEY_BYTES) {
    fail('PUBLIC_KEY_TOO_LARGE', 'Public key file exceeds the 16 KiB limit.');
  }
  const code = 'INVALID_PUBLIC_KEY';
  const msg = 'Public key is not a valid ECDSA P-256 SPKI public key.';

  const outer = readDerElement(spkiDer, 0, spkiDer.byteLength, 0x30, code, msg);
  if (outer.start !== 0 || outer.end !== spkiDer.byteLength) derError(code, msg);

  const alg = readAlgorithmIdentifier(spkiDer, outer.valueStart, outer.valueEnd, code, msg);
  if (alg.seq.end >= outer.valueEnd) derError(code, msg);

  const bitString = readDerElement(spkiDer, alg.seq.end, outer.valueEnd, 0x03, code, msg);
  if (bitString.end !== outer.valueEnd) derError(code, msg);
  if (bitString.valueEnd - bitString.valueStart !== 66 || spkiDer[bitString.valueStart] !== 0) {
    derError(code, msg);
  }
  validateUncompressedPoint(spkiDer, bitString.valueStart + 1, bitString.valueEnd, code, msg);
}

function isPrivateScalarValid(bytes) {
  if (bytes.byteLength !== 32) return false;
  let anyNonZero = false;
  for (let i = 0; i < 32; i++) {
    if (bytes[i] !== 0) anyNonZero = true;
  }
  if (!anyNonZero) return false;

  // Big-endian compare against the P-256 group order n.
  for (let i = 0; i < 32; i++) {
    if (bytes[i] < P256_ORDER[i]) return true;
    if (bytes[i] > P256_ORDER[i]) return false;
  }
  return false; // scalar === n is invalid
}

function validatePkcs8Der(pkcs8Der) {
  const code = 'INVALID_PRIVATE_KEY';
  const msg =
    'The encrypted private key container does not hold a valid ECDSA P-256 PKCS#8 private key.';
  if (!isUint8Array(pkcs8Der)) fail(code, msg);
  if (pkcs8Der.byteLength > MAX_PKCS8_BYTES) {
    fail(code, 'Decrypted private key exceeds the supported PKCS#8 size.');
  }

  const outer = readDerElement(pkcs8Der, 0, pkcs8Der.byteLength, 0x30, code, msg);
  if (outer.start !== 0 || outer.end !== pkcs8Der.byteLength) derError(code, msg);

  const version = readDerVersion(pkcs8Der, outer.valueStart, outer.valueEnd, 0x00, code, msg);
  const alg = readAlgorithmIdentifier(pkcs8Der, version.end, outer.valueEnd, code, msg);

  const privateKeyOctet = readDerElement(pkcs8Der, alg.seq.end, outer.valueEnd, 0x04, code, msg);
  if (privateKeyOctet.end !== outer.valueEnd) derError(code, msg);

  const inner = readDerElement(
    pkcs8Der,
    privateKeyOctet.valueStart,
    privateKeyOctet.valueEnd,
    0x30,
    code,
    msg
  );
  if (inner.start !== privateKeyOctet.valueStart || inner.end !== privateKeyOctet.valueEnd) {
    derError(code, msg);
  }

  const innerVersion = readDerVersion(pkcs8Der, inner.valueStart, inner.valueEnd, 0x01, code, msg);
  const scalarOctet = readDerElement(pkcs8Der, innerVersion.end, inner.valueEnd, 0x04, code, msg);
  if (scalarOctet.valueEnd - scalarOctet.valueStart !== 32) derError(code, msg);
  const scalar = pkcs8Der.subarray(scalarOctet.valueStart, scalarOctet.valueEnd);
  if (!isPrivateScalarValid(scalar)) derError(code, msg);

  let pos = scalarOctet.end;
  let seenCurve = false;
  let seenPublic = false;
  while (pos < inner.valueEnd) {
    const tag = pkcs8Der[pos];
    if (tag === 0xa0 && !seenCurve && !seenPublic) {
      const wrapper = readDerElement(pkcs8Der, pos, inner.valueEnd, 0xa0, code, msg);
      const oid = readDerElement(pkcs8Der, wrapper.valueStart, wrapper.valueEnd, 0x06, code, msg);
      if (
        oid.start !== wrapper.valueStart ||
        oid.end !== wrapper.valueEnd ||
        !bytesEqual(pkcs8Der.subarray(oid.valueStart, oid.valueEnd), OID_PRIME256V1)
      ) {
        fail(
          'UNSUPPORTED_KEY_ALGORITHM',
          'Unsupported private key curve. Only ECDSA P-256 (prime256v1) is supported.'
        );
      }
      seenCurve = true;
      pos = wrapper.end;
    } else if (tag === 0xa1 && !seenPublic) {
      const wrapper = readDerElement(pkcs8Der, pos, inner.valueEnd, 0xa1, code, msg);
      const bitString = readDerElement(
        pkcs8Der,
        wrapper.valueStart,
        wrapper.valueEnd,
        0x03,
        code,
        msg
      );
      if (
        bitString.start !== wrapper.valueStart ||
        bitString.end !== wrapper.valueEnd ||
        bitString.valueEnd - bitString.valueStart !== 66 ||
        pkcs8Der[bitString.valueStart] !== 0
      ) {
        derError(code, msg);
      }
      validateUncompressedPoint(pkcs8Der, bitString.valueStart + 1, bitString.valueEnd, code, msg);
      seenPublic = true;
      pos = wrapper.end;
    } else {
      derError(code, msg);
    }
  }
  if (pos !== inner.valueEnd) derError(code, msg);
}

function assertFileSize(byteLength) {
  if (!Number.isFinite(byteLength) || byteLength < 0) {
    fail('INVALID_INPUT', 'Invalid signing file size.');
  }
  if (byteLength > MAX_SIGNING_FILE_BYTES) {
    fail('FILE_TOO_LARGE', 'File exceeds the 50 MiB signing limit.');
  }
}

/**
 * Validate an original file size against the 50 MiB signing limit.
 * Empty (0-byte) files are allowed.
 * @param {number} byteLength
 */
export function assertSigningFileSize(byteLength) {
  assertFileSize(byteLength);
}

/**
 * Compute SHA-256 hex fingerprint over DER SPKI bytes.
 * @param {Uint8Array} spkiDer
 * @returns {Promise<string>}
 */
export async function computeSpkiFingerprint(spkiDer) {
  if (!isUint8Array(spkiDer)) fail('INVALID_PUBLIC_KEY', 'Public key must be DER bytes.');
  validateSpkiDer(spkiDer);
  const subtle = requireWebCrypto();
  const digest = new Uint8Array(await subtle.digest('SHA-256', spkiDer));
  const hex = bytesToHex(digest);
  clearBuffer(digest);
  return hex;
}

/**
 * Validate, parse, and import a public key from SPKI PEM.
 * The imported key is non-extractable and restricted to `verify`.
 * @param {Uint8Array|string} pemInput
 * @returns {Promise<{ key: CryptoKey, spkiDer: Uint8Array, pem: string, fingerprint: string, algorithm: string }>}
 */
export async function importPublicKeyPem(pemInput) {
  const spkiDer = parsePublicKeyPem(pemInput);
  const subtle = requireWebCrypto();
  let key;
  try {
    key = await subtle.importKey('spki', spkiDer, { name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'verify',
    ]);
  } catch {
    fail(
      'INVALID_PUBLIC_KEY',
      'Public key could not be imported. Provide a valid ECDSA P-256 SPKI public key.'
    );
  }
  if (
    !key ||
    key.type !== 'public' ||
    key.extractable !== false ||
    key.algorithm?.name !== 'ECDSA' ||
    key.algorithm?.namedCurve !== 'P-256' ||
    !Array.isArray(key.usages) ||
    key.usages.length !== 1 ||
    key.usages[0] !== 'verify'
  ) {
    fail('INVALID_PUBLIC_KEY', 'Imported public key failed algorithm and usage validation.');
  }
  const fingerprint = await computeSpkiFingerprint(spkiDer);
  return {
    key,
    spkiDer,
    pem: formatPublicKeyPem(spkiDer),
    fingerprint,
    algorithm: SIGNATURE_ALGORITHM_LABEL,
  };
}

/**
 * Inspect an SPKI PEM public key and return its fingerprint metadata.
 * @param {Uint8Array|string} pemInput
 */
export async function inspectPublicKeyPem(pemInput) {
  const info = await importPublicKeyPem(pemInput);
  return {
    fingerprint: info.fingerprint,
    algorithm: info.algorithm,
    publicKeyFormat: 'SPKI PEM',
    publicKeyBytes: info.spkiDer.byteLength,
  };
}

/**
 * Validate and import decrypted PKCS#8 DER bytes as a non-extractable signing key.
 * @param {Uint8Array} pkcs8Der
 * @returns {Promise<CryptoKey>}
 */
export async function importPrivateKeyPkcs8(pkcs8Der) {
  validatePkcs8Der(pkcs8Der);
  const subtle = requireWebCrypto();
  let key;
  try {
    key = await subtle.importKey('pkcs8', pkcs8Der, { name: 'ECDSA', namedCurve: 'P-256' }, false, [
      'sign',
    ]);
  } catch {
    fail(
      'INVALID_PRIVATE_KEY',
      'The encrypted private key container does not hold a valid ECDSA P-256 PKCS#8 private key.'
    );
  }
  if (
    !key ||
    key.type !== 'private' ||
    key.extractable !== false ||
    key.algorithm?.name !== 'ECDSA' ||
    key.algorithm?.namedCurve !== 'P-256' ||
    !Array.isArray(key.usages) ||
    key.usages.length !== 1 ||
    key.usages[0] !== 'sign'
  ) {
    fail(
      'INVALID_PRIVATE_KEY',
      'Decrypted private key failed ECDSA P-256 algorithm and usage validation.'
    );
  }
  return key;
}

/**
 * Decrypt a CIPHEREX v1 private-key container and import the key non-extractably.
 * The decrypted PKCS#8 buffer is cleared in `finally`.
 * @param {Uint8Array} containerBytes
 * @param {string} password
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<CryptoKey>}
 */
export async function unlockPrivateKeyContainer(containerBytes, password, onStage) {
  if (!isUint8Array(containerBytes)) {
    fail('INVALID_PRIVATE_KEY_CONTAINER', 'Encrypted private key file could not be read.');
  }
  if (containerBytes.byteLength > MAX_PRIVATE_KEY_CONTAINER_BYTES) {
    fail('PRIVATE_KEY_TOO_LARGE', 'Encrypted private key file exceeds the 64 KiB limit.');
  }
  if (typeof password !== 'string' || password.length === 0) {
    fail('INVALID_PASSWORD', 'Enter the password for the encrypted private key file.');
  }

  let decrypted;
  try {
    decrypted = await decryptFileV1(containerBytes, password, onStage);
  } catch (error) {
    if (error?.code === 'AUTH_FAILED') {
      fail(
        'AUTH_FAILED',
        'Incorrect password or the encrypted private key file has been modified.'
      );
    }
    if (error?.code === 'INVALID_PASSWORD') {
      fail('INVALID_PASSWORD', 'Enter the password for the encrypted private key file.');
    }
    fail(
      'INVALID_PRIVATE_KEY_CONTAINER',
      'The selected private key file is not a valid CIPHEREX v1 encrypted key container.'
    );
  }

  const decryptedKeyBytes = decrypted?.fileBytes;
  try {
    if (!isUint8Array(decryptedKeyBytes) || decryptedKeyBytes.byteLength === 0) {
      fail('INVALID_PRIVATE_KEY', 'Decrypted private key container is empty.');
    }
    return await importPrivateKeyPkcs8(decryptedKeyBytes);
  } catch (error) {
    if (error?.userMessage) throw error;
    fail(
      'INVALID_PRIVATE_KEY',
      'The encrypted private key container does not hold a valid ECDSA P-256 PKCS#8 private key.'
    );
  } finally {
    clearBuffer(decryptedKeyBytes);
  }
}

/**
 * Generate an ECDSA P-256 key pair locally and return the SPKI PEM public key,
 * its SHA-256 DER fingerprint, and an encrypted CIPHEREX v1 PKCS#8 private key.
 * The raw PKCS#8 export buffer is cleared before returning.
 * @param {string} password
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<{ encryptedPrivateKey: Uint8Array, publicKeyPem: string, fingerprint: string, algorithm: string, publicKeyFormat: string, privateKeyFormat: string }>}
 */
export async function generateSigningKeyPair(password, onStage) {
  if (typeof password !== 'string' || password.length === 0) {
    fail('INVALID_PASSWORD', 'Enter a non-empty password to encrypt the private key.');
  }
  const subtle = requireWebCrypto();

  onStage?.('generating-key');
  let keyPair;
  try {
    keyPair = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
  } catch {
    fail('KEYGEN_FAILED', 'Key pair generation failed in this browser context.');
  }

  let pkcs8Bytes = null;
  try {
    onStage?.('exporting-key');
    let spkiBuffer;
    let pkcs8Buffer;
    try {
      spkiBuffer = await subtle.exportKey('spki', keyPair.publicKey);
      pkcs8Buffer = await subtle.exportKey('pkcs8', keyPair.privateKey);
    } catch {
      fail('KEYGEN_FAILED', 'Generated key pair could not be exported safely.');
    }

    const spkiDer = new Uint8Array(spkiBuffer);
    pkcs8Bytes = new Uint8Array(pkcs8Buffer);
    validateSpkiDer(spkiDer);
    validatePkcs8Der(pkcs8Bytes);

    const publicKeyPem = formatPublicKeyPem(spkiDer);
    const fingerprint = await computeSpkiFingerprint(spkiDer);

    const encryptedPrivateKey = await encryptFileV1(
      pkcs8Bytes,
      password,
      {
        name: PRIVATE_KEY_CONTAINER_METADATA_NAME,
        type: 'application/octet-stream',
        lastModified: 0,
      },
      (stage) => {
        if (stage === 'deriving-key' || stage === 'encrypting') {
          onStage?.(stage);
        }
      }
    );

    return {
      encryptedPrivateKey,
      publicKeyPem,
      fingerprint,
      algorithm: SIGNATURE_ALGORITHM_LABEL,
      publicKeyFormat: 'SPKI PEM',
      privateKeyFormat: 'PKCS#8 encrypted inside CIPHEREX v1 (.cipherex)',
    };
  } finally {
    clearBuffer(pkcs8Bytes);
    keyPair = null;
  }
}

/**
 * Validate a detached IEEE P1363 signature for structural correctness.
 * This is not a cryptographic validity check.
 * @param {Uint8Array} signatureBytes
 * @returns {Uint8Array}
 */
export function validateSignatureBytes(signatureBytes) {
  if (!isUint8Array(signatureBytes)) {
    fail(
      'MALFORMED_SIGNATURE',
      'Signature must be provided as a 64-byte raw IEEE P1363 ECDSA P-256 signature.'
    );
  }
  if (signatureBytes.byteLength > MAX_SIGNATURE_INPUT_BYTES) {
    fail(
      'MALFORMED_SIGNATURE',
      'Signature file exceeds 1 KiB and cannot be a valid 64-byte ECDSA P-256 signature.'
    );
  }
  if (signatureBytes.byteLength !== SIGNATURE_BYTES) {
    fail(
      'MALFORMED_SIGNATURE',
      `Signature must be exactly ${SIGNATURE_BYTES} bytes (raw IEEE P1363 ECDSA P-256). Selected file is ${signatureBytes.byteLength} bytes.`
    );
  }
  const r = signatureBytes.subarray(0, 32);
  const s = signatureBytes.subarray(32, 64);
  if (!isPrivateScalarValid(r) || !isPrivateScalarValid(s)) {
    fail(
      'MALFORMED_SIGNATURE',
      'Signature contains invalid ECDSA P-256 scalar values (r or s is out of range).'
    );
  }
  return signatureBytes;
}

/**
 * Sign exact file bytes with native Web Crypto ECDSA P-256/SHA-256.
 * Web Crypto hashes the message bytes directly; no manual prehash is performed.
 * @param {Uint8Array} fileBytes
 * @param {CryptoKey} privateKey
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<Uint8Array>} 64-byte IEEE P1363 signature
 */
export async function signFileBytes(fileBytes, privateKey, onStage) {
  if (!isUint8Array(fileBytes)) fail('INVALID_INPUT', 'File bytes could not be read.');
  assertFileSize(fileBytes.byteLength);
  if (!privateKey || privateKey.type !== 'private') {
    fail('INVALID_PRIVATE_KEY', 'A valid non-extractable signing key is required.');
  }
  const subtle = requireWebCrypto();
  onStage?.('signing');
  let signatureBuffer;
  try {
    signatureBuffer = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, fileBytes);
  } catch {
    fail('SIGN_FAILED', 'Signing failed. Verify that the private key is valid and try again.');
  }
  const signatureBytes = new Uint8Array(signatureBuffer);
  if (signatureBytes.byteLength !== SIGNATURE_BYTES) {
    fail('SIGN_FAILED', 'Browser produced an unexpected ECDSA signature encoding.');
  }
  return signatureBytes;
}

/**
 * Verify a detached signature over exact file bytes using native Web Crypto.
 * A structurally valid signature that does not verify returns `false`; malformed
 * inputs throw structured errors so the UI can distinguish them from INVALID.
 * @param {Uint8Array} fileBytes
 * @param {Uint8Array} signatureBytes
 * @param {CryptoKey} publicKey
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<boolean>}
 */
export async function verifyFileSignature(fileBytes, signatureBytes, publicKey, onStage) {
  if (!isUint8Array(fileBytes)) fail('INVALID_INPUT', 'File bytes could not be read.');
  assertFileSize(fileBytes.byteLength);
  const validatedSignature = validateSignatureBytes(signatureBytes);
  if (!publicKey || publicKey.type !== 'public') {
    fail('INVALID_PUBLIC_KEY', 'A valid ECDSA P-256 verification key is required.');
  }
  const subtle = requireWebCrypto();
  onStage?.('verifying');
  try {
    return await subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      publicKey,
      validatedSignature,
      fileBytes
    );
  } catch {
    fail('VERIFICATION_FAILED', 'Signature verification could not be completed.');
  }
}
