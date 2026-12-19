/**
 * CIPHEREX Encrypted Container Format v1 & Native Web Crypto Engine.
 *
 * Binary layout (big-endian):
 *   0..7   (8 B)  Magic: "CIPHEREX" (0x4349504845524558)
 *   8      (1 B)  Format version: 0x01
 *   9      (1 B)  Algorithm ID: 0x01 (AES-256-GCM, 128-bit tag)
 *  10      (1 B)  KDF ID: 0x01 (PBKDF2-HMAC-SHA-256)
 *  11      (1 B)  Reserved flags: 0x00
 *  12..15  (4 B)  PBKDF2 iterations: uint32 BE (600,000 for v1)
 *  16..31  (16 B) Salt (crypto.getRandomValues)
 *  32..43  (12 B) IV (crypto.getRandomValues)
 *  44..end        AES-256-GCM(AAD = bytes 0..43, plaintext = [metaLen(4B BE) | metaJSON | fileBytes]) + 16B tag
 */

export const CIPHEREX_MAGIC = new Uint8Array([0x43, 0x49, 0x50, 0x48, 0x45, 0x52, 0x45, 0x58]); // "CIPHEREX"
export const FORMAT_VERSION_1 = 0x01;
export const ALGO_AES_256_GCM = 0x01;
export const KDF_PBKDF2_SHA256 = 0x01;
export const RESERVED_FLAGS_V1 = 0x00;
export const PBKDF2_ITERATIONS_V1 = 600_000;

export const SALT_LENGTH = 16;
export const IV_LENGTH = 12;
export const GCM_TAG_LENGTH_BITS = 128;
export const GCM_TAG_LENGTH_BYTES = 16;
export const HEADER_LENGTH = 44;

export const MAX_PLAINTEXT_BYTES = 50 * 1024 * 1024; // 50 MiB
export const MAX_METADATA_BYTES = 16 * 1024; // 16 KiB
export const MIN_CONTAINER_BYTES = HEADER_LENGTH + 4 + 2 + GCM_TAG_LENGTH_BYTES; // 66 B
export const MAX_CONTAINER_BYTES =
  HEADER_LENGTH + 4 + MAX_METADATA_BYTES + MAX_PLAINTEXT_BYTES + GCM_TAG_LENGTH_BYTES;

export const AUTH_FAILURE_MESSAGE = 'Incorrect password or the encrypted file has been modified.';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

/**
 * Create a structured cryptographic error with a safe user-facing message.
 * @param {string} code
 * @param {string} userMessage
 * @returns {Error & { code: string, userMessage: string }}
 */
export function createCryptoError(code, userMessage) {
  const err = new Error(userMessage);
  err.code = code;
  err.userMessage = userMessage;
  return err;
}

function isByteArray(value) {
  return (
    value instanceof Uint8Array ||
    (ArrayBuffer.isView(value) && value.constructor?.name === 'Uint8Array')
  );
}

/**
 * Best-effort zeroing of a TypedArray.
 * Note: JavaScript engines cannot guarantee physical RAM erasure.
 * @param {Uint8Array|null|undefined} buffer
 */
export function clearBuffer(buffer) {
  if (isByteArray(buffer)) {
    buffer.fill(0);
  }
}

/**
 * Ensure native Web Crypto API is available.
 * @returns {SubtleCrypto}
 */
export function requireWebCrypto() {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || !cryptoObj.subtle || typeof cryptoObj.getRandomValues !== 'function') {
    throw createCryptoError(
      'WEBCRYPTO_UNAVAILABLE',
      'Web Crypto API is unavailable. Use a modern browser in a secure context (HTTPS or localhost).'
    );
  }
  return cryptoObj.subtle;
}

/**
 * Derive a non-extractable AES-256-GCM key using PBKDF2-HMAC-SHA-256.
 * Password is encoded as exact UTF-8 bytes without trimming, normalizing, or truncating.
 * @param {string} password
 * @param {Uint8Array} salt
 * @param {number} iterations
 * @param {KeyUsage[]} usages
 * @returns {Promise<CryptoKey>}
 */
export async function deriveAesGcmKey(password, salt, iterations, usages) {
  if (typeof password !== 'string' || password.length === 0) {
    throw createCryptoError('INVALID_PASSWORD', 'A non-empty password is required.');
  }

  const subtle = requireWebCrypto();
  const passwordBytes = textEncoder.encode(password);

  try {
    const baseKey = await subtle.importKey('raw', passwordBytes, 'PBKDF2', false, ['deriveKey']);
    return await subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt,
        iterations,
        hash: 'SHA-256',
      },
      baseKey,
      {
        name: 'AES-GCM',
        length: 256,
      },
      false,
      usages
    );
  } finally {
    clearBuffer(passwordBytes);
  }
}

/**
 * Serialize the 44-byte v1 public header.
 * @param {Uint8Array} salt
 * @param {Uint8Array} iv
 * @returns {Uint8Array}
 */
export function serializeHeaderV1(salt, iv) {
  if (!isByteArray(salt) || salt.length !== SALT_LENGTH) {
    throw createCryptoError('INVALID_HEADER', 'Invalid salt length.');
  }
  if (!isByteArray(iv) || iv.length !== IV_LENGTH) {
    throw createCryptoError('INVALID_HEADER', 'Invalid IV length.');
  }

  const header = new Uint8Array(HEADER_LENGTH);
  header.set(CIPHEREX_MAGIC, 0);
  header[8] = FORMAT_VERSION_1;
  header[9] = ALGO_AES_256_GCM;
  header[10] = KDF_PBKDF2_SHA256;
  header[11] = RESERVED_FLAGS_V1;

  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  view.setUint32(12, PBKDF2_ITERATIONS_V1, false);
  header.set(salt, 16);
  header.set(iv, 32);

  return header;
}

/**
 * Parse and strictly validate a `.cipherex` v1 public header before expensive KDF work.
 * @param {Uint8Array} containerBytes
 * @returns {{ headerBytes: Uint8Array, version: number, algorithmId: number, kdfId: number, iterations: number, salt: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array }}
 */
export function parseAndValidateContainerV1(containerBytes) {
  if (!isByteArray(containerBytes)) {
    throw createCryptoError('MALFORMED_CONTAINER', 'Invalid container buffer.');
  }

  if (containerBytes.byteLength < HEADER_LENGTH) {
    throw createCryptoError(
      'TRUNCATED_CONTAINER',
      'The encrypted file is truncated or incomplete.'
    );
  }

  if (containerBytes.byteLength > MAX_CONTAINER_BYTES) {
    throw createCryptoError(
      'CONTAINER_TOO_LARGE',
      'The encrypted file exceeds the maximum supported size.'
    );
  }

  for (let i = 0; i < CIPHEREX_MAGIC.length; i++) {
    if (containerBytes[i] !== CIPHEREX_MAGIC[i]) {
      throw createCryptoError('INVALID_MAGIC', 'Not a valid .cipherex encrypted file.');
    }
  }

  const version = containerBytes[8];
  if (version !== FORMAT_VERSION_1) {
    throw createCryptoError(
      'UNSUPPORTED_VERSION',
      `Unsupported .cipherex format version (${version}).`
    );
  }

  const algorithmId = containerBytes[9];
  if (algorithmId !== ALGO_AES_256_GCM) {
    throw createCryptoError('UNSUPPORTED_ALGORITHM', 'Unsupported encryption algorithm.');
  }

  const kdfId = containerBytes[10];
  if (kdfId !== KDF_PBKDF2_SHA256) {
    throw createCryptoError('UNSUPPORTED_KDF', 'Unsupported key derivation function.');
  }

  const flags = containerBytes[11];
  if (flags !== RESERVED_FLAGS_V1) {
    throw createCryptoError('MALFORMED_HEADER', 'Unsupported or malformed header flags.');
  }

  const view = new DataView(
    containerBytes.buffer,
    containerBytes.byteOffset,
    containerBytes.byteLength
  );
  const iterations = view.getUint32(12, false);
  if (iterations !== PBKDF2_ITERATIONS_V1) {
    throw createCryptoError(
      'INVALID_KDF_PARAMS',
      'Unsupported or unsafe key derivation iteration count.'
    );
  }

  if (containerBytes.byteLength < MIN_CONTAINER_BYTES) {
    throw createCryptoError(
      'TRUNCATED_CONTAINER',
      'The encrypted file is truncated or missing authenticated payload.'
    );
  }

  const headerBytes = containerBytes.subarray(0, HEADER_LENGTH);
  const salt = containerBytes.subarray(16, 32);
  const iv = containerBytes.subarray(32, 44);
  const ciphertext = containerBytes.subarray(HEADER_LENGTH);

  return {
    headerBytes,
    version,
    algorithmId,
    kdfId,
    iterations,
    salt,
    iv,
    ciphertext,
  };
}

/**
 * Encode metadata and plaintext bytes into the inner authenticated payload.
 * @param {Uint8Array} plaintextBytes
 * @param {{ name: string, type: string, lastModified?: number }} metadata
 * @returns {Uint8Array}
 */
export function encodeInnerPayload(plaintextBytes, metadata) {
  if (!isByteArray(plaintextBytes)) {
    throw createCryptoError('INVALID_INPUT', 'Plaintext must be a byte array.');
  }
  if (plaintextBytes.byteLength > MAX_PLAINTEXT_BYTES) {
    throw createCryptoError('FILE_TOO_LARGE', 'File exceeds the 50 MiB limit.');
  }

  const metaJson = JSON.stringify({
    name: String(metadata?.name ?? 'restored-file'),
    type: String(metadata?.type || 'application/octet-stream'),
    size: plaintextBytes.byteLength,
    lastModified: Number.isFinite(metadata?.lastModified) ? metadata.lastModified : 0,
  });

  const metaBytes = textEncoder.encode(metaJson);
  if (metaBytes.byteLength === 0 || metaBytes.byteLength > MAX_METADATA_BYTES) {
    throw createCryptoError('INVALID_METADATA', 'File metadata exceeds allowed bounds.');
  }

  const payload = new Uint8Array(4 + metaBytes.byteLength + plaintextBytes.byteLength);
  const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
  view.setUint32(0, metaBytes.byteLength, false);
  payload.set(metaBytes, 4);
  payload.set(plaintextBytes, 4 + metaBytes.byteLength);

  clearBuffer(metaBytes);
  return payload;
}

/**
 * Decode and validate the inner authenticated payload after AES-GCM verification.
 * @param {Uint8Array} payloadBytes
 * @returns {{ metadata: { name: string, type: string, size: number, lastModified: number }, fileBytes: Uint8Array }}
 */
export function decodeInnerPayload(payloadBytes) {
  if (!isByteArray(payloadBytes) || payloadBytes.byteLength < 6) {
    throw createCryptoError('MALFORMED_PAYLOAD', 'Decrypted payload is malformed.');
  }

  const view = new DataView(payloadBytes.buffer, payloadBytes.byteOffset, payloadBytes.byteLength);
  const metaLength = view.getUint32(0, false);

  if (
    metaLength === 0 ||
    metaLength > MAX_METADATA_BYTES ||
    4 + metaLength > payloadBytes.byteLength
  ) {
    throw createCryptoError('MALFORMED_METADATA', 'Decrypted metadata length is invalid.');
  }

  const metaBytes = payloadBytes.subarray(4, 4 + metaLength);
  let parsed;
  try {
    parsed = JSON.parse(textDecoder.decode(metaBytes));
  } catch {
    throw createCryptoError('MALFORMED_METADATA', 'Decrypted metadata is corrupted.');
  }

  if (!parsed || typeof parsed !== 'object' || typeof parsed.name !== 'string') {
    throw createCryptoError('MALFORMED_METADATA', 'Decrypted metadata is missing required fields.');
  }

  const fileLength = payloadBytes.byteLength - 4 - metaLength;
  if (fileLength > MAX_PLAINTEXT_BYTES) {
    throw createCryptoError('FILE_TOO_LARGE', 'Decrypted file exceeds the 50 MiB limit.');
  }
  const fileBytes = payloadBytes.slice(4 + metaLength);
  if (typeof parsed.size === 'number' && parsed.size !== fileBytes.byteLength) {
    throw createCryptoError('MALFORMED_METADATA', 'Decrypted file size does not match metadata.');
  }

  return {
    metadata: {
      name: parsed.name,
      type:
        typeof parsed.type === 'string' && parsed.type ? parsed.type : 'application/octet-stream',
      size: fileBytes.byteLength,
      lastModified: Number.isFinite(parsed.lastModified) ? parsed.lastModified : 0,
    },
    fileBytes,
  };
}

/**
 * Encrypt plaintext bytes into a `.cipherex` v1 binary container.
 * Always generates fresh random salt and IV via crypto.getRandomValues().
 * @param {Uint8Array} plaintextBytes
 * @param {string} password
 * @param {{ name: string, type: string, lastModified?: number }} metadata
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<Uint8Array>}
 */
export async function encryptFileV1(plaintextBytes, password, metadata, onStage) {
  const subtle = requireWebCrypto();

  const salt = new Uint8Array(SALT_LENGTH);
  const iv = new Uint8Array(IV_LENGTH);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);

  const headerBytes = serializeHeaderV1(salt, iv);
  let innerPayload = null;

  try {
    onStage?.('deriving-key');
    const key = await deriveAesGcmKey(password, salt, PBKDF2_ITERATIONS_V1, ['encrypt']);

    onStage?.('encrypting');
    innerPayload = encodeInnerPayload(plaintextBytes, metadata);

    const encryptedBuffer = await subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: headerBytes,
        tagLength: GCM_TAG_LENGTH_BITS,
      },
      key,
      innerPayload
    );

    const ciphertext = new Uint8Array(encryptedBuffer);
    const container = new Uint8Array(HEADER_LENGTH + ciphertext.byteLength);
    container.set(headerBytes, 0);
    container.set(ciphertext, HEADER_LENGTH);
    return container;
  } finally {
    clearBuffer(innerPayload);
  }
}

/**
 * Decrypt and authenticate a `.cipherex` v1 binary container.
 * Never distinguishes wrong password from authentication-tag failure.
 * Never returns partial plaintext on failure.
 * @param {Uint8Array} containerBytes
 * @param {string} password
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<{ metadata: { name: string, type: string, size: number, lastModified: number }, fileBytes: Uint8Array }>}
 */
export async function decryptFileV1(containerBytes, password, onStage) {
  if (typeof password !== 'string' || password.length === 0) {
    throw createCryptoError('INVALID_PASSWORD', 'A non-empty password is required.');
  }

  const subtle = requireWebCrypto();
  const parsed = parseAndValidateContainerV1(containerBytes);

  onStage?.('deriving-key');
  const key = await deriveAesGcmKey(password, parsed.salt, parsed.iterations, ['decrypt']);

  onStage?.('decrypting');
  let decryptedBuffer;
  try {
    decryptedBuffer = await subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: parsed.iv,
        additionalData: parsed.headerBytes,
        tagLength: GCM_TAG_LENGTH_BITS,
      },
      key,
      parsed.ciphertext
    );
  } catch {
    throw createCryptoError('AUTH_FAILED', AUTH_FAILURE_MESSAGE);
  }

  const decryptedBytes = new Uint8Array(decryptedBuffer);
  try {
    return decodeInnerPayload(decryptedBytes);
  } finally {
    clearBuffer(decryptedBytes);
  }
}
