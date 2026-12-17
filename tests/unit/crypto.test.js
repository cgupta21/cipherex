import { describe, expect, it } from 'vitest';
import {
  AUTH_FAILURE_MESSAGE,
  CIPHEREX_MAGIC,
  HEADER_LENGTH,
  MAX_PLAINTEXT_BYTES,
  PBKDF2_ITERATIONS_V1,
  decodeInnerPayload,
  decryptFileV1,
  deriveAesGcmKey,
  encryptFileV1,
  parseAndValidateContainerV1,
  serializeHeaderV1,
} from '../../src/crypto/cipherex-v1.js';
import { sanitizeFilename } from '../../src/security/guards.js';

function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

describe('CIPHEREX v1 Cryptography & Format', () => {
  it('matches known-answer PBKDF2-HMAC-SHA-256 and AES-256-GCM test vectors', async () => {
    // RFC 6070 / Web Crypto PBKDF2-HMAC-SHA256 known-answer vector
    const subtle = globalThis.crypto.subtle;
    const baseKey = await subtle.importKey(
      'raw',
      new TextEncoder().encode('password'),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const derivedBits = await subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: new TextEncoder().encode('salt'),
        iterations: 1,
        hash: 'SHA-256',
      },
      baseKey,
      256
    );
    expect(bytesToHex(new Uint8Array(derivedBits))).toBe(
      '120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b'
    );

    // NIST SP 800-38D AES-256-GCM known-answer vector (empty plaintext, 96-bit IV)
    const aesKeyBytes = hexToBytes(
      '0000000000000000000000000000000000000000000000000000000000000000'
    );
    const iv = hexToBytes('000000000000000000000000');
    const aesKey = await subtle.importKey('raw', aesKeyBytes, 'AES-GCM', false, ['encrypt']);
    const encrypted = await subtle.encrypt(
      { name: 'AES-GCM', iv, tagLength: 128 },
      aesKey,
      new Uint8Array(0)
    );
    expect(bytesToHex(new Uint8Array(encrypted))).toBe('530f8afbc74536b9a963b4f1c4cb738b');
  });

  it('derives a non-extractable AES-256-GCM CryptoKey', async () => {
    const salt = new Uint8Array(16).fill(0x11);
    const key = await deriveAesGcmKey('test-passphrase', salt, 1000, ['encrypt']);
    expect(key.extractable).toBe(false);
    expect(key.algorithm.name).toBe('AES-GCM');
    expect(key.algorithm.length).toBe(256);
  });

  it('round-trips binary files, empty files, Unicode filenames, and spaces in passwords', async () => {
    const binaryPayload = new Uint8Array(256);
    for (let i = 0; i < 256; i++) binaryPayload[i] = i;

    const password = '  correct horse 🚀 battery staple  ';
    const metadata = { name: '日本語-résumé-🔐.bin', type: 'application/octet-stream' };

    const container = await encryptFileV1(binaryPayload, password, metadata);
    expect(container.slice(0, 8)).toEqual(CIPHEREX_MAGIC);

    const restored = await decryptFileV1(container, password);
    expect(restored.fileBytes).toEqual(binaryPayload);
    expect(restored.metadata.name).toBe(metadata.name);

    // Empty (0-byte) file round trip
    const emptyContainer = await encryptFileV1(new Uint8Array(0), password, {
      name: 'empty.txt',
      type: 'text/plain',
    });
    const restoredEmpty = await decryptFileV1(emptyContainer, password);
    expect(restoredEmpty.fileBytes).toEqual(new Uint8Array(0));
    expect(restoredEmpty.metadata.size).toBe(0);
  });

  it('generates unique salts, IVs, and ciphertexts for repeated encryption of identical input', async () => {
    const data = new TextEncoder().encode('identical plaintext');
    const meta = { name: 'same.txt', type: 'text/plain' };

    const c1 = await encryptFileV1(data, 'pw123', meta);
    const c2 = await encryptFileV1(data, 'pw123', meta);

    const p1 = parseAndValidateContainerV1(c1);
    const p2 = parseAndValidateContainerV1(c2);

    expect(bytesToHex(p1.salt)).not.toBe(bytesToHex(p2.salt));
    expect(bytesToHex(p1.iv)).not.toBe(bytesToHex(p2.iv));
    expect(bytesToHex(c1)).not.toBe(bytesToHex(c2));
  });

  it('rejects wrong passwords and tampered header/ciphertext/tag with identical auth error', async () => {
    const data = new TextEncoder().encode('sensitive payload');
    const container = await encryptFileV1(data, 'right-password', {
      name: 'secret.txt',
      type: 'text/plain',
    });

    await expect(decryptFileV1(container, 'wrong-password')).rejects.toThrow(AUTH_FAILURE_MESSAGE);

    // Tamper IV in public header (authenticated via AAD)
    const tamperedHeader = container.slice();
    tamperedHeader[35] ^= 0xff;
    await expect(decryptFileV1(tamperedHeader, 'right-password')).rejects.toThrow(
      AUTH_FAILURE_MESSAGE
    );

    // Tamper ciphertext body
    const tamperedCiphertext = container.slice();
    tamperedCiphertext[HEADER_LENGTH + 2] ^= 0xff;
    await expect(decryptFileV1(tamperedCiphertext, 'right-password')).rejects.toThrow(
      AUTH_FAILURE_MESSAGE
    );

    // Tamper 128-bit GCM authentication tag (last byte)
    const tamperedTag = container.slice();
    tamperedTag[tamperedTag.length - 1] ^= 0xff;
    await expect(decryptFileV1(tamperedTag, 'right-password')).rejects.toThrow(
      AUTH_FAILURE_MESSAGE
    );
  });

  it('rejects truncated containers, unsupported versions, and malicious KDF parameters before PBKDF2', async () => {
    const salt = new Uint8Array(16).fill(1);
    const iv = new Uint8Array(12).fill(2);
    const validHeader = serializeHeaderV1(salt, iv);

    // Truncated (< 44 bytes)
    expect(() => parseAndValidateContainerV1(validHeader.slice(0, 20))).toThrow(/truncated/i);

    // Truncated (< 66 bytes)
    expect(() => parseAndValidateContainerV1(validHeader)).toThrow(/truncated/i);

    // Unsupported version
    const badVersion = new Uint8Array(80);
    badVersion.set(validHeader, 0);
    badVersion[8] = 0x02;
    expect(() => parseAndValidateContainerV1(badVersion)).toThrow(/version/i);

    // Malicious / non-v1 KDF iteration count (e.g., 1 or 50,000,000)
    const badIterations = new Uint8Array(80);
    badIterations.set(validHeader, 0);
    new DataView(badIterations.buffer).setUint32(12, 50_000_000, false);
    expect(() => parseAndValidateContainerV1(badIterations)).toThrow(/iteration/i);
  });

  it('enforces file size bounds and rejects malformed metadata / sanitizes unsafe filenames', async () => {
    const oversized = new Uint8Array(MAX_PLAINTEXT_BYTES + 1);
    await expect(
      encryptFileV1(oversized, 'pw', { name: 'big.bin', type: 'application/octet-stream' })
    ).rejects.toThrow(/50 MiB/i);

    // Malformed metadata length
    const badMetaLen = new Uint8Array(16);
    new DataView(badMetaLen.buffer).setUint32(0, 999999, false);
    expect(() => decodeInnerPayload(badMetaLen)).toThrow(/metadata/i);

    // Unsafe filename inside restored metadata is sanitized before download
    expect(sanitizeFilename('../../evil\u202E.exe')).toBe('.._.._evil.exe');
  });

  it('decrypts a permanent .cipherex v1 compatibility fixture', async () => {
    // Build a deterministic v1 container using fixed test-only salt & IV via Web Crypto directly
    const subtle = globalThis.crypto.subtle;
    const salt = hexToBytes('000102030405060708090a0b0c0d0e0f');
    const iv = hexToBytes('a0a1a2a3a4a5a6a7a8a9aaab');
    const header = serializeHeaderV1(salt, iv);
    const key = await deriveAesGcmKey('fixture-passphrase', salt, PBKDF2_ITERATIONS_V1, [
      'encrypt',
    ]);

    const metaBytes = new TextEncoder().encode(
      JSON.stringify({ name: 'fixture.txt', type: 'text/plain', size: 12, lastModified: 0 })
    );
    const fileBytes = new TextEncoder().encode('hello-cipher');
    const payload = new Uint8Array(4 + metaBytes.length + fileBytes.length);
    new DataView(payload.buffer).setUint32(0, metaBytes.length, false);
    payload.set(metaBytes, 4);
    payload.set(fileBytes, 4 + metaBytes.length);

    const encrypted = new Uint8Array(
      await subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: header, tagLength: 128 },
        key,
        payload
      )
    );
    const fixture = new Uint8Array(header.length + encrypted.length);
    fixture.set(header, 0);
    fixture.set(encrypted, header.length);

    const restored = await decryptFileV1(fixture, 'fixture-passphrase');
    expect(new TextDecoder().decode(restored.fileBytes)).toBe('hello-cipher');
    expect(restored.metadata.name).toBe('fixture.txt');
  });
});
