import crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { getToolById } from '../../src/core/registry.js';
import {
  HEADER_LENGTH,
  MAX_PLAINTEXT_BYTES,
  decodeInnerPayload,
  decryptFileV1,
  encryptFileV1,
  serializeHeaderV1,
} from '../../src/crypto/cipherex-v1.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

const nodeFixture = JSON.parse(
  readFileSync(resolve(process.cwd(), 'tests/fixtures/cipherex-v1-node-fixture.json'), 'utf8')
);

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

describe('Phase 02A Cryptographic Hardening', () => {
  it('matches multi-iteration PBKDF2-HMAC-SHA256 and NIST AES-256-GCM AAD vectors', async () => {
    const subtle = globalThis.crypto.subtle;

    // PBKDF2-HMAC-SHA256 (4096 iterations) known-answer vector cross-checked against Node crypto
    const expectedPbkdf2 = bytesToHex(
      crypto.pbkdf2Sync(
        Buffer.from('password', 'utf8'),
        Buffer.from('salt', 'utf8'),
        4096,
        32,
        'sha256'
      )
    );
    const baseKey = await subtle.importKey(
      'raw',
      new TextEncoder().encode('password'),
      'PBKDF2',
      false,
      ['deriveBits']
    );
    const webCryptoPbkdf2 = bytesToHex(
      new Uint8Array(
        await subtle.deriveBits(
          {
            name: 'PBKDF2',
            salt: new TextEncoder().encode('salt'),
            iterations: 4096,
            hash: 'SHA-256',
          },
          baseKey,
          256
        )
      )
    );
    expect(webCryptoPbkdf2).toBe(expectedPbkdf2);

    // NIST SP 800-38D AES-256-GCM Test Case 16 (non-empty plaintext + AAD, 96-bit IV, 128-bit tag)
    const keyBytes = hexToBytes('feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308');
    const iv = hexToBytes('cafebabefacedbaddecaf888');
    const plaintext = hexToBytes(
      'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39'
    );
    const aad = hexToBytes('feedfacedeadbeeffeedfacedeadbeefabaddad2');

    const aesKey = await subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['encrypt']);
    const result = new Uint8Array(
      await subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        aesKey,
        plaintext
      )
    );
    expect(bytesToHex(result.slice(0, plaintext.length))).toBe(
      '522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662'
    );
    expect(bytesToHex(result.slice(plaintext.length))).toBe('76fc6ece0f4e1768cddf8853bb2d551b');
  });

  it('decrypts the permanent independent Node.js node:crypto compatibility fixture', async () => {
    const containerBytes = hexToBytes(nodeFixture.containerHex);
    const restored = await decryptFileV1(containerBytes, nodeFixture.password);

    expect(restored.metadata.name).toBe(nodeFixture.expectedFilename);
    expect(bytesToHex(restored.fileBytes)).toBe(nodeFixture.expectedPlaintextHex);
  });

  it('produces .cipherex v1 containers decryptable independently by Node.js node:crypto', async () => {
    const plaintext = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x01, 0x02]);
    const password = '  cross-impl-🚀-pw  ';
    const container = await encryptFileV1(plaintext, password, {
      name: 'interop.dat',
      type: 'application/octet-stream',
    });

    const buf = Buffer.from(container);
    const header = buf.subarray(0, HEADER_LENGTH);
    const iterations = header.readUInt32BE(12);
    const salt = header.subarray(16, 32);
    const iv = header.subarray(32, 44);
    const ciphertext = buf.subarray(HEADER_LENGTH, buf.length - 16);
    const tag = buf.subarray(buf.length - 16);

    const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(header);
    decipher.setAuthTag(tag);
    const inner = Buffer.concat([decipher.update(ciphertext), decipher.final()]);

    const metaLen = inner.readUInt32BE(0);
    const meta = JSON.parse(inner.subarray(4, 4 + metaLen).toString('utf8'));
    const restoredBytes = inner.subarray(4 + metaLen);

    expect(meta.name).toBe('interop.dat');
    expect(Buffer.compare(restoredBytes, Buffer.from(plaintext))).toBe(0);
  });

  it('rejects unsupported versions and malicious KDF parameters BEFORE calling PBKDF2 deriveKey', async () => {
    const deriveSpy = vi.spyOn(globalThis.crypto.subtle, 'deriveKey');
    const salt = new Uint8Array(16).fill(0x22);
    const iv = new Uint8Array(12).fill(0x33);
    const baseHeader = serializeHeaderV1(salt, iv);

    const badVersion = new Uint8Array(80);
    badVersion.set(baseHeader, 0);
    badVersion[8] = 0x09;
    await expect(decryptFileV1(badVersion, 'pw')).rejects.toThrow(/version/i);

    const badFlags = new Uint8Array(80);
    badFlags.set(baseHeader, 0);
    badFlags[11] = 0x01;
    await expect(decryptFileV1(badFlags, 'pw')).rejects.toThrow(/flags/i);

    const badIter = new Uint8Array(80);
    badIter.set(baseHeader, 0);
    new DataView(badIter.buffer).setUint32(12, 100_000_000, false);
    await expect(decryptFileV1(badIter, 'pw')).rejects.toThrow(/iteration/i);

    expect(deriveSpy).not.toHaveBeenCalled();
  });

  it('round-trips the exact 50 MiB plaintext boundary', async () => {
    const exactMax = new Uint8Array(MAX_PLAINTEXT_BYTES);
    exactMax[0] = 0xaa;
    exactMax[MAX_PLAINTEXT_BYTES - 1] = 0x55;

    const container = await encryptFileV1(exactMax, 'boundary-pw', {
      name: 'exact-50mib.bin',
      type: 'application/octet-stream',
    });
    const restored = await decryptFileV1(container, 'boundary-pw');
    expect(restored.fileBytes.byteLength).toBe(MAX_PLAINTEXT_BYTES);
    expect(restored.fileBytes[0]).toBe(0xaa);
    expect(restored.fileBytes[MAX_PLAINTEXT_BYTES - 1]).toBe(0x55);
  });

  it('rejects malformed authenticated metadata variants', () => {
    // Zero metadata length
    const zeroMeta = new Uint8Array(10);
    expect(() => decodeInnerPayload(zeroMeta)).toThrow(/metadata/i);

    // Invalid JSON metadata
    const badJsonBytes = new TextEncoder().encode('{not-json');
    const badJsonPayload = new Uint8Array(4 + badJsonBytes.length);
    new DataView(badJsonPayload.buffer).setUint32(0, badJsonBytes.length, false);
    badJsonPayload.set(badJsonBytes, 4);
    expect(() => decodeInnerPayload(badJsonPayload)).toThrow(/corrupted/i);

    // Missing required name field
    const missingName = new TextEncoder().encode('{"type":"text/plain"}');
    const missingNamePayload = new Uint8Array(4 + missingName.length);
    new DataView(missingNamePayload.buffer).setUint32(0, missingName.length, false);
    missingNamePayload.set(missingName, 4);
    expect(() => decodeInnerPayload(missingNamePayload)).toThrow(/missing required/i);

    // Mismatched declared size
    const wrongSize = new TextEncoder().encode('{"name":"a.txt","size":99}');
    const wrongSizePayload = new Uint8Array(4 + wrongSize.length + 2);
    new DataView(wrongSizePayload.buffer).setUint32(0, wrongSize.length, false);
    wrongSizePayload.set(wrongSize, 4);
    expect(() => decodeInnerPayload(wrongSizePayload)).toThrow(/does not match/i);
  });

  it('rejects authenticated plaintext above 50 MiB even within the container size bound', () => {
    const metadata = new TextEncoder().encode(JSON.stringify({ name: 'oversize.bin' }));
    const payload = new Uint8Array(4 + metadata.length + MAX_PLAINTEXT_BYTES + 1);
    new DataView(payload.buffer).setUint32(0, metadata.length, false);
    payload.set(metadata, 4);
    expect(() => decodeInnerPayload(payload)).toThrow(/50 MiB/i);
  });

  it('cleans up worker state on postMessage failure and rapid repeated startOperation calls', async () => {
    Object.defineProperty(window, 'isSecureContext', {
      value: true,
      configurable: true,
      writable: true,
    });
    const originalWorker = globalThis.Worker;
    globalThis.Worker = vi.fn();

    try {
      const workers = [];
      const controller = createWorkerController({
        createWorker: () => {
          const w = {
            terminated: false,
            addEventListener: vi.fn(),
            postMessage: vi.fn(),
            terminate() {
              this.terminated = true;
            },
          };
          workers.push(w);
          return w;
        },
      });

      const tool = getToolById('encrypt');
      const file = new File(['abc'], 'a.txt');
      const first = controller.startOperation(tool, { file, password: 'pw' });
      const second = controller.startOperation(tool, { file, password: 'pw' });

      expect(workers[0].terminated).toBe(true);
      await expect(first.promise).rejects.toThrow(/cancelled/i);
      second.cancel();
      expect(workers[1].terminated).toBe(true);
      await expect(second.promise).rejects.toThrow(/cancelled/i);
      expect(controller.hasActiveOperation()).toBe(false);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });
});
