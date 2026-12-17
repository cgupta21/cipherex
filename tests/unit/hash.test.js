// @vitest-environment node
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  MAX_HASH_FILE_BYTES,
  MAX_HASH_TEXT_BYTES,
  computeDigestHex,
  computeMultipleDigests,
  constantTimeHexEqual,
  encodeHashTextUtf8,
  validateExpectedChecksum,
} from '../../src/hash/hash-engine.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

describe('Phase 05 Hash & Integrity Engine', () => {
  it('matches published NIST SHA-256, SHA-384, and SHA-512 known-answer vectors', async () => {
    const empty = new Uint8Array(0);
    expect(await computeDigestHex(empty, 'SHA-256')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
    expect(await computeDigestHex(empty, 'SHA-384')).toBe(
      '38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b'
    );
    expect(await computeDigestHex(empty, 'SHA-512')).toBe(
      'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e'
    );

    const abc = new TextEncoder().encode('abc');
    expect(await computeDigestHex(abc, 'SHA-256')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
    expect(await computeDigestHex(abc, 'SHA-384')).toBe(
      'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7'
    );
    expect(await computeDigestHex(abc, 'SHA-512')).toBe(
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f'
    );
  });

  it('matches independent Node.js node:crypto digests across binary, Unicode, and significant whitespace', async () => {
    const binary = new Uint8Array(256);
    for (let i = 0; i < 256; i += 1) binary[i] = i;

    const digests = await computeMultipleDigests(binary, ['SHA-256', 'SHA-384', 'SHA-512']);
    expect(digests.map((d) => d.hex.length)).toEqual([64, 96, 128]);
    for (const d of digests) {
      const nodeAlg = d.algorithm.toLowerCase().replace('-', '');
      const expected = createHash(nodeAlg).update(binary).digest('hex');
      expect(d.hex).toBe(expected);
    }

    // Verify exact UTF-8 without trimming or Unicode normalization
    const spacedText = '  café \u0065\u0301 🔒\n';
    const utf8 = encodeHashTextUtf8(spacedText);
    const trimmedUtf8 = encodeHashTextUtf8(spacedText.trim());
    expect(await computeDigestHex(utf8, 'SHA-256')).toBe(
      createHash('sha256').update(Buffer.from(spacedText, 'utf8')).digest('hex')
    );
    expect(await computeDigestHex(utf8, 'SHA-256')).not.toBe(
      await computeDigestHex(trimmedUtf8, 'SHA-256')
    );
  });

  it('validates expected checksums, normalizes uppercase hex, and rejects invalid hex or lengths', () => {
    const upper = 'BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD';
    const normalized = validateExpectedChecksum(`  ${upper}  `, 'SHA-256');
    expect(normalized).toBe(upper.toLowerCase());
    expect(constantTimeHexEqual(normalized, upper.toLowerCase())).toBe(true);

    expect(() => validateExpectedChecksum('zzzz'.repeat(16), 'SHA-256')).toThrow(/hexadecimal/i);
    expect(() => validateExpectedChecksum('abcd', 'SHA-256')).toThrow(/64 hexadecimal/i);
    expect(() => validateExpectedChecksum('ab'.repeat(32), 'SHA-512')).toThrow(/128 hexadecimal/i);
    expect(() => validateExpectedChecksum('', 'SHA-256')).toThrow(/required/i);
  });

  it('detects single-byte file modifications and enforces 50 MiB file and 5 MiB text boundaries', async () => {
    const original = new Uint8Array([10, 20, 30, 40, 50]);
    const modified = original.slice();
    modified[4] ^= 0x01;

    const h1 = await computeDigestHex(original, 'SHA-256');
    const h2 = await computeDigestHex(modified, 'SHA-256');
    expect(constantTimeHexEqual(h1, h2)).toBe(false);

    // Exact 50 MiB boundary succeeds
    const maxBuf = new Uint8Array(MAX_HASH_FILE_BYTES);
    maxBuf[0] = 0x5a;
    maxBuf[MAX_HASH_FILE_BYTES - 1] = 0xa5;
    const maxDigest = await computeDigestHex(maxBuf, 'SHA-256');
    expect(maxDigest).toBe(createHash('sha256').update(maxBuf).digest('hex'));

    // 50 MiB + 1 rejects
    const overBuf = new Uint8Array(MAX_HASH_FILE_BYTES + 1);
    await expect(computeDigestHex(overBuf, 'SHA-256')).rejects.toMatchObject({
      code: 'FILE_TOO_LARGE',
    });

    // Oversized text (> 5 MiB) rejects
    const overText = 'a'.repeat(MAX_HASH_TEXT_BYTES + 1);
    expect(() => encodeHashTextUtf8(overText)).toThrow(/5 MiB/i);
  });

  it('rejects unsupported algorithms (MD5, SHA-1) and unavailable Web Crypto safely', async () => {
    const sample = new Uint8Array([1, 2, 3]);
    await expect(computeDigestHex(sample, 'MD5')).rejects.toMatchObject({
      code: 'UNSUPPORTED_ALGORITHM',
    });
    await expect(computeDigestHex(sample, 'SHA-1')).rejects.toMatchObject({
      code: 'UNSUPPORTED_ALGORITHM',
    });

    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, 'crypto', {
      value: { getRandomValues: originalCrypto.getRandomValues.bind(originalCrypto) },
      configurable: true,
    });
    try {
      await expect(computeDigestHex(sample, 'SHA-256')).rejects.toMatchObject({
        code: 'CRYPTO_UNAVAILABLE',
      });
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true,
      });
    }
  });

  it('handles worker cancellation and rejects stale responses cleanly', async () => {
    const prevWindow = globalThis.window;
    const prevWorker = globalThis.Worker;
    globalThis.window = { isSecureContext: true, crypto: globalThis.crypto };

    try {
      let terminated = 0;
      class StaleWorker {
        constructor() {
          this.listeners = new Map();
        }
        addEventListener(type, fn) {
          this.listeners.set(type, fn);
        }
        postMessage() {
          // Emit a stale response with mismatched operationId first, then never finish
          setTimeout(() => {
            this.listeners.get('message')?.({
              data: {
                type: 'result',
                operationId: 'stale-op-id',
                buffer: null,
                metadata: { digests: [] },
              },
            });
          }, 0);
        }
        terminate() {
          terminated += 1;
        }
      }
      globalThis.Worker = StaleWorker;

      const controller = createWorkerController({
        createWorker: () => new StaleWorker(),
      });
      const op = controller.startOperation(
        { id: 'hash', engineStatus: 'ready', workerReady: true },
        { mode: 'text', text: 'hello', algorithms: ['SHA-256'] }
      );
      await new Promise((r) => setTimeout(r, 15));
      op.cancel();
      await expect(op.promise).rejects.toMatchObject({ code: 'OPERATION_CANCELLED' });
      expect(terminated).toBe(1);
    } finally {
      globalThis.window = prevWindow;
      globalThis.Worker = prevWorker;
    }
  });
});
