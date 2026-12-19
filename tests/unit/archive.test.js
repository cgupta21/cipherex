// @vitest-environment node
import { deflateRawSync, inflateRawSync } from 'node:zlib';
import { UnzipInflate, zipSync } from 'fflate';
import { describe, expect, it, vi } from 'vitest';
import {
  MAX_ARCHIVE_ENTRIES,
  MAX_ARCHIVE_RAW_BYTES,
  computeZipCrc32,
  createValidatedZip,
  extractValidatedZip,
  validateFlatArchiveFilename,
} from '../../src/archive/zip-engine.js';
import { decryptFileV1, encryptFileV1 } from '../../src/crypto/cipherex-v1.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

/**
 * Build an independent raw ZIP buffer using Node.js zlib.deflateRawSync (not fflate)
 * so we can test adversarial Central Directory attributes (symlinks, encryption flags,
 * ZIP64 sentinels, bad CRCs, and path traversal) as well as independent interoperability.
 */
function buildRawZip(entries) {
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const e of entries) {
    const nameBytes = Buffer.from(e.name, 'utf8');
    const raw = Buffer.from(e.bytes);
    const compressed = e.method === 0 ? raw : deflateRawSync(raw);
    const crc = e.overrideCrc ?? computeZipCrc32(raw);
    const method = e.method ?? 8;
    const gpFlag = e.gpFlag ?? 0;
    const declaredSize = e.overrideDeclaredSize ?? raw.length;
    const extAttr = e.externalAttr ?? 0;

    const lfh = Buffer.alloc(30 + nameBytes.length);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(gpFlag, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc >>> 0, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(declaredSize, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    nameBytes.copy(lfh, 30);

    const cdh = Buffer.alloc(46 + nameBytes.length);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(0x031e, 4); // Unix creator
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(gpFlag, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc >>> 0, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(declaredSize, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt32LE(extAttr >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);
    nameBytes.copy(cdh, 46);

    locals.push(lfh, compressed);
    centrals.push(cdh);
    offset += lfh.length + compressed.length;
  }

  const cdBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return new Uint8Array(Buffer.concat([...locals, cdBuf, eocd]));
}

describe('Phase 07 Secure Archive Engine', () => {
  it('creates and extracts multi-file ZIPs inside CIPHEREX v1 with Unicode names and empty files', async () => {
    const fileA = new TextEncoder().encode('CIPHEREX-ARCHIVE-TEXT-DATA');
    const fileB = new Uint8Array(0);
    const fileC = new Uint8Array([0x00, 0xff, 0x10, 0x20, 0x42]);

    const { zipBytes, totalRawBytes } = createValidatedZip([
      { name: 'notes-café.txt', bytes: fileA },
      { name: 'empty.bin', bytes: fileB },
      { name: 'binary-🔒.dat', bytes: fileC },
    ]);
    expect(totalRawBytes).toBe(fileA.byteLength + fileC.byteLength);

    // Encrypt and decrypt through CIPHEREX v1
    const encrypted = await encryptFileV1(zipBytes, 'archive-passphrase-123', {
      name: 'archive.zip',
      type: 'application/zip',
    });

    // Wrong password & tampered container rejection
    await expect(decryptFileV1(encrypted, 'wrong-password')).rejects.toThrow(
      /incorrect password or the encrypted file has been modified/i
    );
    const tampered = encrypted.slice();
    tampered[tampered.length - 1] ^= 0xff;
    await expect(decryptFileV1(tampered, 'archive-passphrase-123')).rejects.toThrow(
      /incorrect password or the encrypted file has been modified/i
    );

    const { fileBytes, metadata } = await decryptFileV1(encrypted, 'archive-passphrase-123');
    expect(metadata.name).toBe('archive.zip');
    const extracted = extractValidatedZip(fileBytes);
    expect(extracted.map((e) => e.name)).toEqual(['notes-café.txt', 'empty.bin', 'binary-🔒.dat']);
    expect(extracted[0].bytes).toEqual(fileA);
    expect(extracted[1].bytes).toEqual(fileB);
    expect(extracted[2].bytes).toEqual(fileC);
  });

  it('interoperates with an independently generated Node.js zlib ZIP fixture', () => {
    const rawZip = buildRawZip([
      { name: 'node-zlib.txt', bytes: Buffer.from('Built with Node zlib'), method: 8 },
      { name: 'stored.bin', bytes: Buffer.from([1, 2, 3, 4]), method: 0 },
    ]);
    const extracted = extractValidatedZip(rawZip);
    expect(extracted).toHaveLength(2);
    expect(new TextDecoder().decode(extracted[0].bytes)).toBe('Built with Node zlib');
    expect(extracted[1].bytes).toEqual(new Uint8Array([1, 2, 3, 4]));
  });

  it('rejects path traversal, drive prefixes, duplicates, symlinks, encrypted ZIPs, bad CRCs, and malformed headers', () => {
    expect(() => validateFlatArchiveFilename('../secret.txt')).toThrow(/flat filenames/i);
    expect(() => validateFlatArchiveFilename('dir/file.txt')).toThrow(/flat filenames/i);
    expect(() => validateFlatArchiveFilename('dir\\file.txt')).toThrow(/flat filenames/i);
    expect(() => validateFlatArchiveFilename('C:file.txt')).toThrow(/drive-prefixed/i);
    expect(() => validateFlatArchiveFilename('..')).toThrow(/unsafe/i);

    expect(() =>
      createValidatedZip([
        { name: 'Report.txt', bytes: new Uint8Array([1]) },
        { name: 'report.txt', bytes: new Uint8Array([2]) },
      ])
    ).toThrow(/duplicate/i);

    // Traversal inside ZIP Central Directory
    const traversalZip = zipSync({ 'sub/evil.txt': new Uint8Array([1, 2, 3]) });
    expect(() => extractValidatedZip(traversalZip)).toThrow(/flat filenames/i);

    // Symlink external attribute (0o120777 << 16)
    const symlinkZip = buildRawZip([
      { name: 'link.txt', bytes: Buffer.from('/etc/passwd'), externalAttr: 0o120777 << 16 },
    ]);
    expect(() => extractValidatedZip(symlinkZip)).toThrow(/symbolic links/i);

    // Encrypted ZIP flag (gpFlag = 0x01)
    const encZip = buildRawZip([{ name: 'enc.txt', bytes: Buffer.from('abc'), gpFlag: 0x01 }]);
    expect(() => extractValidatedZip(encZip)).toThrow(/encrypted ZIP/i);

    // Invalid CRC-32
    const badCrcZip = buildRawZip([
      { name: 'corrupt.txt', bytes: Buffer.from('hello'), overrideCrc: 0xdeadbeef },
    ]);
    expect(() => extractValidatedZip(badCrcZip)).toThrow(/CRC-32/i);

    // Malformed header
    expect(() => extractValidatedZip(new Uint8Array(30))).toThrow(/End-of-Central-Directory/i);
  });

  it('rejects decompression bombs, entry count > 20, and > 40 MiB raw boundaries', () => {
    // Decompression bomb: 100 KB of zeros with declared size = 10 bytes
    const bombPayload = Buffer.alloc(100_000, 0);
    const bombZip = buildRawZip([
      { name: 'bomb.bin', bytes: bombPayload, overrideDeclaredSize: 10 },
    ]);
    expect(() => extractValidatedZip(bombZip)).toThrow(/exceeded its declared uncompressed size/i);

    // Entry count limit (20 allowed, 21 rejected)
    const twentyOne = Array.from({ length: MAX_ARCHIVE_ENTRIES + 1 }, (_, i) => ({
      name: `f${i}.txt`,
      bytes: new Uint8Array([i]),
    }));
    expect(() => createValidatedZip(twentyOne)).toThrow(/at most 20/i);

    // Exact 40 MiB boundary succeeds, 40 MiB + 1 rejects
    const maxRaw = new Uint8Array(MAX_ARCHIVE_RAW_BYTES);
    maxRaw[0] = 0x41;
    maxRaw[MAX_ARCHIVE_RAW_BYTES - 1] = 0x5a;
    const ok = createValidatedZip([{ name: 'max40m.bin', bytes: maxRaw }]);
    expect(ok.totalRawBytes).toBe(MAX_ARCHIVE_RAW_BYTES);

    expect(() =>
      createValidatedZip([
        { name: 'part1.bin', bytes: new Uint8Array(MAX_ARCHIVE_RAW_BYTES) },
        { name: 'part2.bin', bytes: new Uint8Array([1]) },
      ])
    ).toThrow(/40 MiB/i);
  });

  it('limits synchronous inflate input before rejecting a forged uncompressed size', () => {
    const bombZip = buildRawZip([
      { name: 'bomb.bin', bytes: Buffer.alloc(41 * 1024 * 1024), overrideDeclaredSize: 1 },
    ]);
    const inflate = vi.spyOn(UnzipInflate.prototype, 'push');
    try {
      expect(() => extractValidatedZip(bombZip)).toThrow(
        /exceeded its declared uncompressed size/i
      );
      expect(inflate).toHaveBeenCalled();
      expect(inflate.mock.calls.every(([chunk]) => chunk.byteLength <= 4096)).toBe(true);
      expect(
        inflate.mock.calls.reduce((bytes, [chunk]) => bytes + chunk.byteLength, 0)
      ).toBeLessThan(bombZip.byteLength);
    } finally {
      inflate.mockRestore();
    }
  });

  it('cancels active archive worker operations and recovers cleanly', async () => {
    const prevWindow = globalThis.window;
    const prevWorker = globalThis.Worker;
    globalThis.window = { isSecureContext: true, crypto: globalThis.crypto };
    try {
      let terminated = 0;
      class FakeWorker {
        addEventListener() {}
        postMessage() {}
        terminate() {
          terminated += 1;
        }
      }
      globalThis.Worker = FakeWorker;
      const controller = createWorkerController({ createWorker: () => new FakeWorker() });
      const op = controller.startOperation(
        { id: 'archive-create', engineStatus: 'ready', workerReady: true },
        {
          files: [{ name: 'a.txt', file: new Blob([new Uint8Array([1, 2, 3])]) }],
          password: 'pw',
        }
      );
      op.cancel();
      await expect(op.promise).rejects.toMatchObject({ code: 'OPERATION_CANCELLED' });
      expect(terminated).toBe(1);
    } finally {
      globalThis.window = prevWindow;
      globalThis.Worker = prevWorker;
    }
  });

  it('produces ZIPs readable by an independent Node zlib reader and rejects header mismatches, overlaps, and partial-valid extraction', () => {
    const sample = new TextEncoder().encode('INDEPENDENT-ZLIB-READER-CHECK');
    const { zipBytes } = createValidatedZip([{ name: 'check.txt', bytes: sample }]);

    // Independent raw EOCD + CD + Local Header + inflateRawSync reader (without fflate)
    const buf = Buffer.from(zipBytes);
    const cdOffset = buf.readUInt32LE(buf.length - 6);
    expect(buf.readUInt32LE(cdOffset)).toBe(0x02014b50);
    const method = buf.readUInt16LE(cdOffset + 10);
    const compSize = buf.readUInt32LE(cdOffset + 20);
    const localOffset = buf.readUInt32LE(cdOffset + 42);
    const localNameLen = buf.readUInt16LE(localOffset + 26);
    const localExtraLen = buf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const compSlice = buf.subarray(dataStart, dataStart + compSize);
    const inflated = method === 0 ? compSlice : inflateRawSync(compSlice);
    expect(new Uint8Array(inflated)).toEqual(sample);

    // Local-header filename mismatch must be rejected
    const mismatched = buf.slice();
    mismatched[localOffset + 30] = 0x58; // 'X' instead of 'c'
    expect(() => extractValidatedZip(new Uint8Array(mismatched))).toThrow(/filename mismatch/i);

    // Overlapping entries must be rejected (inflate entry 1 compressedSize to overlap entry 2)
    const twoEntryZip = Buffer.from(
      buildRawZip([
        { name: 'a.txt', bytes: Buffer.from('AAAA') },
        { name: 'b.txt', bytes: Buffer.from('BBBB') },
      ])
    );
    const twoCdOff = twoEntryZip.readUInt32LE(twoEntryZip.length - 6);
    twoEntryZip.writeUInt32LE(40, twoCdOff + 20); // entry1 compressedSize overlaps entry2
    expect(() => extractValidatedZip(new Uint8Array(twoEntryZip))).toThrow(/overlapping/i);

    // Multi-entry all-or-nothing: entry 1 valid, entry 2 bad CRC -> throws and returns nothing
    const partialBad = buildRawZip([
      { name: 'good.txt', bytes: Buffer.from('GOOD-DATA') },
      { name: 'bad.txt', bytes: Buffer.from('BAD-DATA'), overrideCrc: 0x12345678 },
    ]);
    expect(() => extractValidatedZip(partialBad)).toThrow(/CRC-32/i);
  });

  it('round-trips a "__proto__" entry and rejects NFC-normalized duplicate names', () => {
    const payload = new Uint8Array([0x2a, 0x2b, 0x2c]);
    const { zipBytes } = createValidatedZip([{ name: '__proto__', bytes: payload }]);
    const extracted = extractValidatedZip(zipBytes);
    expect(extracted).toHaveLength(1);
    expect(extracted[0].name).toBe('__proto__');
    expect(extracted[0].bytes).toEqual(payload);

    expect(() =>
      createValidatedZip([
        { name: 'caf\u00e9.txt', bytes: new Uint8Array([1]) },
        { name: 'cafe\u0301.txt', bytes: new Uint8Array([2]) },
      ])
    ).toThrow(/duplicate/i);
  });
});
