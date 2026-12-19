import { Unzip, UnzipInflate, UnzipPassThrough, zipSync } from 'fflate';
import { createAppError } from '../core/errors.js';

export const MAX_ARCHIVE_ENTRIES = 20;
export const MAX_ARCHIVE_RAW_BYTES = 40 * 1024 * 1024; // 40 MiB combined original/extracted data
export const MAX_ARCHIVE_ZIP_BYTES = 50 * 1024 * 1024; // 50 MiB plaintext ZIP (CIPHEREX v1 limit)

const textDecoder = new TextDecoder('utf-8', { fatal: false });
const textEncoder = new TextEncoder();

// eslint-disable-next-line no-control-regex
const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;
const BIDI_CHARS_RE = /[\u202a-\u202e\u2066-\u2069]/;
const DRIVE_PREFIX_RE = /^[A-Za-z]:/;

/**
 * Validate a flat archive entry filename (no directories, traversal, drive letters, or special chars).
 * @param {string} name
 * @returns {string}
 */
export function validateFlatArchiveFilename(name) {
  if (typeof name !== 'string' || name.length === 0) {
    throw createAppError('INVALID_ARCHIVE_ENTRY', 'Archive entry filename cannot be empty.');
  }
  if (name === '.' || name === '..') {
    throw createAppError('INVALID_ARCHIVE_ENTRY', `Unsafe archive entry name "${name}".`);
  }
  if (name.includes('/') || name.includes('\\')) {
    throw createAppError(
      'INVALID_ARCHIVE_ENTRY',
      `Archive entries must use flat filenames without directory paths ("${name}").`
    );
  }
  if (DRIVE_PREFIX_RE.test(name)) {
    throw createAppError(
      'INVALID_ARCHIVE_ENTRY',
      `Drive-prefixed archive paths are not allowed ("${name}").`
    );
  }
  if (CONTROL_CHARS_RE.test(name) || BIDI_CHARS_RE.test(name)) {
    throw createAppError(
      'INVALID_ARCHIVE_ENTRY',
      'Archive entry filename contains unsafe control or directional characters.'
    );
  }
  if (textEncoder.encode(name).byteLength > 255) {
    throw createAppError(
      'INVALID_ARCHIVE_ENTRY',
      `Archive entry filename exceeds 255 UTF-8 bytes ("${name}").`
    );
  }
  return name;
}

/**
 * Compute standard IEEE 802.3 CRC-32 for independent verification of extracted bytes.
 */
const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

export function computeZipCrc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i += 1) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Pre-parse ZIP End-of-Central-Directory and Central Directory headers before any decompression.
 * Rejects ZIP64, multi-volume archives, encrypted entries, symlinks/special files,
 * path traversal, duplicate normalized names, and oversized totals.
 *
 * @param {Uint8Array} zipBytes
 */
export function inspectAndValidateZipStructure(zipBytes) {
  if (!(zipBytes instanceof Uint8Array) || zipBytes.byteLength < 22) {
    throw createAppError('MALFORMED_ZIP', 'Decrypted payload is not a valid ZIP archive.');
  }
  if (zipBytes.byteLength > MAX_ARCHIVE_ZIP_BYTES) {
    throw createAppError('ARCHIVE_TOO_LARGE', 'ZIP archive exceeds the 50 MiB limit.');
  }

  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const minOffset = Math.max(0, zipBytes.byteLength - 65557);
  let eocdOffset = -1;
  for (let i = zipBytes.byteLength - 22; i >= minOffset; i -= 1) {
    if (view.getUint32(i, true) === 0x06054b50) {
      const commentLen = view.getUint16(i + 20, true);
      if (i + 22 + commentLen === zipBytes.byteLength) {
        eocdOffset = i;
        break;
      }
    }
  }
  if (eocdOffset === -1) {
    throw createAppError('MALFORMED_ZIP', 'ZIP End-of-Central-Directory record not found.');
  }

  // Reject ZIP64 locator immediately preceding EOCD
  if (eocdOffset >= 20 && view.getUint32(eocdOffset - 20, true) === 0x07064b50) {
    throw createAppError('UNSUPPORTED_ZIP64', 'ZIP64 archives are not supported.');
  }

  const diskNumber = view.getUint16(eocdOffset + 4, true);
  const cdDisk = view.getUint16(eocdOffset + 6, true);
  const entriesOnDisk = view.getUint16(eocdOffset + 8, true);
  const totalEntries = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);

  if (diskNumber !== 0 || cdDisk !== 0 || entriesOnDisk !== totalEntries) {
    throw createAppError(
      'UNSUPPORTED_MULTI_VOLUME',
      'Multi-volume ZIP archives are not supported.'
    );
  }
  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw createAppError('UNSUPPORTED_ZIP64', 'ZIP64 archives are not supported.');
  }
  if (totalEntries === 0) {
    throw createAppError('EMPTY_ARCHIVE', 'ZIP archive contains no entries.');
  }
  if (totalEntries > MAX_ARCHIVE_ENTRIES) {
    throw createAppError(
      'TOO_MANY_ENTRIES',
      `Archive contains ${totalEntries} entries (maximum ${MAX_ARCHIVE_ENTRIES}).`
    );
  }
  if (cdOffset + cdSize > eocdOffset) {
    throw createAppError('MALFORMED_ZIP', 'ZIP Central Directory bounds are invalid.');
  }

  const seenNormalized = new Set();
  const cdEntries = [];
  let cursor = cdOffset;
  let declaredTotalRaw = 0;

  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (cursor + 46 > cdOffset + cdSize || view.getUint32(cursor, true) !== 0x02014b50) {
      throw createAppError('MALFORMED_ZIP', 'Malformed ZIP Central Directory entry.');
    }

    const gpFlag = view.getUint16(cursor + 8, true);
    const method = view.getUint16(cursor + 10, true);
    const crc32 = view.getUint32(cursor + 16, true);
    const compressedSize = view.getUint32(cursor + 20, true);
    const uncompressedSize = view.getUint32(cursor + 24, true);
    const nameLen = view.getUint16(cursor + 28, true);
    const extraLen = view.getUint16(cursor + 30, true);
    const commentLen = view.getUint16(cursor + 32, true);
    const externalAttr = view.getUint32(cursor + 38, true);
    const localHeaderOffset = view.getUint32(cursor + 42, true);

    if ((gpFlag & 0x01) !== 0 || (gpFlag & 0x40) !== 0) {
      throw createAppError(
        'UNSUPPORTED_ENCRYPTED_ZIP',
        'Password-encrypted ZIP entries (including ZipCrypto) are not supported.'
      );
    }
    if (method !== 0 && method !== 8) {
      throw createAppError(
        'UNSUPPORTED_COMPRESSION',
        `Unsupported ZIP compression method (${method}). Only Store (0) and Deflate (8) are supported.`
      );
    }
    if (
      compressedSize === 0xffffffff ||
      uncompressedSize === 0xffffffff ||
      localHeaderOffset === 0xffffffff
    ) {
      throw createAppError('UNSUPPORTED_ZIP64', 'ZIP64 entry sizes are not supported.');
    }

    // Reject symlinks and special Unix file types (upper 16 bits of externalAttr)
    const unixMode = (externalAttr >>> 16) & 0o170000;
    if (unixMode !== 0 && unixMode !== 0o100000) {
      throw createAppError(
        'UNSUPPORTED_SPECIAL_ENTRY',
        'Symbolic links and special filesystem entries are rejected.'
      );
    }
    // Reject DOS directory bit
    if ((externalAttr & 0x10) !== 0) {
      throw createAppError(
        'INVALID_ARCHIVE_ENTRY',
        'Directory entries are not supported in flat archives.'
      );
    }

    if (cursor + 46 + nameLen + extraLen + commentLen > cdOffset + cdSize) {
      throw createAppError('MALFORMED_ZIP', 'Truncated ZIP Central Directory entry.');
    }

    const nameBytes = zipBytes.subarray(cursor + 46, cursor + 46 + nameLen);
    const rawName = textDecoder.decode(nameBytes);
    validateFlatArchiveFilename(rawName);
    const norm = rawName.normalize('NFC').toLowerCase();
    if (seenNormalized.has(norm)) {
      throw createAppError(
        'DUPLICATE_ENTRY',
        `Duplicate or case-colliding archive filename ("${rawName}").`
      );
    }
    seenNormalized.add(norm);

    // Check extra field for ZIP64 tag 0x0001
    let exPos = cursor + 46 + nameLen;
    const exEnd = exPos + extraLen;
    while (exPos + 4 <= exEnd) {
      const tag = view.getUint16(exPos, true);
      const sz = view.getUint16(exPos + 2, true);
      if (tag === 0x0001) {
        throw createAppError('UNSUPPORTED_ZIP64', 'ZIP64 extra fields are not supported.');
      }
      exPos += 4 + sz;
    }

    if (
      localHeaderOffset + 30 > cdOffset ||
      view.getUint32(localHeaderOffset, true) !== 0x04034b50
    ) {
      throw createAppError('MALFORMED_ZIP', 'Invalid ZIP Local File Header.');
    }
    const localGpFlag = view.getUint16(localHeaderOffset + 6, true);
    if ((localGpFlag & 0x01) !== 0 || (localGpFlag & 0x40) !== 0) {
      throw createAppError('UNSUPPORTED_ENCRYPTED_ZIP', 'Encrypted ZIP entries are not supported.');
    }
    const localMethod = view.getUint16(localHeaderOffset + 8, true);
    if (localMethod !== method) {
      throw createAppError(
        'MALFORMED_ZIP',
        `ZIP Local File Header compression method mismatch for "${rawName}".`
      );
    }
    const localNameLen = view.getUint16(localHeaderOffset + 26, true);
    const localExtraLen = view.getUint16(localHeaderOffset + 28, true);
    const entryEnd = localHeaderOffset + 30 + localNameLen + localExtraLen + compressedSize;
    if (entryEnd > cdOffset) {
      throw createAppError(
        'MALFORMED_ZIP',
        `ZIP entry "${rawName}" extends beyond Central Directory.`
      );
    }
    if (localNameLen !== nameLen) {
      throw createAppError(
        'MALFORMED_ZIP',
        `ZIP Local File Header filename length mismatch for "${rawName}".`
      );
    }
    const localName = textDecoder.decode(
      zipBytes.subarray(localHeaderOffset + 30, localHeaderOffset + 30 + localNameLen)
    );
    if (localName !== rawName) {
      throw createAppError(
        'MALFORMED_ZIP',
        `ZIP Local File Header filename mismatch ("${localName}" vs "${rawName}").`
      );
    }

    declaredTotalRaw += uncompressedSize;
    if (declaredTotalRaw > MAX_ARCHIVE_RAW_BYTES) {
      throw createAppError(
        'ARCHIVE_TOO_LARGE',
        'Declared archive extracted size exceeds the 40 MiB limit.'
      );
    }

    cdEntries.push({
      name: rawName,
      crc32,
      compressedSize,
      uncompressedSize,
      startOffset: localHeaderOffset,
      endOffset: entryEnd,
    });
    cursor += 46 + nameLen + extraLen + commentLen;
  }

  // Reject overlapping entry byte ranges
  const sortedRanges = [...cdEntries].sort((a, b) => a.startOffset - b.startOffset);
  for (let i = 1; i < sortedRanges.length; i += 1) {
    if (sortedRanges[i].startOffset < sortedRanges[i - 1].endOffset) {
      throw createAppError('MALFORMED_ZIP', 'Overlapping ZIP entry byte ranges detected.');
    }
  }

  return { cdEntries, declaredTotalRaw };
}

/**
 * Package validated flat files into a standard Deflate/Store ZIP archive.
 * @param {Array<{ name: string, bytes: Uint8Array }>} entries
 * @returns {{ zipBytes: Uint8Array, totalRawBytes: number }}
 */
export function createValidatedZip(entries) {
  if (!Array.isArray(entries) || entries.length === 0) {
    throw createAppError('EMPTY_ARCHIVE', 'Select at least one file to create an archive.');
  }
  if (entries.length > MAX_ARCHIVE_ENTRIES) {
    throw createAppError(
      'TOO_MANY_ENTRIES',
      `Archive supports at most ${MAX_ARCHIVE_ENTRIES} files.`
    );
  }

  const seenNormalized = new Set();
  // Null-prototype map prevents names such as "__proto__" from mutating the
  // prototype chain and being silently dropped by fflate.
  const zipMap = Object.create(null);
  let totalRawBytes = 0;

  for (const entry of entries) {
    const name = validateFlatArchiveFilename(entry?.name);
    const norm = name.normalize('NFC').toLowerCase();
    if (seenNormalized.has(norm)) {
      throw createAppError(
        'DUPLICATE_ENTRY',
        `Duplicate or case-colliding filename ("${name}"). Rename one before archiving.`
      );
    }
    seenNormalized.add(norm);

    const bytes = entry.bytes instanceof Uint8Array ? entry.bytes : new Uint8Array(entry.bytes);
    totalRawBytes += bytes.byteLength;
    if (totalRawBytes > MAX_ARCHIVE_RAW_BYTES) {
      throw createAppError(
        'ARCHIVE_TOO_LARGE',
        'Combined original file size exceeds the 40 MiB archive limit.'
      );
    }
    zipMap[name] = bytes;
  }

  const zipBytes = zipSync(zipMap, { level: 6 });
  if (zipBytes.byteLength > MAX_ARCHIVE_ZIP_BYTES) {
    throw createAppError(
      'ARCHIVE_TOO_LARGE',
      'Generated ZIP archive exceeds the 50 MiB container limit.'
    );
  }

  return { zipBytes, totalRawBytes };
}

/**
 * Extract a validated ZIP archive with streaming decompression bomb protection
 * and independent CRC-32 verification. Never recursively extracts nested archives.
 *
 * @param {Uint8Array} zipBytes
 * @returns {Array<{ name: string, size: number, bytes: Uint8Array }>}
 */
export function extractValidatedZip(zipBytes) {
  const { cdEntries } = inspectAndValidateZipStructure(zipBytes);
  const expectedByName = new Map(cdEntries.map((e) => [e.name, e]));

  let runningTotalBytes = 0;
  const extracted = [];
  let fatalError = null;

  const unzipper = new Unzip((file) => {
    if (fatalError) return;
    const expected = expectedByName.get(file.name);
    if (!expected) {
      fatalError = createAppError('MALFORMED_ZIP', `Unexpected ZIP entry "${file.name}".`);
      return;
    }

    const chunks = [];
    let entrySize = 0;

    file.ondata = (err, chunk, final) => {
      if (fatalError) return;
      if (err) {
        fatalError = createAppError('MALFORMED_ZIP', `Corrupted ZIP entry "${file.name}".`);
        return;
      }
      if (chunk && chunk.byteLength > 0) {
        entrySize += chunk.byteLength;
        runningTotalBytes += chunk.byteLength;
        if (entrySize > expected.uncompressedSize) {
          fatalError = createAppError(
            'DECOMPRESSION_BOMB',
            `Archive entry "${file.name}" exceeded its declared uncompressed size.`
          );
          return;
        }
        if (runningTotalBytes > MAX_ARCHIVE_RAW_BYTES) {
          fatalError = createAppError(
            'ARCHIVE_TOO_LARGE',
            'Extracted archive data exceeded the 40 MiB safety limit.'
          );
          return;
        }
        chunks.push(chunk);
      }
      if (final) {
        if (entrySize !== expected.uncompressedSize) {
          fatalError = createAppError(
            'MALFORMED_ZIP',
            `Archive entry "${file.name}" size mismatch.`
          );
          return;
        }
        const out = new Uint8Array(entrySize);
        let pos = 0;
        for (const c of chunks) {
          out.set(c, pos);
          pos += c.byteLength;
        }
        const actualCrc = computeZipCrc32(out);
        if (actualCrc !== expected.crc32) {
          fatalError = createAppError(
            'CRC_MISMATCH',
            `CRC-32 checksum mismatch in archive entry "${file.name}".`
          );
          return;
        }
        extracted.push({ name: file.name, size: entrySize, bytes: out });
      }
    };

    file.start();
  });

  unzipper.register(UnzipPassThrough);
  unzipper.register(UnzipInflate);
  // Bound each synchronous inflate call so a forged declared size cannot
  // trigger expansion of the entire compressed entry before the limit check.
  const chunkSize = 4 * 1024;
  for (let offset = 0; offset < zipBytes.byteLength && !fatalError; offset += chunkSize) {
    const end = Math.min(offset + chunkSize, zipBytes.byteLength);
    unzipper.push(zipBytes.subarray(offset, end), end === zipBytes.byteLength);
  }

  if (fatalError) {
    throw fatalError;
  }
  if (extracted.length !== cdEntries.length) {
    throw createAppError('MALFORMED_ZIP', 'Archive entry count did not match Central Directory.');
  }

  return extracted;
}
