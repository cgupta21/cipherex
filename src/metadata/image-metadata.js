import { createAppError } from '../core/errors.js';

/**
 * Lossless, format-aware image metadata inspection and removal for JPEG, PNG, and WebP.
 * - Preserves visual appearance by keeping a minimal 26-byte orientation-only EXIF block
 *   when Orientation is 2..8 (without GPS, camera, software, or timestamps).
 * - Rejects invalid EXIF orientation values (< 1 or > 8), animated PNG/WebP, CRC errors,
 *   and unexpected trailing data.
 * - Never silently rotates, mirrors, flattens, or recompresses images.
 */

export const MAX_METADATA_FILE_BYTES = 25 * 1024 * 1024; // 25 MiB
const MAX_IMAGE_DIMENSION = 32768;
const MAX_IMAGE_PIXELS = 100_000_000;

const textDecoder = new TextDecoder('utf-8', { fatal: false });
const latin1Decoder = new TextDecoder('latin1');

const PNG_SIGNATURE = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

// Standard IEEE 802.3 CRC-32 lookup table for PNG chunk validation & synthesis
const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[n] = c >>> 0;
  }
  return table;
})();

export function computeCrc32(bytes) {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC32_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function isByteArray(value) {
  return (
    value instanceof Uint8Array || (ArrayBuffer.isView(value) && value.BYTES_PER_ELEMENT === 1)
  );
}

function assertValidDimensions(width, height) {
  if (
    !Number.isFinite(width) ||
    !Number.isFinite(height) ||
    width <= 0 ||
    height <= 0 ||
    width > MAX_IMAGE_DIMENSION ||
    height > MAX_IMAGE_DIMENSION ||
    width * height > MAX_IMAGE_PIXELS
  ) {
    throw createAppError(
      'INVALID_DIMENSIONS',
      'Image dimensions are invalid or exceed safe limits.'
    );
  }
}

/**
 * Build a minimal 26-byte little-endian TIFF/EXIF structure containing ONLY
 * the Orientation tag (0x0112) with no camera, GPS, software, or timestamp fields.
 * @param {number} orientation (2..8)
 * @returns {Uint8Array}
 */
export function buildMinimalOrientationTiff(orientation) {
  const tiff = new Uint8Array(26);
  tiff.set([0x49, 0x49, 0x2a, 0x00, 0x08, 0x00, 0x00, 0x00], 0); // II, 42, IFD0 @ 8
  tiff.set([0x01, 0x00], 8); // 1 IFD entry
  tiff.set([0x12, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00], 10); // Tag 0x0112, SHORT, count 1
  tiff[18] = orientation & 0xff; // Orientation value (2..8)
  // Bytes 19..25 remain 0x00 (upper bytes + next IFD offset = 0)
  return tiff;
}

/**
 * Detect actual file format by magic signature (never trusts filename extension).
 * @param {Uint8Array} bytes
 * @returns {'jpeg'|'png'|'webp'|'pdf'|'unknown'}
 */
export function detectFileFormat(bytes) {
  if (!isByteArray(bytes) || bytes.byteLength < 4) {
    return 'unknown';
  }
  if (bytes[0] === 0xff && bytes[1] === 0xd8) {
    return 'jpeg';
  }
  if (bytes.byteLength >= 8 && PNG_SIGNATURE.every((b, i) => bytes[i] === b)) {
    return 'png';
  }
  if (
    bytes.byteLength >= 12 &&
    latin1Decoder.decode(bytes.subarray(0, 4)) === 'RIFF' &&
    latin1Decoder.decode(bytes.subarray(8, 12)) === 'WEBP'
  ) {
    return 'webp';
  }
  const head = latin1Decoder.decode(bytes.subarray(0, Math.min(1024, bytes.byteLength)));
  if (head.includes('%PDF-')) {
    return 'pdf';
  }
  return 'unknown';
}

function parseExifFields(tiffBytes) {
  const fields = [];
  let orientation = 1;
  let hasGps = false;

  if (tiffBytes.byteLength < 8) {
    return { fields, orientation, hasGps };
  }

  const endian = latin1Decoder.decode(tiffBytes.subarray(0, 2));
  if (endian !== 'II' && endian !== 'MM') {
    return { fields, orientation, hasGps };
  }
  const le = endian === 'II';
  const view = new DataView(tiffBytes.buffer, tiffBytes.byteOffset, tiffBytes.byteLength);
  if (view.getUint16(2, le) !== 42) {
    return { fields, orientation, hasGps };
  }
  const ifd0Offset = view.getUint32(4, le);
  if (ifd0Offset < 8 || ifd0Offset + 2 > tiffBytes.byteLength) {
    return { fields, orientation, hasGps };
  }

  const readAscii = (offset, count) => {
    if (offset < 0 || offset + count > tiffBytes.byteLength) return '';
    return textDecoder
      .decode(tiffBytes.subarray(offset, offset + count))
      .replace(/\0+$/, '')
      .trim();
  };

  const TAG_LABELS = {
    0x010f: 'Camera Make',
    0x0110: 'Camera Model',
    0x0131: 'Software',
    0x0132: 'Date/Time',
    0x013b: 'Author / Artist',
    0x8298: 'Copyright',
    0x9003: 'Date/Time Original',
    0x9004: 'Date/Time Digitized',
  };

  const parseIfd = (ifdOffset, depth = 0) => {
    if (depth > 2 || ifdOffset < 8 || ifdOffset + 2 > tiffBytes.byteLength) return;
    const count = view.getUint16(ifdOffset, le);
    if (count > 256 || ifdOffset + 2 + count * 12 > tiffBytes.byteLength) return;

    for (let i = 0; i < count; i++) {
      const entry = ifdOffset + 2 + i * 12;
      const tag = view.getUint16(entry, le);
      const type = view.getUint16(entry + 2, le);
      const valCount = view.getUint32(entry + 4, le);
      const valOffset = view.getUint32(entry + 8, le);

      if (tag === 0x0112 && type === 3 && valCount >= 1) {
        orientation = view.getUint16(entry + 8, le);
        if (orientation < 1 || orientation > 8) {
          throw createAppError(
            'INVALID_ORIENTATION',
            `EXIF Orientation value (${orientation}) is invalid and cannot be preserved safely.`
          );
        }
        fields.push({ category: 'EXIF', key: 'Orientation', value: String(orientation) });
      } else if (tag === 0x8825) {
        hasGps = true;
        fields.push({ category: 'GPS', key: 'GPS IFD', value: 'Present (location metadata)' });
      } else if (tag === 0x8769) {
        parseIfd(valOffset, depth + 1);
      } else if (TAG_LABELS[tag] && type === 2 && valCount > 0 && valCount <= 512) {
        const str = valCount <= 4 ? readAscii(entry + 8, valCount) : readAscii(valOffset, valCount);
        if (str) {
          fields.push({ category: 'EXIF', key: TAG_LABELS[tag], value: str });
        }
      }
    }
  };

  parseIfd(ifd0Offset, 0);
  return { fields, orientation, hasGps };
}

function summarizeXmp(xmpBytes) {
  const xml = textDecoder.decode(xmpBytes);
  const items = [{ category: 'XMP', key: 'XMP Packet', value: `${xmpBytes.byteLength} bytes` }];
  const creatorMatch = xml.match(
    /<(?:dc:creator|xmp:CreatorTool)[^>]*>([\s\S]*?)<\/(?:dc:creator|xmp:CreatorTool)>/i
  );
  if (creatorMatch?.[1]) {
    const clean = creatorMatch[1]
      .replace(/<[^>]+>/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (clean) items.push({ category: 'XMP', key: 'Creator / Tool', value: clean.slice(0, 120) });
  }
  const dateMatch = xml.match(/<xmp:CreateDate[^>]*>([\s\S]*?)<\/xmp:CreateDate>/i);
  if (dateMatch?.[1]?.trim()) {
    items.push({ category: 'XMP', key: 'Create Date', value: dateMatch[1].trim().slice(0, 64) });
  }
  return items;
}

// ---------------- JPEG ----------------

function makeJpegApp1Exif(tiffBytes) {
  const payloadLen = 6 + tiffBytes.byteLength;
  const segLen = payloadLen + 2;
  const out = new Uint8Array(2 + segLen);
  out[0] = 0xff;
  out[1] = 0xe1;
  out[2] = (segLen >> 8) & 0xff;
  out[3] = segLen & 0xff;
  out.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 4); // "Exif\0\0"
  out.set(tiffBytes, 10);
  return out;
}

function processJpeg(bytes, { remove = false } = {}) {
  if (bytes.byteLength < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw createAppError('MALFORMED_IMAGE', 'Invalid or truncated JPEG file.');
  }

  let pos = 2;
  let width = 0;
  let height = 0;
  let orientation = 1;
  let sawSos = false;
  let sawEoi = false;
  const detected = [];
  const removed = [];
  const retained = [];
  const keptSegments = [];

  while (pos < bytes.byteLength) {
    if (bytes[pos] !== 0xff) {
      throw createAppError('MALFORMED_IMAGE', 'Malformed JPEG marker structure.');
    }
    const markerStart = pos;
    while (pos < bytes.byteLength && bytes[pos] === 0xff) {
      pos++;
    }
    if (pos >= bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', 'Truncated JPEG marker.');
    }
    const marker = bytes[pos++];

    if (marker === 0xd9) {
      sawEoi = true;
      keptSegments.push(bytes.subarray(markerStart, pos));
      if (pos < bytes.byteLength) {
        throw createAppError('MALFORMED_IMAGE', 'Unexpected trailing data after JPEG EOI marker.');
      }
      break;
    }

    if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
      keptSegments.push(bytes.subarray(markerStart, pos));
      continue;
    }

    if (pos + 2 > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', 'Truncated JPEG segment length.');
    }
    const segLen = (bytes[pos] << 8) | bytes[pos + 1];
    if (segLen < 2 || pos + segLen > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', 'Invalid JPEG segment length.');
    }

    const payloadStart = pos + 2;
    const segEnd = pos + segLen;
    const payload = bytes.subarray(payloadStart, segEnd);
    pos = segEnd;

    if (
      (marker >= 0xc0 && marker <= 0xc3) ||
      (marker >= 0xc5 && marker <= 0xc7) ||
      (marker >= 0xc9 && marker <= 0xcb) ||
      (marker >= 0xcd && marker <= 0xcf)
    ) {
      if (payload.byteLength >= 5) {
        height = (payload[1] << 8) | payload[2];
        width = (payload[3] << 8) | payload[4];
        assertValidDimensions(width, height);
      }
      keptSegments.push(bytes.subarray(markerStart, segEnd));
      continue;
    }

    // SOS: preserve header + entropy-coded scan data until next non-RST/non-stuffed marker (supports progressive/multi-scan JPEGs)
    if (marker === 0xda) {
      sawSos = true;
      const scanStart = markerStart;
      while (pos < bytes.byteLength) {
        if (bytes[pos] !== 0xff) {
          pos++;
          continue;
        }
        if (pos + 1 >= bytes.byteLength) {
          throw createAppError('MALFORMED_IMAGE', 'Truncated JPEG entropy-coded scan.');
        }
        const nextByte = bytes[pos + 1];
        if (nextByte === 0x00 || (nextByte >= 0xd0 && nextByte <= 0xd7)) {
          pos += 2;
          continue;
        }
        if (nextByte === 0xff) {
          pos++;
          continue;
        }
        break;
      }
      keptSegments.push(bytes.subarray(scanStart, pos));
      continue;
    }

    if (marker === 0xe1) {
      const prefix6 = latin1Decoder.decode(payload.subarray(0, Math.min(6, payload.byteLength)));
      const prefix29 = latin1Decoder.decode(payload.subarray(0, Math.min(29, payload.byteLength)));
      const prefix34 = latin1Decoder.decode(payload.subarray(0, Math.min(34, payload.byteLength)));

      if (prefix6 === 'Exif\0\0') {
        const exif = parseExifFields(payload.subarray(6));
        if (exif.orientation > 1) orientation = exif.orientation;
        detected.push(
          ...(exif.fields.length
            ? exif.fields
            : [{ category: 'EXIF', key: 'EXIF Block', value: `${payload.byteLength} bytes` }])
        );
        removed.push('EXIF / Camera / GPS metadata');
        continue;
      }
      if (
        prefix29 === 'http://ns.adobe.com/xap/1.0/\0' ||
        prefix34.startsWith('http://ns.adobe.com/xmp/extension/')
      ) {
        detected.push(...summarizeXmp(payload));
        removed.push('XMP metadata');
        continue;
      }
      detected.push({
        category: 'APP1',
        key: 'APP1 Segment',
        value: `${payload.byteLength} bytes`,
      });
      removed.push('APP1 metadata');
      continue;
    }

    if (marker === 0xed) {
      detected.push({
        category: 'IPTC',
        key: 'Photoshop / IPTC (APP13)',
        value: `${payload.byteLength} bytes`,
      });
      removed.push('IPTC / Photoshop metadata');
      continue;
    }

    if (marker === 0xfe) {
      const commentText = textDecoder.decode(payload).replace(/\0+$/, '').trim();
      detected.push({
        category: 'Comment',
        key: 'JPEG Comment',
        value: commentText || `${payload.byteLength} bytes`,
      });
      removed.push('JPEG Comment');
      continue;
    }

    if (marker === 0xe2) {
      const prefix12 = latin1Decoder.decode(payload.subarray(0, Math.min(12, payload.byteLength)));
      if (prefix12 === 'ICC_PROFILE\0') {
        retained.push('ICC Color Profile (APP2)');
        keptSegments.push(bytes.subarray(markerStart, segEnd));
        continue;
      }
      detected.push({
        category: 'APP2',
        key: 'APP2 Segment',
        value: `${payload.byteLength} bytes`,
      });
      removed.push('APP2 non-ICC segment');
      continue;
    }

    // Strip other application metadata segments (APP3..APP12, APP15)
    if ((marker >= 0xe3 && marker <= 0xec) || marker === 0xef) {
      const appNum = marker - 0xe0;
      detected.push({
        category: `APP${appNum}`,
        key: `APP${appNum} Segment`,
        value: `${payload.byteLength} bytes`,
      });
      removed.push(`APP${appNum} metadata`);
      continue;
    }

    keptSegments.push(bytes.subarray(markerStart, segEnd));
  }

  if (!sawSos || !sawEoi || width === 0 || height === 0) {
    throw createAppError('MALFORMED_IMAGE', 'JPEG is missing image frame, scan data, or EOI.');
  }

  if (orientation > 1) {
    retained.push(`Minimal EXIF Orientation=${orientation} tag only (no camera, GPS, or dates)`);
  }

  let outputBytes = null;
  if (remove) {
    const outParts = [bytes.subarray(0, 2)];
    if (orientation > 1) {
      outParts.push(makeJpegApp1Exif(buildMinimalOrientationTiff(orientation)));
    }
    outParts.push(...keptSegments);

    const totalLen = outParts.reduce((acc, s) => acc + s.byteLength, 0);
    outputBytes = new Uint8Array(totalLen);
    let offset = 0;
    for (const seg of outParts) {
      outputBytes.set(seg, offset);
      offset += seg.byteLength;
    }
  }

  return {
    format: 'jpeg',
    width,
    height,
    orientationValue: orientation,
    orientationRetained: orientation > 1,
    detected,
    removed: [...new Set(removed)],
    retained: [...new Set(['Compressed JPEG scan data', ...retained])],
    unsupported: [],
    uninspected: ['Proprietary maker-note internals inside EXIF (removed with EXIF block)'],
    outputBytes,
  };
}

// ---------------- PNG ----------------

function buildPngChunk(type, data) {
  const typeBytes = new TextEncoder().encode(type);
  const out = new Uint8Array(12 + data.byteLength);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.byteLength, false);
  out.set(typeBytes, 4);
  out.set(data, 8);
  const crc = computeCrc32(out.subarray(4, 8 + data.byteLength));
  view.setUint32(8 + data.byteLength, crc, false);
  return out;
}

function processPng(bytes, { remove = false } = {}) {
  if (bytes.byteLength < 8 || !PNG_SIGNATURE.every((b, i) => bytes[i] === b)) {
    throw createAppError('MALFORMED_IMAGE', 'Invalid PNG signature.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let pos = 8;
  let width = 0;
  let height = 0;
  let sawIhdr = false;
  let sawIdat = false;
  let sawIend = false;
  let orientation = 1;

  const detected = [];
  const removed = [];
  const retained = [];
  const bodyChunks = [];
  let ihdrChunk = null;

  while (pos < bytes.byteLength) {
    if (pos + 12 > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', 'Truncated PNG chunk.');
    }
    const length = view.getUint32(pos, false);
    const type = latin1Decoder.decode(bytes.subarray(pos + 4, pos + 8));
    if (length > MAX_METADATA_FILE_BYTES || pos + 12 + length > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', `Invalid PNG chunk length for ${type}.`);
    }

    const dataStart = pos + 8;
    const dataEnd = dataStart + length;
    const expectedCrc = view.getUint32(dataEnd, false);
    const actualCrc = computeCrc32(bytes.subarray(pos + 4, dataEnd));
    if (actualCrc !== expectedCrc) {
      throw createAppError('MALFORMED_IMAGE', `PNG CRC mismatch in chunk ${type}.`);
    }

    const chunkSlice = bytes.subarray(pos, dataEnd + 4);
    const chunkData = bytes.subarray(dataStart, dataEnd);
    pos = dataEnd + 4;

    if (!sawIhdr) {
      if (type !== 'IHDR' || length !== 13) {
        throw createAppError('MALFORMED_IMAGE', 'PNG must start with a valid IHDR chunk.');
      }
      sawIhdr = true;
      width = view.getUint32(dataStart, false);
      height = view.getUint32(dataStart + 4, false);
      assertValidDimensions(width, height);
      ihdrChunk = chunkSlice;
      continue;
    }

    if (sawIend) {
      throw createAppError('MALFORMED_IMAGE', 'Unexpected PNG data after IEND chunk.');
    }

    if (type === 'acTL' || type === 'fcTL' || type === 'fdAT') {
      throw createAppError('UNSUPPORTED_ANIMATION', 'Animated PNG (APNG) files are not supported.');
    }

    if (type === 'IDAT') {
      sawIdat = true;
      bodyChunks.push(chunkSlice);
      continue;
    }

    if (type === 'IEND') {
      sawIend = true;
      bodyChunks.push(chunkSlice);
      continue;
    }

    if (type === 'eXIf') {
      const exif = parseExifFields(chunkData);
      if (exif.orientation > 1) orientation = exif.orientation;
      detected.push(
        ...(exif.fields.length
          ? exif.fields
          : [{ category: 'EXIF', key: 'eXIf Chunk', value: `${length} bytes` }])
      );
      removed.push('PNG EXIF (eXIf)');
      continue;
    }

    if (type === 'tEXt' || type === 'zTXt' || type === 'iTXt') {
      const nul = chunkData.indexOf(0);
      const keyword = nul > 0 ? latin1Decoder.decode(chunkData.subarray(0, nul)) : type;
      const val =
        type === 'tEXt' && nul >= 0
          ? textDecoder.decode(chunkData.subarray(nul + 1)).slice(0, 120)
          : `${length} bytes`;
      detected.push({ category: type, key: keyword, value: val });
      removed.push(`PNG textual metadata (${type})`);
      continue;
    }

    if (type === 'tIME') {
      if (length === 7) {
        const y = (chunkData[0] << 8) | chunkData[1];
        const m = String(chunkData[2]).padStart(2, '0');
        const d = String(chunkData[3]).padStart(2, '0');
        detected.push({ category: 'Timestamp', key: 'tIME', value: `${y}-${m}-${d}` });
      } else {
        detected.push({ category: 'Timestamp', key: 'tIME', value: `${length} bytes` });
      }
      removed.push('PNG modification timestamp (tIME)');
      continue;
    }

    if (type === 'iCCP' || type === 'sRGB' || type === 'gAMA' || type === 'cHRM') {
      retained.push(`Color/rendering chunk (${type})`);
    } else if (type === 'tRNS') {
      retained.push('Transparency (tRNS)');
    }

    bodyChunks.push(chunkSlice);
  }

  if (!sawIhdr || !sawIdat || !sawIend) {
    throw createAppError('MALFORMED_IMAGE', 'PNG is missing required IHDR, IDAT, or IEND chunks.');
  }

  if (orientation > 1) {
    retained.push(`Minimal EXIF Orientation=${orientation} tag only (no camera, GPS, or dates)`);
  }

  let outputBytes = null;
  if (remove) {
    const outChunks = [bytes.subarray(0, 8), ihdrChunk];
    if (orientation > 1) {
      outChunks.push(buildPngChunk('eXIf', buildMinimalOrientationTiff(orientation)));
    }
    outChunks.push(...bodyChunks);

    const totalLen = outChunks.reduce((acc, c) => acc + c.byteLength, 0);
    outputBytes = new Uint8Array(totalLen);
    let offset = 0;
    for (const chunk of outChunks) {
      outputBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }

  return {
    format: 'png',
    width,
    height,
    orientationValue: orientation,
    orientationRetained: orientation > 1,
    detected,
    removed: [...new Set(removed)],
    retained: [...new Set(['Lossless PNG pixel data (IDAT)', ...retained])],
    unsupported: ['Animated PNG (APNG)'],
    uninspected: [],
    outputBytes,
  };
}

// ---------------- WebP ----------------

function buildWebpChunk(fourCC, data) {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(new TextEncoder().encode(fourCC), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
}

function processWebp(bytes, { remove = false } = {}) {
  if (
    bytes.byteLength < 12 ||
    latin1Decoder.decode(bytes.subarray(0, 4)) !== 'RIFF' ||
    latin1Decoder.decode(bytes.subarray(8, 12)) !== 'WEBP'
  ) {
    throw createAppError('MALFORMED_IMAGE', 'Invalid WebP RIFF container.');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const declaredRiffSize = view.getUint32(4, true);
  if (declaredRiffSize + 8 !== bytes.byteLength) {
    throw createAppError('MALFORMED_IMAGE', 'WebP RIFF container length mismatch.');
  }

  let pos = 12;
  let width = 0;
  let height = 0;
  let orientation = 1;
  let hasImageData = false;
  let vp8xIndex = -1;
  const detected = [];
  const removed = [];
  const retained = [];
  const keptChunks = [];

  while (pos < bytes.byteLength) {
    if (pos + 8 > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', 'Truncated WebP chunk header.');
    }
    const fourCC = latin1Decoder.decode(bytes.subarray(pos, pos + 4));
    const chunkSize = view.getUint32(pos + 4, true);
    const paddedSize = chunkSize + (chunkSize % 2);
    if (pos + 8 + paddedSize > bytes.byteLength) {
      throw createAppError('MALFORMED_IMAGE', `Truncated WebP chunk ${fourCC}.`);
    }

    const chunkPayload = bytes.subarray(pos + 8, pos + 8 + chunkSize);
    const fullChunk = bytes.subarray(pos, pos + 8 + paddedSize);
    pos += 8 + paddedSize;

    if (fourCC === 'ANIM' || fourCC === 'ANMF') {
      throw createAppError('UNSUPPORTED_ANIMATION', 'Animated WebP files are not supported.');
    }

    if (fourCC === 'VP8X') {
      if (chunkSize < 10) {
        throw createAppError('MALFORMED_IMAGE', 'Malformed VP8X chunk.');
      }
      const flags = chunkPayload[0];
      if (flags & 0x02) {
        throw createAppError('UNSUPPORTED_ANIMATION', 'Animated WebP files are not supported.');
      }
      width = 1 + (chunkPayload[4] | (chunkPayload[5] << 8) | (chunkPayload[6] << 16));
      height = 1 + (chunkPayload[7] | (chunkPayload[8] << 8) | (chunkPayload[9] << 16));
      assertValidDimensions(width, height);

      vp8xIndex = keptChunks.length;
      keptChunks.push(new Uint8Array(fullChunk));
      continue;
    }

    if (fourCC === 'VP8 ') {
      hasImageData = true;
      if (chunkSize >= 10 && width === 0) {
        width = (chunkPayload[6] | (chunkPayload[7] << 8)) & 0x3fff;
        height = (chunkPayload[8] | (chunkPayload[9] << 8)) & 0x3fff;
        assertValidDimensions(width, height);
      }
      keptChunks.push(fullChunk);
      continue;
    }

    if (fourCC === 'VP8L') {
      hasImageData = true;
      if (chunkSize >= 5 && chunkPayload[0] === 0x2f && width === 0) {
        const bits =
          chunkPayload[1] |
          (chunkPayload[2] << 8) |
          (chunkPayload[3] << 16) |
          (chunkPayload[4] << 24);
        width = (bits & 0x3fff) + 1;
        height = ((bits >>> 14) & 0x3fff) + 1;
        assertValidDimensions(width, height);
      }
      keptChunks.push(fullChunk);
      continue;
    }

    if (fourCC === 'ALPH') {
      retained.push('WebP Alpha channel (ALPH)');
      keptChunks.push(fullChunk);
      continue;
    }

    if (fourCC === 'ICCP') {
      retained.push('ICC Color Profile (ICCP)');
      keptChunks.push(fullChunk);
      continue;
    }

    if (fourCC === 'EXIF') {
      const exifBytes =
        latin1Decoder.decode(chunkPayload.subarray(0, 6)) === 'Exif\0\0'
          ? chunkPayload.subarray(6)
          : chunkPayload;
      const exif = parseExifFields(exifBytes);
      if (exif.orientation > 1) orientation = exif.orientation;
      detected.push(
        ...(exif.fields.length
          ? exif.fields
          : [{ category: 'EXIF', key: 'EXIF Chunk', value: `${chunkSize} bytes` }])
      );
      removed.push('WebP EXIF metadata');
      continue;
    }

    if (fourCC === 'XMP ') {
      detected.push(...summarizeXmp(chunkPayload));
      removed.push('WebP XMP metadata');
      continue;
    }

    keptChunks.push(fullChunk);
  }

  if (!hasImageData || width === 0 || height === 0) {
    throw createAppError('MALFORMED_IMAGE', 'WebP is missing image bitstream data.');
  }

  if (orientation > 1) {
    if (vp8xIndex === -1) {
      throw createAppError(
        'INVALID_ORIENTATION',
        'WebP EXIF orientation cannot be preserved safely without a VP8X header.'
      );
    }
    retained.push(`Minimal EXIF Orientation=${orientation} tag only (no camera, GPS, or dates)`);
  }

  let outputBytes = null;
  if (remove) {
    if (vp8xIndex !== -1) {
      const flags = keptChunks[vp8xIndex][8];
      // Clear XMP (0x04); keep EXIF flag (0x08) only if orientation > 1
      keptChunks[vp8xIndex][8] = orientation > 1 ? (flags & ~0x04) | 0x08 : flags & ~(0x08 | 0x04);
    }
    if (orientation > 1) {
      keptChunks.push(buildWebpChunk('EXIF', buildMinimalOrientationTiff(orientation)));
    }

    const bodyLen = keptChunks.reduce((acc, c) => acc + c.byteLength, 0);
    outputBytes = new Uint8Array(12 + bodyLen);
    outputBytes.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
    new DataView(outputBytes.buffer).setUint32(4, 4 + bodyLen, true);
    outputBytes.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
    let offset = 12;
    for (const chunk of keptChunks) {
      outputBytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  }

  return {
    format: 'webp',
    width,
    height,
    orientationValue: orientation,
    orientationRetained: orientation > 1,
    detected,
    removed: [...new Set(removed)],
    retained: [...new Set(['Compressed WebP image bitstream', ...retained])],
    unsupported: ['Animated WebP'],
    uninspected: [],
    outputBytes,
  };
}

/**
 * Inspect metadata in a JPEG, PNG, or WebP image without modifying it.
 * @param {Uint8Array} bytes
 */
export function inspectImageMetadata(bytes) {
  if (!isByteArray(bytes) || bytes.byteLength === 0) {
    throw createAppError('EMPTY_FILE', 'Empty (0 B) files cannot be processed.');
  }
  if (bytes.byteLength > MAX_METADATA_FILE_BYTES) {
    throw createAppError('FILE_TOO_LARGE', 'File exceeds the 25 MiB limit.');
  }
  const format = detectFileFormat(bytes);
  if (format === 'jpeg') return processJpeg(bytes, { remove: false });
  if (format === 'png') return processPng(bytes, { remove: false });
  if (format === 'webp') return processWebp(bytes, { remove: false });
  throw createAppError('UNSUPPORTED_FORMAT', 'Unsupported or malformed image format.');
}

/**
 * Losslessly remove metadata from a JPEG, PNG, or WebP image.
 * Preserves minimal orientation-only EXIF when Orientation is 2..8.
 * @param {Uint8Array} bytes
 */
export function removeImageMetadata(bytes) {
  if (!isByteArray(bytes) || bytes.byteLength === 0) {
    throw createAppError('EMPTY_FILE', 'Empty (0 B) files cannot be processed.');
  }
  if (bytes.byteLength > MAX_METADATA_FILE_BYTES) {
    throw createAppError('FILE_TOO_LARGE', 'File exceeds the 25 MiB limit.');
  }
  const format = detectFileFormat(bytes);
  if (format === 'jpeg') return processJpeg(bytes, { remove: true });
  if (format === 'png') return processPng(bytes, { remove: true });
  if (format === 'webp') return processWebp(bytes, { remove: true });
  throw createAppError('UNSUPPORTED_FORMAT', 'Unsupported or malformed image format.');
}
