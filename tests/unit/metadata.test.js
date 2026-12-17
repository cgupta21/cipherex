// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
  MAX_METADATA_FILE_BYTES,
  computeCrc32,
  detectFileFormat,
  inspectImageMetadata,
  removeImageMetadata,
} from '../../src/metadata/image-metadata.js';
import { inspectPdfMetadata, removePdfMetadata } from '../../src/metadata/pdf-metadata.js';
import { protectPdf } from '../../src/pdf/qpdf-engine.js';

function concatBytes(...parts) {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.byteLength;
  }
  return out;
}

function makeJpegSegment(markerByte, payload) {
  const len = payload.byteLength + 2;
  return concatBytes(new Uint8Array([0xff, markerByte, (len >> 8) & 0xff, len & 0xff]), payload);
}

function makeExifTiff({ orientation = 1, includeGps = false, make = 'Canon' } = {}) {
  const entries = [];
  entries.push({ tag: 0x010f, type: 2, str: `${make}\0` });
  if (orientation > 1) {
    entries.push({ tag: 0x0112, type: 3, shortVal: orientation });
  }
  if (includeGps) {
    entries.push({ tag: 0x8825, type: 4, longVal: 8 });
  }

  const ifdSize = 2 + entries.length * 12 + 4;
  let extraOffset = 8 + ifdSize;
  const extraParts = [];

  const buf = new Uint8Array(8 + ifdSize + 64);
  const view = new DataView(buf.buffer);
  buf.set([0x49, 0x49], 0); // II little endian
  view.setUint16(2, 42, true);
  view.setUint32(4, 8, true);
  view.setUint16(8, entries.length, true);

  let pos = 10;
  for (const e of entries) {
    view.setUint16(pos, e.tag, true);
    view.setUint16(pos + 2, e.type, true);
    if (e.type === 2) {
      const bytes = new TextEncoder().encode(e.str);
      view.setUint32(pos + 4, bytes.length, true);
      if (bytes.length <= 4) {
        buf.set(bytes, pos + 8);
      } else {
        view.setUint32(pos + 8, extraOffset, true);
        buf.set(bytes, extraOffset);
        extraParts.push(bytes);
        extraOffset += bytes.length;
      }
    } else if (e.type === 3) {
      view.setUint32(pos + 4, 1, true);
      view.setUint16(pos + 8, e.shortVal, true);
    } else if (e.type === 4) {
      view.setUint32(pos + 4, 1, true);
      view.setUint32(pos + 8, e.longVal, true);
    }
    pos += 12;
  }

  return buf.subarray(0, extraOffset);
}

function makeTestJpeg({ orientation = 1, includeMetadata = true, includeIcc = true } = {}) {
  const soi = new Uint8Array([0xff, 0xd8]);
  const sof0 = makeJpegSegment(0xc0, new Uint8Array([8, 0, 10, 0, 20, 1, 1, 0x11, 0]));
  const sos = concatBytes(
    makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
    new Uint8Array([0x12, 0x34, 0x56, 0xff, 0xd9])
  );

  const parts = [soi];
  if (includeMetadata) {
    const exif = makeJpegSegment(
      0xe1,
      concatBytes(
        new TextEncoder().encode('Exif\0\0'),
        makeExifTiff({ orientation, includeGps: true })
      )
    );
    const xmp = makeJpegSegment(
      0xe1,
      new TextEncoder().encode(
        'http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><dc:creator>Alice</dc:creator></x:xmpmeta>'
      )
    );
    const iptc = makeJpegSegment(0xed, new TextEncoder().encode('Photoshop 3.0\0IPTC'));
    const com = makeJpegSegment(0xfe, new TextEncoder().encode('Secret Camera Comment'));
    parts.push(exif, xmp, iptc, com);
  }
  if (includeIcc) {
    parts.push(makeJpegSegment(0xe2, new TextEncoder().encode('ICC_PROFILE\0\x01\x01ICC_DATA')));
  }
  parts.push(sof0, sos);
  return concatBytes(...parts);
}

function makePngChunk(type, data) {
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

function makeTestPng({ includeMetadata = true, animated = false } = {}) {
  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrData = new Uint8Array(13);
  const iv = new DataView(ihdrData.buffer);
  iv.setUint32(0, 16, false);
  iv.setUint32(4, 16, false);
  ihdrData[8] = 8;
  ihdrData[9] = 6; // RGBA
  const ihdr = makePngChunk('IHDR', ihdrData);
  const trns = makePngChunk('tRNS', new Uint8Array([0xff]));
  const iccp = makePngChunk('iCCP', new Uint8Array([0x73, 0x52, 0x47, 0x42, 0, 0, 1, 2]));
  const idat = makePngChunk(
    'IDAT',
    new Uint8Array([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01])
  );
  const iend = makePngChunk('IEND', new Uint8Array(0));

  const chunks = [sig, ihdr, trns, iccp];
  if (animated) {
    chunks.push(makePngChunk('acTL', new Uint8Array(8)));
  }
  if (includeMetadata) {
    chunks.push(makePngChunk('eXIf', makeExifTiff({ make: 'Sony' })));
    chunks.push(makePngChunk('tEXt', new TextEncoder().encode('Author\0Bob')));
    chunks.push(makePngChunk('tIME', new Uint8Array([0x07, 0xea, 12, 17, 10, 0, 0])));
  }
  chunks.push(idat, iend);
  return concatBytes(...chunks);
}

function makeWebpChunk(fourCC, data) {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(new TextEncoder().encode(fourCC), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
}

function makeTestWebp({ animated = false } = {}) {
  const vp8xPayload = new Uint8Array(10);
  vp8xPayload[0] = 0x08 | 0x04 | 0x10 | (animated ? 0x02 : 0); // EXIF + XMP + Alpha
  vp8xPayload[4] = 19; // width - 1 = 19 (20px)
  vp8xPayload[7] = 9; // height - 1 = 9 (10px)

  const vp8x = makeWebpChunk('VP8X', vp8xPayload);
  const alph = makeWebpChunk('ALPH', new Uint8Array([0x00, 0xaa]));
  const vp8l = makeWebpChunk('VP8L', new Uint8Array([0x2f, 0x13, 0x00, 0x00, 0x00, 0x88]));
  const exif = makeWebpChunk('EXIF', makeExifTiff({ make: 'Nikon' }));
  const xmp = makeWebpChunk('XMP ', new TextEncoder().encode('<x:xmpmeta>WebP</x:xmpmeta>'));

  const body = concatBytes(vp8x, alph, vp8l, exif, xmp);
  const out = new Uint8Array(12 + body.byteLength);
  out.set(new TextEncoder().encode('RIFF'), 0);
  new DataView(out.buffer).setUint32(4, 4 + body.byteLength, true);
  out.set(new TextEncoder().encode('WEBP'), 8);
  out.set(body, 12);
  return out;
}

function makeTestPdf({ withMetadata = true, withSignature = false } = {}) {
  const h = '%PDF-1.4\n';
  const o1 = `1 0 obj<</Type/Catalog/Pages 2 0 R${withMetadata ? '/Metadata 4 0 R' : ''}${
    withSignature ? '/AcroForm<</SigFlags 3/Fields[]>>' : ''
  }>>endobj\n`;
  const o2 = '2 0 obj<</Type/Pages/Count 1/Kids[3 0 R]>>endobj\n';
  const o3 = '3 0 obj<</Type/Page/MediaBox[0 0 612 792]/Rotate 90/Parent 2 0 R>>endobj\n';
  const xmp = '<x:xmpmeta>PDF-Author</x:xmpmeta>';
  const o4 = `4 0 obj<</Type/Metadata/Subtype/XML/Length ${xmp.length}>>stream\n${xmp}\nendstream\nendobj\n`;
  const o5 =
    '5 0 obj<</Title(Confidential)/Author(Alice)/Subject(Sub)/Keywords(k1)/Creator(App)/Producer(Prod)/CreationDate(D:20260101000000Z)/ModDate(D:20260102000000Z)>>endobj\n';
  const objs = [o1, o2, o3, o4, o5];
  let body = '';
  const off = [0];
  let c = h.length;
  for (const o of objs) {
    off.push(c);
    body += o;
    c += o.length;
  }
  const px = h.length + body.length;
  let xref = 'xref\n0 6\n0000000000 65535 f \n';
  for (let i = 1; i < off.length; i++) xref += `${String(off[i]).padStart(10, '0')} 00000 n \n`;
  return new TextEncoder().encode(
    `${h}${body}${xref}trailer<</Size 6/Root 1 0 R${withMetadata ? '/Info 5 0 R' : ''}>>\nstartxref\n${px}\n%%EOF\n`
  );
}

describe('Phase 04 Metadata Removal Engine', () => {
  it('removes JPEG EXIF, GPS, XMP, IPTC, and comments while preserving ICC profiles and image data', () => {
    const jpeg = makeTestJpeg({ orientation: 1, includeMetadata: true, includeIcc: true });
    expect(detectFileFormat(jpeg)).toBe('jpeg');

    const inspected = inspectImageMetadata(jpeg);
    expect(inspected.detected.length).toBeGreaterThanOrEqual(4);

    const cleaned = removeImageMetadata(jpeg);
    expect(cleaned.outputBytes).not.toBeNull();
    expect(cleaned.retained).toContain('ICC Color Profile (APP2)');

    const after = inspectImageMetadata(cleaned.outputBytes);
    expect(after.detected).toHaveLength(0);
    expect(after.width).toBe(20);
    expect(after.height).toBe(10);
    expect(new TextDecoder('latin1').decode(cleaned.outputBytes)).toContain('ICC_PROFILE');
  });

  it('preserves minimal orientation-only EXIF for non-1 orientation in JPEG while stripping sensitive fields', () => {
    const rotated = makeTestJpeg({ orientation: 6 });
    const inspected = inspectImageMetadata(rotated);
    expect(inspected.orientationRetained).toBe(true);
    expect(inspected.orientationValue).toBe(6);

    const cleaned = removeImageMetadata(rotated);
    expect(cleaned.orientationRetained).toBe(true);
    const after = inspectImageMetadata(cleaned.outputBytes);
    expect(after.orientationValue).toBe(6);
    expect(after.detected).toHaveLength(1);
    expect(after.detected[0].key).toBe('Orientation');
    expect(after.detected[0].value).toBe('6');
    const raw = new TextDecoder('latin1').decode(cleaned.outputBytes);
    expect(raw).not.toContain('Canon');
    expect(raw).not.toContain('Alice');
    expect(raw).not.toContain('xmpmeta');
  });

  it('removes PNG metadata while validating CRCs and preserving transparency/ICC/APNG rejection', () => {
    const png = makeTestPng({ includeMetadata: true });
    expect(detectFileFormat(png)).toBe('png');
    expect(inspectImageMetadata(png).detected.length).toBe(3);

    const cleaned = removeImageMetadata(png);
    const after = inspectImageMetadata(cleaned.outputBytes);
    expect(after.detected).toHaveLength(0);
    expect(after.retained).toContain('Transparency (tRNS)');
    expect(after.retained).toContain('Color/rendering chunk (iCCP)');

    // Corrupt a PNG CRC and verify rejection
    const corrupted = png.slice();
    corrupted[corrupted.length - 1] ^= 0xff;
    expect(() => inspectImageMetadata(corrupted)).toThrow(/CRC mismatch/i);

    // Reject APNG
    const apng = makeTestPng({ animated: true });
    expect(() => inspectImageMetadata(apng)).toThrow(/Animated PNG/i);
  });

  it('removes WebP EXIF and XMP, updates RIFF length & VP8X flags, and rejects animated WebP', () => {
    const webp = makeTestWebp();
    expect(detectFileFormat(webp)).toBe('webp');
    expect(inspectImageMetadata(webp).detected.length).toBeGreaterThanOrEqual(2);

    const cleaned = removeImageMetadata(webp);
    const after = inspectImageMetadata(cleaned.outputBytes);
    expect(after.detected).toHaveLength(0);
    expect(after.retained).toContain('WebP Alpha channel (ALPH)');
    // Verify VP8X EXIF (0x08) and XMP (0x04) bits are cleared while Alpha (0x10) remains set
    expect(cleaned.outputBytes[20] & 0x0c).toBe(0);
    expect(cleaned.outputBytes[20] & 0x10).toBe(0x10);

    const animWebp = makeTestWebp({ animated: true });
    expect(() => inspectImageMetadata(animWebp)).toThrow(/Animated WebP/i);
  });

  it('removes PDF /Info (including ModDate) and Catalog /Metadata XMP while preserving content', async () => {
    const pdf = makeTestPdf({ withMetadata: true });
    const before = await inspectPdfMetadata(pdf);
    expect(before.detected.length).toBeGreaterThanOrEqual(8);

    const cleaned = await removePdfMetadata(pdf);
    expect(cleaned.afterDetectedCount).toBe(0);
    expect(cleaned.pageCount).toBe(1);

    const after = await inspectPdfMetadata(cleaned.outputBytes);
    expect(after.detected).toHaveLength(0);
    expect(new TextDecoder('latin1').decode(cleaned.outputBytes)).toContain('/Rotate 90');
  });

  it('rejects encrypted, signed, malformed, and oversized inputs', async () => {
    const pdf = makeTestPdf({ withMetadata: false });
    const encrypted = await protectPdf(pdf, { userPassword: 'pw' });
    await expect(inspectPdfMetadata(encrypted.outputBytes)).rejects.toThrow(/encrypted/i);

    const signedPdf = makeTestPdf({ withSignature: true });
    await expect(inspectPdfMetadata(signedPdf)).rejects.toThrow(/signed/i);

    expect(() => inspectImageMetadata(new Uint8Array(0))).toThrow(/empty/i);
    expect(() => inspectImageMetadata(new Uint8Array(MAX_METADATA_FILE_BYTES + 1))).toThrow(
      /25 MiB/i
    );
    expect(() => inspectImageMetadata(new Uint8Array([1, 2, 3, 4, 5]))).toThrow(/unsupported/i);
  });
});
