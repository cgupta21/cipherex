// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
  buildMinimalOrientationTiff,
  computeCrc32,
  inspectImageMetadata,
  removeImageMetadata,
} from '../../src/metadata/image-metadata.js';
import { removePdfMetadata } from '../../src/metadata/pdf-metadata.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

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

function makeExifTiff({ orientation = 1, includeGps = true, make = 'Leica-Secret' } = {}) {
  const entries = [
    { tag: 0x010f, type: 2, str: `${make}\0` },
    { tag: 0x0112, type: 3, shortVal: orientation },
  ];
  if (includeGps) {
    entries.push({ tag: 0x8825, type: 4, longVal: 8 });
  }

  const ifdSize = 2 + entries.length * 12 + 4;
  let extraOffset = 8 + ifdSize;
  const buf = new Uint8Array(8 + ifdSize + 64);
  const view = new DataView(buf.buffer);
  buf.set([0x49, 0x49], 0);
  view.setUint16(2, 42, true);
  view.setUint32(4, 8, true);
  view.setUint16(8, entries.length, true);

  let cursor = 10;
  for (const entry of entries) {
    view.setUint16(cursor, entry.tag, true);
    view.setUint16(cursor + 2, entry.type, true);
    if (entry.type === 2) {
      const strBytes = new TextEncoder().encode(entry.str);
      view.setUint32(cursor + 4, strBytes.byteLength, true);
      view.setUint32(cursor + 8, extraOffset, true);
      buf.set(strBytes, extraOffset);
      extraOffset += strBytes.byteLength;
    } else if (entry.type === 3) {
      view.setUint32(cursor + 4, 1, true);
      view.setUint16(cursor + 8, entry.shortVal, true);
    } else {
      view.setUint32(cursor + 4, 1, true);
      view.setUint32(cursor + 8, entry.longVal, true);
    }
    cursor += 12;
  }
  return buf.slice(0, extraOffset);
}

function makePngChunk(type, data) {
  const typeBytes = new TextEncoder().encode(type);
  const out = new Uint8Array(12 + data.byteLength);
  const view = new DataView(out.buffer);
  view.setUint32(0, data.byteLength, false);
  out.set(typeBytes, 4);
  out.set(data, 8);
  const crcInput = out.slice(4, 8 + data.byteLength);
  view.setUint32(8 + data.byteLength, computeCrc32(crcInput), false);
  return out;
}

function makeRiffChunk(fourcc, data) {
  const paddedLen = data.byteLength + (data.byteLength % 2);
  const out = new Uint8Array(8 + paddedLen);
  out.set(new TextEncoder().encode(fourcc), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
}

function parseRawIfd0Tags(tiffBytes) {
  const view = new DataView(tiffBytes.buffer, tiffBytes.byteOffset, tiffBytes.byteLength);
  const little = tiffBytes[0] === 0x49 && tiffBytes[1] === 0x49;
  const ifdOffset = view.getUint32(4, little);
  const count = view.getUint16(ifdOffset, little);
  const tags = [];
  for (let i = 0; i < count; i++) {
    const pos = ifdOffset + 2 + i * 12;
    tags.push({
      tag: view.getUint16(pos, little),
      type: view.getUint16(pos + 2, little),
      value: view.getUint16(pos + 8, little),
    });
  }
  return tags;
}

function findJpegSegmentPayloads(jpegBytes, markerByte) {
  const payloads = [];
  let offset = 2;
  while (offset + 4 <= jpegBytes.byteLength) {
    if (jpegBytes[offset] !== 0xff) break;
    const marker = jpegBytes[offset + 1];
    if (marker === 0xda || marker === 0xd9) break;
    const len = (jpegBytes[offset + 2] << 8) | jpegBytes[offset + 3];
    if (marker === markerByte) {
      payloads.push(jpegBytes.slice(offset + 4, offset + 2 + len));
    }
    offset += 2 + len;
  }
  return payloads;
}

describe('Phase 04 targeted metadata hardening', () => {
  it('handles all eight EXIF orientation values (1..8) across JPEG, PNG, and WebP without leaking sensitive fields', () => {
    const sof0 = makeJpegSegment(0xc0, new Uint8Array([8, 0, 12, 0, 24, 1, 1, 0x11, 0]));
    const iccPayload = concatBytes(
      new TextEncoder().encode('ICC_PROFILE\0'),
      new Uint8Array([1, 1, 42])
    );
    const app2Icc = makeJpegSegment(0xe2, iccPayload);
    const sos = concatBytes(
      makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
      new Uint8Array([0xaa, 0xbb, 0xff, 0x00, 0xcc])
    );

    const ihdr = new Uint8Array(13);
    const ihdrView = new DataView(ihdr.buffer);
    ihdrView.setUint32(0, 24, false);
    ihdrView.setUint32(4, 12, false);
    ihdr[8] = 8;
    ihdr[9] = 3; // indexed with tRNS transparency
    const trns = makePngChunk('tRNS', new Uint8Array([0, 255]));
    const iccp = makePngChunk('iCCP', new Uint8Array([115, 82, 71, 66, 0, 0, 1, 2]));
    const idat = makePngChunk(
      'IDAT',
      new Uint8Array([0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01])
    );
    const iend = makePngChunk('IEND', new Uint8Array(0));

    const vp8Data = new Uint8Array([0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 24, 0, 12, 0]);
    const alphData = new Uint8Array([0x00, 0x01, 0x02]);
    const iccpWebp = new Uint8Array([0x01, 0x02, 0x03, 0x04]);

    for (let orientation = 1; orientation <= 8; orientation += 1) {
      const tiff = makeExifTiff({ orientation, includeGps: true, make: 'Leica-Secret' });

      // 1) JPEG
      const app1Exif = makeJpegSegment(
        0xe1,
        concatBytes(new TextEncoder().encode('Exif\0\0'), tiff)
      );
      const jpeg = concatBytes(
        new Uint8Array([0xff, 0xd8]),
        app1Exif,
        app2Icc,
        sof0,
        sos,
        new Uint8Array([0xff, 0xd9])
      );
      const cleanedJpeg = removeImageMetadata(jpeg);
      const rawJpegText = new TextDecoder('latin1').decode(cleanedJpeg.outputBytes);
      expect(rawJpegText).not.toContain('Leica-Secret');
      expect(rawJpegText).toContain('ICC_PROFILE');

      const app1Segments = findJpegSegmentPayloads(cleanedJpeg.outputBytes, 0xe1);
      if (orientation === 1) {
        expect(cleanedJpeg.orientationRetained).toBe(false);
        expect(app1Segments).toHaveLength(0);
        expect(inspectImageMetadata(cleanedJpeg.outputBytes).detected).toHaveLength(0);
      } else {
        expect(cleanedJpeg.orientationRetained).toBe(true);
        expect(app1Segments).toHaveLength(1);
        const minimalTiff = app1Segments[0].slice(6);
        expect(minimalTiff.byteLength).toBe(26);
        expect(minimalTiff).toEqual(buildMinimalOrientationTiff(orientation));
        expect(parseRawIfd0Tags(minimalTiff)).toEqual([
          { tag: 0x0112, type: 3, value: orientation },
        ]);
      }

      // 2) PNG
      const png = concatBytes(
        new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
        makePngChunk('IHDR', ihdr),
        trns,
        iccp,
        makePngChunk('eXIf', tiff),
        makePngChunk('tEXt', new TextEncoder().encode('Author\0SecretPerson')),
        idat,
        iend
      );
      const cleanedPng = removeImageMetadata(png);
      const rawPngText = new TextDecoder('latin1').decode(cleanedPng.outputBytes);
      expect(rawPngText).not.toContain('Leica-Secret');
      expect(rawPngText).not.toContain('SecretPerson');
      expect(rawPngText).toContain('tRNS');
      expect(rawPngText).toContain('iCCP');
      const afterPng = inspectImageMetadata(cleanedPng.outputBytes);
      expect(afterPng.width).toBe(24);
      expect(afterPng.height).toBe(12);
      if (orientation === 1) {
        expect(cleanedPng.orientationRetained).toBe(false);
        expect(afterPng.detected).toHaveLength(0);
        expect(rawPngText).not.toContain('eXIf');
      } else {
        expect(cleanedPng.orientationRetained).toBe(true);
        expect(afterPng.orientationValue).toBe(orientation);
        expect(afterPng.detected).toEqual([
          { category: 'EXIF', key: 'Orientation', value: String(orientation) },
        ]);
      }

      // 3) WebP (VP8X with ICC + Alpha + EXIF + XMP)
      const vp8xPayload = new Uint8Array(10);
      vp8xPayload[0] = 0x20 | 0x10 | 0x08 | 0x04; // ICC | Alpha | EXIF | XMP
      vp8xPayload[4] = 23;
      vp8xPayload[7] = 11;
      const webpBody = concatBytes(
        new TextEncoder().encode('WEBP'),
        makeRiffChunk('VP8X', vp8xPayload),
        makeRiffChunk('ICCP', iccpWebp),
        makeRiffChunk('ALPH', alphData),
        makeRiffChunk('VP8 ', vp8Data),
        makeRiffChunk('EXIF', tiff),
        makeRiffChunk('XMP ', new TextEncoder().encode('<x:xmpmeta>Secret</x:xmpmeta>'))
      );
      const webp = new Uint8Array(8 + webpBody.byteLength);
      webp.set(new TextEncoder().encode('RIFF'), 0);
      new DataView(webp.buffer).setUint32(4, webpBody.byteLength, true);
      webp.set(webpBody, 8);

      const cleanedWebp = removeImageMetadata(webp);
      const rawWebpText = new TextDecoder('latin1').decode(cleanedWebp.outputBytes);
      expect(rawWebpText).not.toContain('Leica-Secret');
      expect(rawWebpText).not.toContain('XMP ');
      expect(rawWebpText).toContain('ICCP');
      expect(rawWebpText).toContain('ALPH');
      const afterWebp = inspectImageMetadata(cleanedWebp.outputBytes);
      expect(afterWebp.width).toBe(24);
      expect(afterWebp.height).toBe(12);
      // Verify VP8X flags: ICC (0x20) + Alpha (0x10) preserved, XMP (0x04) cleared, EXIF (0x08) only when orientation > 1
      const outVp8xFlags = cleanedWebp.outputBytes[20];
      expect(outVp8xFlags & 0x20).toBe(0x20);
      expect(outVp8xFlags & 0x10).toBe(0x10);
      expect(outVp8xFlags & 0x04).toBe(0);
      if (orientation === 1) {
        expect(cleanedWebp.orientationRetained).toBe(false);
        expect(outVp8xFlags & 0x08).toBe(0);
        expect(afterWebp.detected).toHaveLength(0);
      } else {
        expect(cleanedWebp.orientationRetained).toBe(true);
        expect(outVp8xFlags & 0x08).toBe(0x08);
        expect(afterWebp.orientationValue).toBe(orientation);
        expect(afterWebp.detected).toEqual([
          { category: 'EXIF', key: 'Orientation', value: String(orientation) },
        ]);
      }
    }
  });

  it('rejects invalid EXIF orientation values and unpreservable WebP orientation without VP8X', () => {
    const invalidTiff = makeExifTiff({ orientation: 9 });
    const badJpeg = concatBytes(
      new Uint8Array([0xff, 0xd8]),
      makeJpegSegment(0xe1, concatBytes(new TextEncoder().encode('Exif\0\0'), invalidTiff)),
      makeJpegSegment(0xc0, new Uint8Array([8, 0, 10, 0, 10, 1, 1, 0x11, 0])),
      makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
      new Uint8Array([0xff, 0xd9])
    );
    expect(() => inspectImageMetadata(badJpeg)).toThrow(/EXIF Orientation value.*invalid/i);

    // WebP missing VP8X chunk while containing EXIF orientation=6
    const tiff6 = makeExifTiff({ orientation: 6 });
    const vp8Data = new Uint8Array([0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 16, 0, 16, 0]);
    const body = concatBytes(
      new TextEncoder().encode('WEBP'),
      makeRiffChunk('VP8 ', vp8Data),
      makeRiffChunk('EXIF', tiff6)
    );
    const malformedWebp = new Uint8Array(8 + body.byteLength);
    malformedWebp.set(new TextEncoder().encode('RIFF'), 0);
    new DataView(malformedWebp.buffer).setUint32(4, body.byteLength, true);
    malformedWebp.set(body, 8);
    expect(() => removeImageMetadata(malformedWebp)).toThrow(/VP8X/i);
  });

  it('preserves progressive multi-scan JPEG data, strips APP3..APP15 metadata segments, and rejects trailing data after EOI', () => {
    const tiff = makeExifTiff({ orientation: 3, make: 'Hasselblad-X2D' });
    const app1 = makeJpegSegment(0xe1, concatBytes(new TextEncoder().encode('Exif\0\0'), tiff));
    const app3 = makeJpegSegment(0xe3, new TextEncoder().encode('CUSTOM_META_APP3'));
    const app12 = makeJpegSegment(0xec, new TextEncoder().encode('Ducky_APP12_Secret'));
    const sof2 = makeJpegSegment(0xc2, new Uint8Array([8, 0, 32, 0, 48, 1, 1, 0x11, 0]));
    const scan1 = concatBytes(
      makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 0, 0, 0])),
      new Uint8Array([0x12, 0x34, 0xff, 0xd0, 0x56, 0xff, 0x00, 0x78])
    );
    const scan2 = concatBytes(
      makeJpegSegment(0xda, new Uint8Array([1, 1, 0, 1, 63, 0])),
      new Uint8Array([0x9a, 0xbc, 0xde])
    );
    const progressiveJpeg = concatBytes(
      new Uint8Array([0xff, 0xd8]),
      app1,
      app3,
      app12,
      sof2,
      scan1,
      scan2,
      new Uint8Array([0xff, 0xd9])
    );

    const cleaned = removeImageMetadata(progressiveJpeg);
    const rawText = new TextDecoder('latin1').decode(cleaned.outputBytes);
    expect(rawText).not.toContain('Hasselblad-X2D');
    expect(rawText).not.toContain('CUSTOM_META_APP3');
    expect(rawText).not.toContain('Ducky_APP12_Secret');
    expect(cleaned.orientationValue).toBe(3);
    expect(cleaned.orientationRetained).toBe(true);

    // Verify exact multi-scan compressed payload is preserved byte-for-byte
    const expectedTail = concatBytes(sof2, scan1, scan2, new Uint8Array([0xff, 0xd9]));
    const actualTail = cleaned.outputBytes.slice(
      cleaned.outputBytes.byteLength - expectedTail.byteLength
    );
    expect(actualTail).toEqual(expectedTail);

    // Unexpected trailing data after EOI must be rejected
    const trailingJpeg = concatBytes(progressiveJpeg, new Uint8Array([0x01, 0x02, 0x03]));
    expect(() => inspectImageMetadata(trailingJpeg)).toThrow(/trailing data/i);
  });

  it('removes PDF Info and Metadata XMP strings completely from raw output bytes including unreachable objects', async () => {
    // Independent hand-crafted PDF containing both /Info dictionary and Catalog /Metadata XMP stream
    const xmpStream =
      '<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?><x:xmpmeta xmlns:x="adobe:ns:meta/">CONFIDENTIAL_XMP_MARKER</x:xmpmeta><?xpacket end="w"?>';
    const objects = [
      '1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Metadata 5 0 R >>\nendobj\n',
      '2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n',
      '3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>\nendobj\n',
      '4 0 obj\n<< /Title (SECRET_PDF_TITLE) /Author (SECRET_PDF_AUTHOR) /Subject (SECRET_PDF_SUBJECT) /Keywords (SECRET_KW) /Creator (SECRET_CREATOR) /Producer (SECRET_PRODUCER) /CreationDate (D:20250101000000Z) /ModDate (D:20250102000000Z) >>\nendobj\n',
      `5 0 obj\n<< /Type /Metadata /Subtype /XML /Length ${xmpStream.length} >>\nstream\n${xmpStream}\nendstream\nendobj\n`,
    ];

    let pdf = '%PDF-1.4\n';
    const offsets = [0];
    for (const obj of objects) {
      offsets.push(pdf.length);
      pdf += obj;
    }
    const xrefPos = pdf.length;
    pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i < offsets.length; i += 1) {
      pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
    }
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R /Info 4 0 R >>\nstartxref\n${xrefPos}\n%%EOF\n`;

    const pdfBytes = new TextEncoder().encode(pdf);
    const cleaned = await removePdfMetadata(pdfBytes);

    // Independent raw-byte verification (not using QPDF): none of the secret strings or /Info /Metadata keys remain
    const rawOut = new TextDecoder('latin1').decode(cleaned.outputBytes);
    for (const marker of [
      'SECRET_PDF_TITLE',
      'SECRET_PDF_AUTHOR',
      'SECRET_PDF_SUBJECT',
      'SECRET_KW',
      'SECRET_CREATOR',
      'SECRET_PRODUCER',
      'CONFIDENTIAL_XMP_MARKER',
      '20250101000000Z',
      '20250102000000Z',
    ]) {
      expect(rawOut).not.toContain(marker);
    }
    expect(rawOut).not.toMatch(/\/Info\b/);
    expect(rawOut).not.toMatch(/\/Metadata\b/);
  });

  it('cancels active metadata inspection and cleans up worker on rapid navigation or cancel', async () => {
    const prevWindow = globalThis.window;
    const prevWorker = globalThis.Worker;
    globalThis.window = { isSecureContext: true, crypto: globalThis.crypto };
    try {
      let terminated = 0;
      class FakeWorker {
        constructor() {
          this.listeners = new Map();
        }
        addEventListener(type, fn) {
          this.listeners.set(type, fn);
        }
        postMessage() {
          // Deliberately never responds before cancellation
        }
        terminate() {
          terminated += 1;
        }
      }
      globalThis.Worker = FakeWorker;

      const inspectTool = {
        id: 'metadata-inspect',
        engineStatus: 'ready',
        workerReady: true,
      };

      const controller = createWorkerController({
        createWorker: () => new FakeWorker(),
      });

      const firstOp = controller.startOperation(inspectTool, {
        file: new Blob([new Uint8Array([0xff, 0xd8, 0xff, 0xd9])]),
      });
      firstOp.cancel();
      await expect(firstOp.promise).rejects.toMatchObject({ code: 'OPERATION_CANCELLED' });
      expect(terminated).toBe(1);

      // Rapid second operation after cancel succeeds cleanly
      class QuickWorker {
        constructor() {
          this.listeners = new Map();
        }
        addEventListener(type, fn) {
          this.listeners.set(type, fn);
        }
        postMessage(msg) {
          setTimeout(() => {
            this.listeners.get('message')?.({
              data: {
                type: 'result',
                operationId: msg.operationId,
                buffer: null,
                metadata: { format: 'jpeg', width: 10, height: 10, detected: [] },
              },
            });
          }, 0);
        }
        terminate() {}
      }

      const controller2 = createWorkerController({
        createWorker: () => new QuickWorker(),
      });
      const secondOp = controller2.startOperation(inspectTool, {
        file: new Blob([new Uint8Array([0xff, 0xd8, 0xff, 0xd9])]),
      });
      const result = await secondOp.promise;
      expect(result.metadata.format).toBe('jpeg');
    } finally {
      globalThis.window = prevWindow;
      globalThis.Worker = prevWorker;
    }
  });
});
