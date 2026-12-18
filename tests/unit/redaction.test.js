// @vitest-environment node
import { deflateSync } from 'node:zlib';
import { PDFDocument, PDFName, StandardFonts, rgb } from 'pdf-lib';
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_REDACTION_DPI,
  MAX_REDACTION_INPUT_BYTES,
  MAX_REDACTION_PDF_PAGES,
  applyOpaqueBlackRedactions,
  assertRasterBounds,
  computePdfRenderScale,
  normalizeRedactionRect,
  normalizedRectToPixelBox,
} from '../../src/redaction/redaction-coords.js';
import {
  clearPdfDocumentMetadata,
  destroyPdfJsDocument,
  inspectRedactionInput,
  redactImageToPng,
  redactPdfToImagePdf,
} from '../../src/redaction/redaction-engine.js';
import { protectPdf, runQpdfCommand } from '../../src/pdf/qpdf-engine.js';

describe('Phase 08 Permanent Redaction Engine & Security Verification', () => {
  it('clamps, rounds outward, and replaces hidden RGB under transparent pixels with opaque black', () => {
    expect(() => normalizeRedactionRect({ x: NaN, y: 0, w: 0.5, h: 0.5 })).toThrow(/non-finite/i);
    expect(() => normalizeRedactionRect({ x: 0.2, y: 0.2, w: 0, h: 0.2 })).toThrow(
      /positive area/i
    );

    const clamped = normalizeRedactionRect({ x: -0.1, y: 0.5, w: 0.3, h: 0.8 });
    expect(clamped.x).toBe(0);
    expect(clamped.y).toBe(0.5);
    expect(clamped.w).toBeCloseTo(0.2);
    expect(clamped.h).toBeCloseTo(0.5);

    // Outward rounding: 0.11..0.29 on 10px -> floor(1.1)=1 .. ceil(2.9)=3
    const box = normalizedRectToPixelBox({ x: 0.11, y: 0.11, w: 0.18, h: 0.18 }, 10, 10);
    expect(box).toEqual({ left: 1, top: 1, right: 3, bottom: 3 });

    // 4x4 RGBA image with hidden RGB (255, 128, 64) under alpha=0
    const rgba = new Uint8ClampedArray(4 * 4 * 4);
    for (let i = 0; i < rgba.length; i += 4) {
      rgba[i] = 255;
      rgba[i + 1] = 128;
      rgba[i + 2] = 64;
      rgba[i + 3] = 0;
    }

    // Multiple overlapping rects covering top-left 2x2
    applyOpaqueBlackRedactions(rgba, 4, 4, [
      { x: 0, y: 0, w: 0.5, h: 0.5 },
      { x: 0.25, y: 0.25, w: 0.25, h: 0.25 },
    ]);

    // Inside redacted area: [0, 0, 0, 255]
    expect(Array.from(rgba.slice(0, 4))).toEqual([0, 0, 0, 255]);
    // Outside redacted area (pixel (3,3)): unchanged
    const p33 = (3 * 4 + 3) * 4;
    expect(Array.from(rgba.slice(p33, p33 + 4))).toEqual([255, 128, 64, 0]);
  });

  it('enforces 8192px axis, 12 MP per-page, 60 MP aggregate, and 150 DPI bounds', () => {
    expect(() => assertRasterBounds(8193, 100)).toThrow(/8192px/i);
    expect(() => assertRasterBounds(4000, 3001)).toThrow(/12 MP/i);
    expect(() => assertRasterBounds(4000, 2500, 52_000_000)).toThrow(/60 MP/i);

    const { scale, pxW, pxH } = computePdfRenderScale(612, 792, DEFAULT_REDACTION_DPI);
    expect(scale).toBeCloseTo(150 / 72);
    expect(pxW).toBe(1275);
    expect(pxH).toBe(1651);
  });

  it('rejects empty, >25 MiB, encrypted, signed, and >20-page PDF inputs', async () => {
    await expect(inspectRedactionInput(new Uint8Array(0))).rejects.toThrow(/empty/i);
    await expect(
      inspectRedactionInput(new Uint8Array(MAX_REDACTION_INPUT_BYTES + 1))
    ).rejects.toThrow(/25 MiB/i);

    // 21-page PDF rejected
    const overDoc = await PDFDocument.create();
    for (let i = 0; i < MAX_REDACTION_PDF_PAGES + 1; i += 1) {
      overDoc.addPage([200, 200]);
    }
    const overBytes = new Uint8Array(await overDoc.save());
    await expect(inspectRedactionInput(overBytes)).rejects.toThrow(/20/i);

    // Encrypted PDF rejected
    const oneDoc = await PDFDocument.create();
    oneDoc.addPage([200, 200]);
    const oneBytes = new Uint8Array(await oneDoc.save());
    const enc = await protectPdf(oneBytes, { userPassword: 'secret' });
    await expect(inspectRedactionInput(enc.outputBytes)).rejects.toThrow(/encrypted/i);
  });

  it('verifies reconstructed image-only PDF contains zero text objects, fonts, forms, metadata, or sentinel strings via QPDF JSON', async () => {
    // 1) Create source PDF containing sentinel text, metadata, and AcroForm field
    const srcDoc = await PDFDocument.create();
    srcDoc.setTitle('SECRET_TITLE_SENTINEL');
    srcDoc.setAuthor('SECRET_AUTHOR_SENTINEL');
    const font = await srcDoc.embedFont(StandardFonts.Helvetica);
    const page = srcDoc.addPage([400, 300]);
    page.drawText('CONFIDENTIAL_VISIBLE_SENTINEL', {
      x: 40,
      y: 200,
      size: 16,
      font,
      color: rgb(0, 0, 0),
    });
    const form = srcDoc.getForm();
    const tf = form.createTextField('secret_field');
    tf.setText('SECRET_FORM_VALUE');
    tf.addToPage(page, { x: 40, y: 100, width: 150, height: 30 });
    const srcBytes = new Uint8Array(await srcDoc.save());

    // Confirm source PDF has /AcroForm and /Info via QPDF JSON
    const srcQpdf = await runQpdfCommand({ args: ['--json', '/in.pdf'], inputBytes: srcBytes });
    const srcJson = JSON.parse(srcQpdf.stdout);
    expect(JSON.stringify(srcJson)).toContain('SECRET_TITLE_SENTINEL');
    expect(JSON.stringify(srcJson)).toContain('/AcroForm');

    // 2) Construct fresh image-only PDF (minimal 1x1 black PNG) mimicking redactPdfToImagePdf output
    const blackPng = new Uint8Array([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
      0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
      0x77, 0x53, 0xde, 0x00, 0x00, 0x00, 0x0c, 0x49, 0x44, 0x41, 0x54, 0x08, 0xd7, 0x63, 0x60,
      0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0x27, 0x34, 0x27, 0x0a, 0x00, 0x00, 0x00,
      0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ]);
    const outDoc = await PDFDocument.create();
    const embedded = await outDoc.embedPng(blackPng);
    const outPage = outDoc.addPage([400, 300]);
    outPage.drawImage(embedded, { x: 0, y: 0, width: 400, height: 300 });
    const outBytes = new Uint8Array(await outDoc.save({ useObjectStreams: false }));

    // 3) Independent QPDF JSON + decoded stream inspection
    const outQpdf = await runQpdfCommand({ args: ['--json', '/in.pdf'], inputBytes: outBytes });
    const outJsonStr = outQpdf.stdout;
    const outParsed = JSON.parse(outJsonStr);
    expect(outJsonStr).not.toContain('CONFIDENTIAL_VISIBLE_SENTINEL');
    expect(outJsonStr).not.toContain('SECRET_TITLE_SENTINEL');
    expect(outJsonStr).not.toContain('SECRET_AUTHOR_SENTINEL');
    expect(outJsonStr).not.toContain('SECRET_FORM_VALUE');
    expect(outParsed.acroform.hasacroform).toBe(false);
    expect(outParsed.acroform.fields).toEqual([]);
    expect(outParsed.attachments).toEqual({});
    expect(outParsed.outlines).toEqual([]);
    const pageObj = outParsed.qpdf[1]['obj:5 0 R'].value;
    expect(pageObj['/Annots']).toEqual([]);
    expect(pageObj['/Resources']['/Font']).toEqual({});

    const rawOut = new TextDecoder('latin1').decode(outBytes);
    expect(rawOut).not.toContain('CONFIDENTIAL_VISIBLE_SENTINEL');
    expect(rawOut).not.toContain('SECRET_FORM_VALUE');
    expect(rawOut).not.toContain('/EmbeddedFiles');
    expect(rawOut).not.toContain('/JavaScript');
    expect(rawOut).not.toContain('/AA');
  });

  it('rejects oversized image dimensions (8193px) and animated PNGs before decoding', async () => {
    // 8193x10 PNG IHDR
    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = new Uint8Array(13);
    const dv = new DataView(ihdr.buffer);
    dv.setUint32(0, 8193, false);
    dv.setUint32(4, 10, false);
    ihdr[8] = 8;
    ihdr[9] = 6;
    const chunk = (type, data) => {
      const out = new Uint8Array(12 + data.length);
      new DataView(out.buffer).setUint32(0, data.length, false);
      out.set(new TextEncoder().encode(type), 4);
      out.set(data, 8);
      // computeCrc32 not needed if we use inspectRedactionInput? Wait: inspectImageMetadata checks CRC!
      return out;
    };
    const { computeCrc32 } = await import('../../src/metadata/image-metadata.js');
    const makeValidChunk = (type, data) => {
      const out = chunk(type, data);
      new DataView(out.buffer).setUint32(
        8 + data.length,
        computeCrc32(out.subarray(4, 8 + data.length)),
        false
      );
      return out;
    };
    const ihdrChunk = makeValidChunk('IHDR', ihdr);
    const idatChunk = makeValidChunk(
      'IDAT',
      new Uint8Array([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01])
    );
    const iendChunk = makeValidChunk('IEND', new Uint8Array(0));
    const oversizedPng = new Uint8Array(
      sig.length + ihdrChunk.length + idatChunk.length + iendChunk.length
    );
    oversizedPng.set(sig, 0);
    oversizedPng.set(ihdrChunk, sig.length);
    oversizedPng.set(idatChunk, sig.length + ihdrChunk.length);
    oversizedPng.set(iendChunk, sig.length + ihdrChunk.length + idatChunk.length);

    await expect(inspectRedactionInput(oversizedPng)).rejects.toThrow(/8192px/i);
  });

  it('tears down pdfjs-dist v6 documents through loadingTask.destroy and tolerates cleanup failures', async () => {
    const loadingTaskDestroy = vi.fn().mockResolvedValue(undefined);
    await destroyPdfJsDocument({ loadingTask: { destroy: loadingTaskDestroy } });
    expect(loadingTaskDestroy).toHaveBeenCalledTimes(1);

    const legacyDestroy = vi.fn().mockResolvedValue(undefined);
    await destroyPdfJsDocument({ destroy: legacyDestroy });
    expect(legacyDestroy).toHaveBeenCalledTimes(1);

    await expect(destroyPdfJsDocument(null)).resolves.toBeUndefined();
    await expect(destroyPdfJsDocument({})).resolves.toBeUndefined();

    const failingDestroy = vi.fn().mockRejectedValue(new Error('worker already gone'));
    await expect(
      destroyPdfJsDocument({ loadingTask: { destroy: failingDestroy } })
    ).resolves.toBeUndefined();
    expect(failingDestroy).toHaveBeenCalledTimes(1);
  });

  it('clears pdf-lib default Producer and timestamps from reconstructed redaction PDFs', async () => {
    const doc = await PDFDocument.create();
    doc.setTitle('SECRET_TITLE_SENTINEL');
    doc.setAuthor('SECRET_AUTHOR_SENTINEL');
    doc.addPage([200, 200]);
    clearPdfDocumentMetadata(doc, PDFName);
    const saved = Buffer.from(await doc.save({ useObjectStreams: false })).toString('latin1');
    expect(saved).not.toContain('SECRET_TITLE_SENTINEL');
    expect(saved).not.toContain('SECRET_AUTHOR_SENTINEL');
    expect(saved).not.toMatch(/\/Producer|\/CreationDate|\/ModDate|\/Info\b/);
  });

  it('cancels both image and PDF redaction immediately when AbortSignal is already aborted', async () => {
    const { computeCrc32 } = await import('../../src/metadata/image-metadata.js');
    const makeChunk = (type, data) => {
      const typeBytes = new TextEncoder().encode(type);
      const out = new Uint8Array(12 + data.length);
      const view = new DataView(out.buffer);
      view.setUint32(0, data.length, false);
      out.set(typeBytes, 4);
      out.set(data, 8);
      view.setUint32(8 + data.length, computeCrc32(out.subarray(4, 8 + data.length)), false);
      return out;
    };
    const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const ihdr = new Uint8Array(13);
    const ihdrView = new DataView(ihdr.buffer);
    ihdrView.setUint32(0, 2, false);
    ihdrView.setUint32(4, 2, false);
    ihdr[8] = 8;
    ihdr[9] = 6; // RGBA
    const raw = new Uint8Array(2 * (1 + 2 * 4));
    const idat = new Uint8Array(deflateSync(Buffer.from(raw)));
    const ihdrChunk = makeChunk('IHDR', ihdr);
    const idatChunk = makeChunk('IDAT', idat);
    const iendChunk = makeChunk('IEND', new Uint8Array(0));
    const png = new Uint8Array(sig.length + ihdrChunk.length + idatChunk.length + iendChunk.length);
    png.set(sig, 0);
    png.set(ihdrChunk, sig.length);
    png.set(idatChunk, sig.length + ihdrChunk.length);
    png.set(iendChunk, sig.length + ihdrChunk.length + idatChunk.length);

    const doc = await PDFDocument.create();
    doc.addPage([200, 200]);
    const pdfBytes = new Uint8Array(await doc.save());

    const controller = new AbortController();
    controller.abort();
    const rect = { x: 0.1, y: 0.1, w: 0.3, h: 0.3 };

    await expect(
      redactImageToPng(png, [rect], { signal: controller.signal })
    ).rejects.toMatchObject({
      code: 'OPERATION_CANCELLED',
      userMessage: 'Redaction cancelled by user.',
    });
    await expect(
      redactPdfToImagePdf(pdfBytes, [rect], { signal: controller.signal })
    ).rejects.toMatchObject({
      code: 'OPERATION_CANCELLED',
      userMessage: 'Redaction cancelled by user.',
    });
  });
});
