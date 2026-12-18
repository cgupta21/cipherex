import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateSync, inflateSync } from 'node:zlib';
import { expect, test } from '@playwright/test';
import { PDFDict, PDFDocument, PDFName, StandardFonts, degrees, rgb } from 'pdf-lib';
import { runQpdfCommand } from '../../src/pdf/qpdf-engine.js';

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const SENTINELS = [
  'PAGE1_SECRET_TEXT',
  'PAGE2_SECRET_TEXT',
  'TOP_SECRET_PDF_TITLE',
  'SECRET_AUTHOR',
  'SECRET_SUBJECT',
  'SECRET_KEYWORD',
  'SECRET_FORM_VALUE',
  'SECRET_ATTACHMENT_SENTINEL',
];

function makePngChunk(type, data) {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  const typeBytes = Buffer.from(type, 'ascii');
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  typeBytes.copy(out, 4);
  data.copy(out, 8);
  let crc = 0xffffffff;
  for (let i = 4; i < 8 + data.length; i++) crc = table[(crc ^ out[i]) & 0xff] ^ (crc >>> 8);
  out.writeUInt32BE((crc ^ 0xffffffff) >>> 0, 8 + data.length);
  return out;
}

function buildTestPngWithText() {
  const width = 40;
  const height = 40;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6; // RGBA

  // Valid 40x40 RGBA scanlines (filter byte 0 + 40*4 bytes per row).
  // Left half opaque red, right half opaque blue so coordinate mapping and
  // preservation of unredacted pixels can be verified independently.
  const raw = Buffer.alloc(height * (1 + width * 4), 0);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (1 + width * 4);
    raw[rowStart] = 0; // filter None
    for (let x = 0; x < width; x += 1) {
      const px = rowStart + 1 + x * 4;
      const color = x < width / 2 ? [220, 40, 40, 255] : [30, 150, 230, 255];
      raw[px] = color[0];
      raw[px + 1] = color[1];
      raw[px + 2] = color[2];
      raw[px + 3] = color[3];
    }
  }
  const idat = deflateSync(raw);

  return Buffer.concat([
    PNG_SIGNATURE,
    makePngChunk('IHDR', ihdr),
    makePngChunk('tEXt', Buffer.from('Author\0RedactSourceAuthor')),
    makePngChunk('IDAT', idat),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

async function buildSentinelPdf() {
  const doc = await PDFDocument.create();
  doc.setTitle('TOP_SECRET_PDF_TITLE');
  doc.setAuthor('SECRET_AUTHOR');
  doc.setSubject('SECRET_SUBJECT');
  doc.setKeywords(['SECRET_KEYWORD']);
  const font = await doc.embedFont(StandardFonts.Helvetica);

  // Page 1 is 400x300 rotated 90 degrees (displayed 300x400).
  // Displayed mapping (x' = y, y' = x) places the blue PDF right strip at the
  // bottom of the rotated view, making rotation accuracy observable.
  const p1 = doc.addPage([400, 300]);
  p1.setRotation(degrees(90));
  p1.drawRectangle({
    x: 0,
    y: 0,
    width: 400,
    height: 300,
    color: rgb(0.9, 0.15, 0.15),
  });
  p1.drawRectangle({
    x: 300,
    y: 0,
    width: 100,
    height: 300,
    color: rgb(0.1, 0.25, 0.9),
  });
  p1.drawText('PAGE1_SECRET_TEXT', {
    x: 40,
    y: 150,
    size: 18,
    font,
    color: rgb(1, 1, 1),
  });

  // Page 2 has MediaBox [0 0 400 300] and CropBox [50 50 350 250]
  // (displayed 300x200). The red strip at PDF x < 50 lies outside the crop
  // box and must not appear in the rendered/exported page.
  const p2 = doc.addPage([400, 300]);
  p2.setCropBox(50, 50, 300, 200);
  p2.drawRectangle({
    x: 0,
    y: 0,
    width: 40,
    height: 300,
    color: rgb(0.95, 0.1, 0.1),
  });
  p2.drawRectangle({
    x: 50,
    y: 50,
    width: 300,
    height: 100,
    color: rgb(0.1, 0.25, 0.9),
  });
  p2.drawRectangle({
    x: 50,
    y: 150,
    width: 300,
    height: 100,
    color: rgb(0.1, 0.7, 0.2),
  });
  p2.drawText('PAGE2_SECRET_TEXT', {
    x: 60,
    y: 230,
    size: 14,
    font,
    color: rgb(0, 0, 0),
  });

  const form = doc.getForm();
  const field = form.createTextField('secret_field');
  field.setText('SECRET_FORM_VALUE');
  field.addToPage(p1, { x: 150, y: 100, width: 120, height: 30 });
  await doc.attach(Buffer.from('SECRET_ATTACHMENT_SENTINEL'), 'secret.txt', {
    mimeType: 'text/plain',
  });

  return Buffer.from(await doc.save());
}

function parsePngChunks(bytes) {
  const buf = Buffer.from(bytes);
  if (!buf.subarray(0, 8).equals(PNG_SIGNATURE)) {
    throw new Error('Not a PNG file.');
  }
  const chunks = [];
  let width = 0;
  let height = 0;
  let bitDepth = 0;
  let colorType = 0;
  let interlace = 0;
  const idat = [];
  let offset = 8;
  while (offset + 12 <= buf.length) {
    const length = buf.readUInt32BE(offset);
    const type = buf.toString('ascii', offset + 4, offset + 8);
    const data = buf.subarray(offset + 8, offset + 8 + length);
    chunks.push(type);
    if (type === 'IHDR') {
      width = data.readUInt32BE(0);
      height = data.readUInt32BE(4);
      bitDepth = data[8];
      colorType = data[9];
      interlace = data[12];
    } else if (type === 'IDAT') {
      idat.push(data);
    }
    offset += 12 + length;
  }
  return { chunks, width, height, bitDepth, colorType, interlace, idat };
}

function paethPredictor(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a);
  const pb = Math.abs(p - b);
  const pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  if (pb <= pc) return b;
  return c;
}

/** Independent pure-Node PNG decoder used to verify exported pixels. */
function decodePngPixels(bytes) {
  const parsed = parsePngChunks(bytes);
  if (parsed.bitDepth !== 8 || parsed.interlace !== 0) {
    throw new Error(
      `Unsupported PNG format: depth=${parsed.bitDepth} interlace=${parsed.interlace}`
    );
  }
  const channels = { 0: 1, 2: 3, 6: 4 }[parsed.colorType];
  if (!channels) {
    throw new Error(`Unsupported PNG color type ${parsed.colorType}.`);
  }
  const { width, height } = parsed;
  const inflated = inflateSync(Buffer.concat(parsed.idat));
  const stride = width * channels;
  const rgba = Buffer.alloc(width * height * 4);
  let prev = Buffer.alloc(stride);
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (stride + 1);
    const filter = inflated[rowStart];
    const line = Buffer.from(inflated.subarray(rowStart + 1, rowStart + 1 + stride));
    for (let i = 0; i < stride; i += 1) {
      const left = i >= channels ? line[i - channels] : 0;
      const up = prev[i];
      const upLeft = i >= channels ? prev[i - channels] : 0;
      let predictor = 0;
      if (filter === 1) predictor = left;
      else if (filter === 2) predictor = up;
      else if (filter === 3) predictor = Math.floor((left + up) / 2);
      else if (filter === 4) predictor = paethPredictor(left, up, upLeft);
      else if (filter !== 0) throw new Error(`Unsupported PNG filter ${filter}.`);
      line[i] = (line[i] + predictor) & 0xff;
    }
    for (let x = 0; x < width; x += 1) {
      const si = x * channels;
      const di = (y * width + x) * 4;
      if (channels === 4) {
        rgba[di] = line[si];
        rgba[di + 1] = line[si + 1];
        rgba[di + 2] = line[si + 2];
        rgba[di + 3] = line[si + 3];
      } else if (channels === 3) {
        rgba[di] = line[si];
        rgba[di + 1] = line[si + 1];
        rgba[di + 2] = line[si + 2];
        rgba[di + 3] = 255;
      } else {
        rgba[di] = line[si];
        rgba[di + 1] = line[si];
        rgba[di + 2] = line[si];
        rgba[di + 3] = 255;
      }
    }
    prev = line;
  }
  return { width, height, channels, data: rgba };
}

function getPngPixel(image, x, y) {
  const i = (y * image.width + x) * 4;
  return [image.data[i], image.data[i + 1], image.data[i + 2], image.data[i + 3]];
}

function expectRgbClose(actual, expected, tolerance = 4) {
  for (let i = 0; i < 3; i += 1) {
    expect(Math.abs(actual[i] - expected[i])).toBeLessThanOrEqual(tolerance);
  }
}

function expectReddish(pixel) {
  expect(pixel[0]).toBeGreaterThan(170);
  expect(pixel[1]).toBeLessThan(110);
  expect(pixel[2]).toBeLessThan(110);
}

function expectBlueish(pixel) {
  expect(pixel[2]).toBeGreaterThan(170);
  expect(pixel[0]).toBeLessThan(110);
  expect(pixel[1]).toBeLessThan(160);
}

function expectGreenish(pixel) {
  expect(pixel[1]).toBeGreaterThan(120);
  expect(pixel[0]).toBeLessThan(110);
  expect(pixel[2]).toBeLessThan(130);
}

/** Independently extract raw decoded raster images from an image-only PDF. */
async function extractPdfImages(pdfBytes) {
  const doc = await PDFDocument.load(pdfBytes);
  return doc.getPages().map((page, pageIndex) => {
    const size = page.getSize();
    const resources = page.node.Resources();
    const xObjects = resources?.lookup(PDFName.of('XObject'));
    if (!(xObjects instanceof PDFDict)) {
      throw new Error(`Page ${pageIndex + 1} has no XObject image dictionary.`);
    }
    const entries = Array.from(xObjects.entries());
    if (entries.length !== 1) {
      throw new Error(`Expected 1 image XObject on page ${pageIndex + 1}, got ${entries.length}.`);
    }
    const stream = doc.context.lookup(entries[0][1]);
    const dict = stream.dict;
    const width = dict.lookup(PDFName.of('Width')).asNumber();
    const height = dict.lookup(PDFName.of('Height')).asNumber();
    const colorSpace = dict.lookup(PDFName.of('ColorSpace'))?.toString?.() ?? '';
    const filter = dict.lookup(PDFName.of('Filter'))?.toString?.() ?? '';
    const channels = colorSpace.includes('RGB') ? 3 : colorSpace.includes('Gray') ? 1 : 0;
    if (!channels) {
      throw new Error(`Unsupported extracted image color space: ${colorSpace}`);
    }
    if (filter !== '/FlateDecode') {
      throw new Error(`Unexpected extracted image filter: ${filter}`);
    }
    const raw = inflateSync(Buffer.from(stream.contents));
    if (raw.length !== width * height * channels) {
      throw new Error(
        `Decoded image length mismatch: ${raw.length} versus ${width * height * channels}.`
      );
    }
    return {
      pageIndex,
      pageWidth: size.width,
      pageHeight: size.height,
      width,
      height,
      channels,
      raw,
    };
  });
}

function getPdfPixel(image, x, y) {
  const i = (y * image.width + x) * image.channels;
  if (image.channels === 1) {
    return [image.raw[i], image.raw[i], image.raw[i]];
  }
  return [image.raw[i], image.raw[i + 1], image.raw[i + 2]];
}

function countNonBlackPixels(image, box) {
  let count = 0;
  let first = null;
  for (let y = box.top; y < box.bottom; y += 1) {
    for (let x = box.left; x < box.right; x += 1) {
      const pixel = getPdfPixel(image, x, y);
      if (pixel[0] !== 0 || pixel[1] !== 0 || pixel[2] !== 0) {
        count += 1;
        if (!first) first = { x, y, pixel };
      }
    }
  }
  return { count, first };
}

async function installWorkerTracker(page) {
  await page.addInitScript(() => {
    window.__cipherexWorkerStats = { created: 0, terminated: 0 };
    const NativeWorker = window.Worker;
    function TrackingWorker(...args) {
      const worker = new NativeWorker(...args);
      window.__cipherexWorkerStats.created += 1;
      const terminate = worker.terminate.bind(worker);
      worker.terminate = () => {
        window.__cipherexWorkerStats.terminated += 1;
        return terminate();
      };
      return worker;
    }
    TrackingWorker.prototype = NativeWorker.prototype;
    window.Worker = TrackingWorker;
  });
}

function collectPageObjects(qpdfJson) {
  const objects = qpdfJson?.qpdf?.[1] ?? {};
  return Object.values(objects)
    .filter((entry) => entry?.value?.['/Type'] === '/Page')
    .map((entry) => entry.value);
}

test.describe('Phase 08 Permanent Redaction E2E', () => {
  test('redacts a PNG image destructively, strips metadata, and verifies opaque black and unredacted pixels', async ({
    page,
  }) => {
    test.setTimeout(45000);
    const externalRequests = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (
        url.protocol !== 'blob:' &&
        url.hostname !== '127.0.0.1' &&
        url.hostname !== 'localhost'
      ) {
        externalRequests.push(req.url());
      }
    });

    const png = buildTestPngWithText();
    await page.goto('/#tool/redact');
    await expect(page.locator('#work-status')).toHaveText('ACTIVE');

    await page.locator('#file-picker').setInputFiles({
      name: 'sensitive.png',
      mimeType: 'image/png',
      buffer: png,
    });
    await expect(page.locator('#redact-editor')).toBeVisible({ timeout: 15000 });

    // Add region, undo, redo, confirm, and export
    await page.locator('#redact-add-region').click();
    await expect(page.locator('#redact-count')).toContainText('1 total redaction region');
    await page.locator('#redact-undo').click();
    await expect(page.locator('#redact-count')).toContainText('0 total redaction regions');
    await page.locator('#redact-redo').click();
    await expect(page.locator('#redact-count')).toContainText('1 total redaction region');

    await page.locator('#redact-confirm-export').check();
    await expect(page.locator('#process')).toBeEnabled();
    await page.locator('#process').click();

    const dlLink = page.locator('#work-result a[download="sensitive-redacted.png"]');
    await expect(dlLink.or(page.locator('#work-result.work-result-error'))).toBeVisible({
      timeout: 15000,
    });
    if (await page.locator('#work-result.work-result-error').isVisible()) {
      throw new Error(
        `Unexpected PNG redaction error: ${await page.locator('#work-result').textContent()}`
      );
    }
    await expect(dlLink).toBeVisible();
    const dlPromise = page.waitForEvent('download');
    await dlLink.click();
    const dl = await dlPromise;
    const outBytes = await readFileAsync(await dl.path());

    const parsedPng = parsePngChunks(outBytes);
    // Browsers may add harmless color-space chunks (sRGB/sBIT/gAMA/cHRM) or encoder-private
    // ancillary chunks (Firefox's canvas encoder emits a random 16-byte "deBG" chunk) when
    // encoding a brand-new PNG. No textual/EXIF/timestamp metadata chunks from the source
    // may survive, which is also independently enforced by inspectImageMetadata().
    const allowedChunks = new Set([
      'IHDR',
      'IDAT',
      'IEND',
      'sRGB',
      'sBIT',
      'gAMA',
      'cHRM',
      'pHYs',
      'deBG',
    ]);
    const disallowedChunks = parsedPng.chunks.filter((type) => !allowedChunks.has(type));
    expect(disallowedChunks).toEqual([]);
    expect(outBytes.toString('latin1')).not.toContain('RedactSourceAuthor');

    // Independently decode exported PNG bytes in Node and verify exact pixels.
    const decoded = decodePngPixels(outBytes);
    expect(decoded.width).toBe(40);
    expect(decoded.height).toBe(40);

    // Added region is normalized (0.1, 0.1, 0.3, 0.15) on 40x40:
    // floor/ceil pixel box is x 4..15, y 4..9.
    for (let y = 4; y < 10; y += 1) {
      for (let x = 4; x < 16; x += 1) {
        expect(getPngPixel(decoded, x, y)).toEqual([0, 0, 0, 255]);
      }
    }

    // Boundary pixels just outside the redaction remain original opaque colors.
    expectRgbClose(getPngPixel(decoded, 3, 7), [220, 40, 40, 255]);
    expectRgbClose(getPngPixel(decoded, 16, 7), [220, 40, 40, 255]);
    expectRgbClose(getPngPixel(decoded, 8, 10), [220, 40, 40, 255]);
    expectRgbClose(getPngPixel(decoded, 8, 3), [220, 40, 40, 255]);
    // Unredacted right half and lower area remain intact.
    expectRgbClose(getPngPixel(decoded, 30, 7), [30, 150, 230, 255]);
    expectRgbClose(getPngPixel(decoded, 8, 30), [220, 40, 40, 255]);
    expectRgbClose(getPngPixel(decoded, 39, 39), [30, 150, 230, 255]);

    expect(externalRequests).toEqual([]);
  });

  test('reconstructs a multi-page rotated and cropped PDF into an image-only PDF with exact pixels, no hidden content, and cleanup', async ({
    page,
    browserName,
  }, testInfo) => {
    test.setTimeout(90000);
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-redact-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'secret.pdf');
    const externalRequests = [];
    const failedResponses = [];
    const consoleWarnings = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (
        url.protocol !== 'blob:' &&
        url.hostname !== '127.0.0.1' &&
        url.hostname !== 'localhost'
      ) {
        externalRequests.push(req.url());
      }
    });
    page.on('response', (response) => {
      if (response.status() >= 400) {
        failedResponses.push(`${response.status()} ${response.url()}`);
      }
    });
    page.on('console', (message) => {
      if (message.type() === 'warning' || message.type() === 'error') {
        consoleWarnings.push(message.text());
      }
    });
    await installWorkerTracker(page);

    try {
      await writeFile(inputPath, await buildSentinelPdf());
      await page.goto('/#tool/redact');
      await page.locator('#file-picker').setInputFiles(inputPath);

      await expect(page.locator('#redact-editor')).toBeVisible({ timeout: 30000 });
      await expect(page.locator('#redact-page-indicator')).toHaveText('Page 1 / 2');
      await expect
        .poll(() => page.locator('#redact-canvas').evaluate((canvas) => canvas.width))
        .toBeGreaterThan(0);

      // Add region (0.1, 0.1, 0.3, 0.15) on page 1, then add region on page 2.
      await page.locator('#redact-add-region').click();
      await page.locator('#redact-next-page').click();
      await expect(page.locator('#redact-page-indicator')).toHaveText('Page 2 / 2');
      await expect
        .poll(() => page.locator('#redact-canvas').evaluate((canvas) => canvas.width))
        .toBeGreaterThan(0);
      await page.locator('#redact-add-region').click();
      await expect(page.locator('#redact-count')).toContainText('2 total redaction regions');

      const beforeExport = await page.evaluate(() => window.__cipherexWorkerStats);
      await page.locator('#redact-confirm-export').check();
      await page.locator('#process').click();

      const dlLink = page.locator('#work-result a[download="secret-redacted.pdf"]');
      await expect(dlLink.or(page.locator('#work-result.work-result-error'))).toBeVisible({
        timeout: 45000,
      });
      if (await page.locator('#work-result.work-result-error').isVisible()) {
        throw new Error(
          `Unexpected PDF redaction error: ${await page.locator('#work-result').textContent()}`
        );
      }
      await expect(dlLink).toBeVisible();
      const dlPromise = page.waitForEvent('download');
      await dlLink.click();
      const dl = await dlPromise;
      const outBytes = await readFileAsync(await dl.path());

      // Export's PDF.js document must be destroyed via loadingTask.destroy (v6 teardown).
      await expect
        .poll(() => page.evaluate(() => window.__cipherexWorkerStats.terminated))
        .toBeGreaterThan(beforeExport.terminated);
      const afterExport = await page.evaluate(() => window.__cipherexWorkerStats);
      expect(afterExport.created).toBeGreaterThan(beforeExport.created);

      // Hidden original content: sentinel text, metadata, form field, and attachment must be gone.
      const outText = outBytes.toString('latin1');
      for (const sentinel of SENTINELS) {
        expect(outText).not.toContain(sentinel);
      }
      const reloaded = await PDFDocument.load(outBytes);
      expect(reloaded.getPageCount()).toBe(2);
      expect(reloaded.getTitle()).toBeUndefined();
      expect(reloaded.getAuthor()).toBeUndefined();
      expect(reloaded.getSubject()).toBeUndefined();
      expect(reloaded.getKeywords()).toBeUndefined();

      const qpdfRes = await runQpdfCommand({
        args: ['--json', '/in.pdf'],
        inputBytes: new Uint8Array(outBytes),
      });
      expect(qpdfRes.exitCode).toBe(0);
      const qpdfJsonText = qpdfRes.stdout;
      for (const sentinel of SENTINELS) {
        expect(qpdfJsonText).not.toContain(sentinel);
      }
      const parsedQpdf = JSON.parse(qpdfJsonText);
      expect(parsedQpdf.acroform.hasacroform).toBe(false);
      expect(parsedQpdf.acroform.fields).toEqual([]);
      expect(parsedQpdf.attachments).toEqual({});
      expect(parsedQpdf.outlines).toEqual([]);
      const pageObjects = collectPageObjects(parsedQpdf);
      expect(pageObjects.length).toBe(2);
      for (const pageObj of pageObjects) {
        expect(pageObj['/Annots'] ?? []).toEqual([]);
        const fontDict = pageObj['/Resources']?.['/Font'];
        if (fontDict !== undefined) {
          expect(fontDict).toEqual({});
        }
        const xObjects = pageObj['/Resources']?.['/XObject'] ?? {};
        expect(Object.keys(xObjects).length).toBeGreaterThan(0);
        for (const ref of Object.values(xObjects)) {
          const imageEntry = parsedQpdf.qpdf[1][`obj:${ref}`];
          const imageDict = imageEntry?.value ?? imageEntry?.stream?.dict;
          expect(imageDict?.['/Subtype']).toBe('/Image');
        }
      }

      // Independently decode raw raster images embedded in the output PDF.
      const images = await extractPdfImages(outBytes);
      expect(images.length).toBe(2);

      // Page 1: rotated 90° (displayed 300x400) at 150 DPI -> 625x834 pixels.
      const page1 = images[0];
      expect(page1.pageWidth).toBeCloseTo(300, 5);
      expect(page1.pageHeight).toBeCloseTo(400, 5);
      expect(page1.width).toBe(625);
      expect(page1.height).toBe(834);
      const page1Box = { left: 62, top: 83, right: 250, bottom: 209 };
      const page1NonBlack = countNonBlackPixels(page1, page1Box);
      expect(page1NonBlack.count).toBe(0);
      expect(page1NonBlack.first).toBeNull();

      // Unredacted colored content in the rotated coordinate space is preserved.
      expectReddish(getPdfPixel(page1, 61, 93)); // just left of redaction
      expectReddish(getPdfPixel(page1, 250, 93)); // just right of redaction
      expectReddish(getPdfPixel(page1, 125, 209)); // just below redaction
      expectReddish(getPdfPixel(page1, 500, 167)); // PDF top-right maps to displayed upper-right
      expectReddish(getPdfPixel(page1, 31, 167)); // PDF top-left maps to displayed upper-left
      expectReddish(getPdfPixel(page1, 500, 42)); // PDF top edge maps to displayed left edge
      expectBlueish(getPdfPixel(page1, 125, 709)); // PDF right strip maps to displayed bottom band
      expectReddish(getPdfPixel(page1, 531, 417)); // right edge is not the blue bottom band

      // Page 2: CropBox (300x200) at 150 DPI -> 625x417 pixels.
      const page2 = images[1];
      expect(page2.pageWidth).toBeCloseTo(300, 5);
      expect(page2.pageHeight).toBeCloseTo(200, 5);
      expect(page2.width).toBe(625);
      expect(page2.height).toBe(417);
      const page2Box = { left: 62, top: 41, right: 250, bottom: 105 };
      const page2NonBlack = countNonBlackPixels(page2, page2Box);
      expect(page2NonBlack.count).toBe(0);
      expect(page2NonBlack.first).toBeNull();

      // CropBox coordinates: top green half and bottom blue half remain; the red
      // strip outside the CropBox must be completely clipped (zero reddish pixels).
      expectGreenish(getPdfPixel(page2, 531, 62)); // green top-right, outside redaction
      expectGreenish(getPdfPixel(page2, 93, 166)); // green below redaction box
      expectBlueish(getPdfPixel(page2, 312, 333)); // blue bottom half
      expectBlueish(getPdfPixel(page2, 12, 333)); // clipped left edge is blue, not red
      let reddishPage2 = 0;
      for (let y = 0; y < page2.height; y += 1) {
        for (let x = 0; x < page2.width; x += 1) {
          const [r, g, b] = getPdfPixel(page2, x, y);
          if (r > 170 && g < 90 && b < 90) reddishPage2 += 1;
        }
      }
      expect(reddishPage2).toBe(0);

      // PDF.js warning about missing standardFontDataUrl (or asset load failures) must be gone.
      expect(consoleWarnings.filter((text) => /standardFontDataUrl|font data/i.test(text))).toEqual(
        []
      );
      expect(failedResponses).toEqual([]);
      expect(externalRequests).toEqual([]);

      // Resetting disposes the preview PDF.js document and terminates its worker.
      await page.locator('#reset').click();
      await expect
        .poll(async () => {
          const stats = await page.evaluate(() => window.__cipherexWorkerStats);
          return stats.created - stats.terminated;
        })
        .toBe(0);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test('cancels an in-progress PDF redaction without producing a download and cleans up resources', async ({
    page,
  }) => {
    test.setTimeout(90000);
    await installWorkerTracker(page);
    const pdfBytes = await buildSentinelPdf();

    await page.goto('/#tool/redact');
    await page.locator('#file-picker').setInputFiles({
      name: 'cancel.pdf',
      mimeType: 'application/pdf',
      buffer: pdfBytes,
    });
    await expect(page.locator('#redact-editor')).toBeVisible({ timeout: 30000 });
    await expect(page.locator('#redact-page-indicator')).toHaveText('Page 1 / 2');

    await page.locator('#redact-add-region').click();
    await page.locator('#redact-confirm-export').check();
    await page.locator('#process').click();
    await expect(page.locator('#cancel-op')).toBeVisible();
    await page.locator('#cancel-op').click();

    const errorResult = page.locator('#work-result.work-result-error');
    await expect(errorResult).toBeVisible({ timeout: 30000 });
    await expect(errorResult).toContainText('Redaction cancelled by user.');
    await expect(page.locator('#work-result a[download]')).toHaveCount(0);
    await expect(page.locator('#cancel-op')).toBeHidden();
    await expect(page.locator('#process')).toBeEnabled();

    // Resetting after cancellation must terminate the preview PDF.js worker.
    await page.locator('#reset').click();
    await expect
      .poll(async () => {
        const stats = await page.evaluate(() => window.__cipherexWorkerStats);
        return stats.created - stats.terminated;
      })
      .toBe(0);
  });
});
