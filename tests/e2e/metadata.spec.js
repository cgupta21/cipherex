import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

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

function buildTestPng() {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(12, 0);
  ihdr.writeUInt32BE(12, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('tEXt', Buffer.from('Author\0PlaywrightUser')),
    makePngChunk('IDAT', Buffer.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01])),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildTestPdfWithMetadata() {
  const h = '%PDF-1.4\n';
  const o1 = '1 0 obj\n<</Type/Catalog/Pages 2 0 R/Metadata 4 0 R>>\nendobj\n';
  const o2 = '2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n';
  const o3 = '3 0 obj\n<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>\nendobj\n';
  const xmp = '<x:xmpmeta>PlaywrightAuthor</x:xmpmeta>';
  const o4 = `4 0 obj\n<</Type/Metadata/Subtype/XML/Length ${xmp.length}>>\nstream\n${xmp}\nendstream\nendobj\n`;
  const o5 = '5 0 obj\n<</Title(SecretDoc)/Author(Alice)/ModDate(D:20260101000000Z)>>\nendobj\n';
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
  return Buffer.from(
    `${h}${body}${xref}trailer\n<</Size 6/Root 1 0 R/Info 5 0 R>>\nstartxref\n${px}\n%%EOF\n`
  );
}

test.describe('Phase 04 Metadata Removal E2E', () => {
  test('inspects, removes, and verifies PNG metadata removal end-to-end', async ({ page }) => {
    const png = buildTestPng();

    await page.goto('/#tool/metadata');
    await page.locator('#file-picker').setInputFiles({
      name: 'photo.png',
      mimeType: 'image/png',
      buffer: png,
    });

    await expect(page.locator('#metadata-panel')).toBeVisible({ timeout: 15000 });
    await expect(page.locator('#metadata-panel')).toContainText('Author: PlaywrightUser');
    await expect(page.locator('#process')).toBeEnabled();

    await page.locator('#process').click();
    const dlLink = page.locator('#work-result a[download="photo-cleaned.png"]');
    await expect(dlLink).toBeVisible({ timeout: 15000 });

    const dlPromise = page.waitForEvent('download');
    await dlLink.click();
    const dl = await dlPromise;
    const cleanedBytes = await readFileAsync(await dl.path());

    // Re-inspect cleaned PNG to confirm metadata is removed
    await page.locator('#file-picker').setInputFiles({
      name: 'photo-cleaned.png',
      mimeType: 'image/png',
      buffer: cleanedBytes,
    });
    await expect(page.locator('#metadata-panel')).toContainText(
      'No supported metadata fields detected.',
      { timeout: 15000 }
    );
  });

  test('inspects, removes, and verifies PDF metadata removal (including ModDate)', async ({
    page,
    browserName,
  }, testInfo) => {
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-meta-pdf-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'report.pdf');
    const cleanedPath = join(tempDir, 'report-cleaned.pdf');

    try {
      await writeFile(inputPath, buildTestPdfWithMetadata());

      await page.goto('/#tool/metadata');
      await page.locator('#file-picker').setInputFiles(inputPath);

      await expect(page.locator('#metadata-panel')).toBeVisible({ timeout: 30000 });
      await expect(page.locator('#metadata-panel')).toContainText('Author: Alice');
      await expect(page.locator('#metadata-panel')).toContainText('ModDate');

      await page.locator('#process').click();
      const dlLink = page.locator('#work-result a[download="report-cleaned.pdf"]');
      await expect(dlLink).toBeVisible({ timeout: 30000 });

      const dlPromise = page.waitForEvent('download');
      await dlLink.click();
      const dl = await dlPromise;
      await dl.saveAs(cleanedPath);

      await page.locator('#file-picker').setInputFiles(cleanedPath);
      await expect(page.locator('#metadata-panel')).toContainText(
        'No supported metadata fields detected.',
        { timeout: 30000 }
      );
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
