import { createHash } from 'node:crypto';
import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

test.describe('Phase 05 Hash Generator & Integrity Verification E2E', () => {
  test('hashes files and UTF-8 text across SHA-256, SHA-384, and SHA-512 without loading QPDF WASM', async ({
    page,
  }) => {
    const wasmRequests = [];
    page.on('request', (req) => {
      if (new URL(req.url()).pathname.endsWith('.wasm')) {
        wasmRequests.push(req.url());
      }
    });

    const payload = Buffer.from('CIPHEREX-HASH-E2E-PAYLOAD');
    const expected256 = createHash('sha256').update(payload).digest('hex');
    const expected384 = createHash('sha384').update(payload).digest('hex');
    const expected512 = createHash('sha512').update(payload).digest('hex');

    await page.goto('/#tool/hash');
    await page.locator('#file-picker').setInputFiles({
      name: 'sample.bin',
      mimeType: 'application/octet-stream',
      buffer: payload,
    });
    await page.locator('#hash-alg-SHA-384').check();
    await page.locator('#hash-alg-SHA-512').check();
    await page.locator('#process').click();

    await expect(page.locator('#work-result')).toContainText(expected256, { timeout: 15000 });
    await expect(page.locator('#work-result')).toContainText(expected384);
    await expect(page.locator('#work-result')).toContainText(expected512);

    const dlLink = page.locator('#work-result a[download="sample.bin-checksums.txt"]');
    await expect(dlLink).toBeVisible();
    const dlPromise = page.waitForEvent('download');
    await dlLink.click();
    const dl = await dlPromise;
    const reportText = (await readFileAsync(await dl.path())).toString('utf8');
    expect(reportText).toContain(`SHA-256: ${expected256}`);
    expect(reportText).toContain(`SHA-512: ${expected512}`);

    // Text mode with exact significant whitespace
    await page.locator('#hash-mode-text').click();
    await page.locator('#field-hash-text').fill('  abc  ');
    await page.locator('#hash-alg-SHA-384').uncheck();
    await page.locator('#hash-alg-SHA-512').uncheck();
    await page.locator('#process').click();

    const spacedExpected = createHash('sha256').update('  abc  ', 'utf8').digest('hex');
    await expect(page.locator('#work-result')).toContainText(spacedExpected, { timeout: 15000 });
    expect(wasmRequests).toHaveLength(0);
  });

  test('verifies expected checksums (MATCH/MISMATCH) and compares two files end-to-end', async ({
    page,
  }) => {
    const fileA = Buffer.from('CIPHEREX-INTEGRITY-ORIGINAL');
    const fileB = Buffer.from('CIPHEREX-INTEGRITY-MODIFIED');
    const expected256 = createHash('sha256').update(fileA).digest('hex');

    await page.goto('/#tool/integrity');
    await page.locator('#file-picker').setInputFiles({
      name: 'orig.bin',
      mimeType: 'application/octet-stream',
      buffer: fileA,
    });
    // Accepts uppercase hex
    await page.locator('#field-expected-checksum').fill(expected256.toUpperCase());
    await page.locator('#process').click();

    await expect(page.locator('#work-result')).toContainText('MATCH — SHA-256', { timeout: 15000 });
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'match');

    // Single-byte mismatch
    const tampered = Buffer.from(fileA);
    tampered[0] ^= 0x01;
    await page.locator('#file-picker').setInputFiles({
      name: 'tampered.bin',
      mimeType: 'application/octet-stream',
      buffer: tampered,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MISMATCH — SHA-256', {
      timeout: 15000,
    });

    // Mode B: Compare two files (MATCH then MISMATCH)
    await page.locator('#integrity-mode-compare').click();
    await page.locator('#file-picker').setInputFiles({
      name: 'a.bin',
      mimeType: 'application/octet-stream',
      buffer: fileA,
    });
    await page.locator('#file-picker-compare').setInputFiles({
      name: 'a-copy.bin',
      mimeType: 'application/octet-stream',
      buffer: fileA,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MATCH — SHA-256', { timeout: 15000 });

    await page.locator('#file-picker-compare').setInputFiles({
      name: 'b.bin',
      mimeType: 'application/octet-stream',
      buffer: fileB,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MISMATCH — SHA-256', {
      timeout: 15000,
    });
  });

  test('hashes a disk-backed 50 MiB file at the exact boundary while keeping UI responsive', async ({
    page,
    browserName,
  }, testInfo) => {
    test.setTimeout(120000);
    const size = 50 * 1024 * 1024;
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-hash50m-${browserName}-${testInfo.workerIndex}-`)
    );
    const filePath = join(tempDir, 'boundary-50mib.bin');

    try {
      const buf = Buffer.alloc(size, 0x3c);
      buf[0] = 0x11;
      buf[size - 1] = 0x99;
      const expected = createHash('sha256').update(buf).digest('hex');
      await writeFile(filePath, buf);

      await page.goto('/#tool/hash');
      await page.locator('#file-picker').setInputFiles(filePath);
      await page.locator('#process').click();

      // Verify navigation remains responsive while the worker hashes 50 MiB.
      await page.locator('#more-tools summary').click();
      await expect(page.locator('#more-tools')).toHaveAttribute('open', '');
      await page.keyboard.press('Escape');
      await expect(page.locator('#more-tools')).not.toHaveAttribute('open', '');
      await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark');

      await expect(page.locator('#work-result')).toContainText(expected, { timeout: 90000 });
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
