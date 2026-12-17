import { mkdtemp, readFile as readFileAsync, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

test.describe('Phase 07 Secure Archives E2E', () => {
  test('creates and opens a multi-file encrypted archive with byte-for-byte integrity and wrong-password rejection', async ({
    page,
    browserName,
  }, testInfo) => {
    const externalRequests = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.protocol === 'blob:') {
        // Allow same-origin Blob download URLs (e.g., blob:http://127.0.0.1:4173/...)
        let blobHost = '';
        try {
          blobHost = new URL(url.pathname).hostname;
        } catch {
          blobHost = '';
        }
        if (blobHost !== '127.0.0.1' && blobHost !== 'localhost') {
          externalRequests.push(req.url());
        }
        return;
      }
      if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
        externalRequests.push(req.url());
      }
    });
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-arch-${browserName}-${testInfo.workerIndex}-`)
    );
    const archivePath = join(tempDir, 'archive.cipherex');

    try {
      const file1 = Buffer.from('CIPHEREX-ARCHIVE-FILE-ONE');
      const file2 = Buffer.from([0x00, 0x11, 0x22, 0xfe, 0xff]);

      await page.goto('/#tool/archive');
      await expect(page.locator('#work-status')).toHaveText('ACTIVE');

      await page.locator('#file-picker').setInputFiles([
        { name: 'one.txt', mimeType: 'text/plain', buffer: file1 },
        { name: 'two.bin', mimeType: 'application/octet-stream', buffer: file2 },
      ]);
      await expect(page.locator('#archive-size-summary')).toContainText('2 files');

      await page.locator('#field-password').fill('archive-secret-pass');
      await page.locator('#field-confirm-password').fill('archive-secret-pass');
      await expect(page.locator('#process')).toBeEnabled();
      await page.locator('#process').click();

      const encLink = page.locator('#work-result a[download="archive.cipherex"]');
      await expect(encLink).toBeVisible({ timeout: 30000 });
      const dlPromise = page.waitForEvent('download');
      await encLink.click();
      const dl = await dlPromise;
      await dl.saveAs(archivePath);

      // Open mode: wrong password rejected
      await page.locator('#archive-mode-open').click();
      await page.locator('#file-picker').setInputFiles(archivePath);
      await page.locator('#field-password').fill('wrong-password');
      await page.locator('#process').click();
      await expect(page.locator('#work-result')).toContainText(
        'Incorrect password or the encrypted file has been modified.',
        { timeout: 30000 }
      );

      // Open mode: correct password extracts individual files
      await page.locator('#field-password').fill('archive-secret-pass');
      await page.locator('#process').click();

      const link1 = page.locator('#work-result a[download="one.txt"]');
      const link2 = page.locator('#work-result a[download="two.bin"]');
      await expect(link1).toBeVisible({ timeout: 30000 });
      await expect(link2).toBeVisible();

      const dl1Promise = page.waitForEvent('download');
      await link1.click();
      const dl1 = await dl1Promise;
      expect((await readFileAsync(await dl1.path())).equals(file1)).toBe(true);

      const dl2Promise = page.waitForEvent('download');
      await link2.click();
      const dl2 = await dl2Promise;
      expect((await readFileAsync(await dl2.path())).equals(file2)).toBe(true);
      expect(externalRequests).toEqual([]);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
