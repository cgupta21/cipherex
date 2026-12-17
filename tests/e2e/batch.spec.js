import { createHash } from 'node:crypto';
import { readFile as readFileAsync } from 'node:fs/promises';
import { unzipSync } from 'fflate';
import { expect, test } from '@playwright/test';

test.describe('Phase 07 Batch Processing E2E', () => {
  test('processes batch hashing, batch encryption, and partial decryption failures cleanly', async ({
    page,
  }) => {
    const fileA = Buffer.from('CIPHEREX-BATCH-ALPHA');
    const fileB = Buffer.from('CIPHEREX-BATCH-BETA');
    const hashA = createHash('sha256').update(fileA).digest('hex');
    const hashB = createHash('sha256').update(fileB).digest('hex');

    await page.goto('/#tool/batch');
    await expect(page.locator('#work-status')).toHaveText('ACTIVE');

    // 1) Batch Hash Generation
    await page.locator('#batch-operation').selectOption('hash');
    await page.locator('#file-picker').setInputFiles([
      { name: 'alpha.txt', mimeType: 'text/plain', buffer: fileA },
      { name: 'beta.txt', mimeType: 'text/plain', buffer: fileB },
    ]);
    await expect(page.locator('#batch-queue-list .batch-item')).toHaveCount(2);
    await page.locator('#process').click();

    await expect(page.locator('#work-result')).toContainText('Batch complete (2/2 succeeded)', {
      timeout: 30000,
    });
    await expect(page.locator('#batch-queue-list')).toContainText(hashA);
    await expect(page.locator('#batch-queue-list')).toContainText(hashB);

    // 2) Batch Encryption
    await page.locator('#batch-operation').selectOption('encrypt');
    await page.locator('#file-picker').setInputFiles([
      { name: 'a.txt', mimeType: 'text/plain', buffer: fileA },
      { name: 'b.txt', mimeType: 'text/plain', buffer: fileB },
    ]);
    await page.locator('#field-password').fill('batch-pass-123');
    await page.locator('#field-confirm-password').fill('batch-pass-123');
    await page.locator('#process').click();

    await expect(page.locator('#work-result')).toContainText('Batch complete (2/2 succeeded)', {
      timeout: 30000,
    });
    const zipLink = page.locator('#batch-download-zip');
    await expect(zipLink).toBeVisible();
    const zipDlPromise = page.waitForEvent('download');
    await zipLink.click();
    const zipDl = await zipDlPromise;
    const zipBytes = await readFileAsync(await zipDl.path());
    expect(zipBytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))).toBe(true);
    const unzipped = unzipSync(new Uint8Array(zipBytes));
    expect(Object.keys(unzipped).sort()).toEqual(['a.txt.cipherex', 'b.txt.cipherex']);

    // 3) Partial failure in Batch Decryption (corrupted .cipherex)
    await page.locator('#batch-operation').selectOption('decrypt');
    await page.locator('#file-picker').setInputFiles([
      { name: 'bad1.cipherex', mimeType: 'application/octet-stream', buffer: Buffer.alloc(80, 1) },
      { name: 'bad2.cipherex', mimeType: 'application/octet-stream', buffer: Buffer.alloc(80, 2) },
    ]);
    await page.locator('#field-password').fill('batch-pass-123');
    await page.locator('#process').click();

    await expect(page.locator('#work-result')).toContainText('0 succeeded, 2 failed', {
      timeout: 30000,
    });
    await expect(page.locator('#batch-retry-failed')).toBeVisible();

    // 4) Batch cancellation stops active/pending items cleanly using larger payloads so #cancel-op is active
    await page.locator('#batch-clear').click();
    await page.locator('#batch-operation').selectOption('encrypt');
    const bigPayload = Buffer.alloc(1024 * 1024, 3);
    await page.locator('#file-picker').setInputFiles([
      { name: 'c1.bin', mimeType: 'application/octet-stream', buffer: bigPayload },
      { name: 'c2.bin', mimeType: 'application/octet-stream', buffer: bigPayload },
      { name: 'c3.bin', mimeType: 'application/octet-stream', buffer: bigPayload },
      { name: 'c4.bin', mimeType: 'application/octet-stream', buffer: bigPayload },
    ]);
    await page.locator('#field-password').fill('cancel-pass');
    await page.locator('#field-confirm-password').fill('cancel-pass');
    await page.locator('#process').click();

    const cancelBtn = page.locator('#cancel-op');
    await expect(cancelBtn).toBeVisible({ timeout: 10000 });
    await cancelBtn.click();
    await expect(page.locator('#work-result')).toContainText(/cancelled/i, { timeout: 15000 });

    // 5) Subsequent batch operation succeeds cleanly after cancellation
    await page.locator('#batch-clear').click();
    await page.locator('#batch-operation').selectOption('hash');
    await page
      .locator('#file-picker')
      .setInputFiles([{ name: 'after-cancel.txt', mimeType: 'text/plain', buffer: fileA }]);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('Batch complete (1/1 succeeded)', {
      timeout: 15000,
    });
    await expect(page.locator('#batch-queue-list')).toContainText(hashA);
  });
});
