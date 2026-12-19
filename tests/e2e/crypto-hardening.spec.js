import { readFileSync } from 'node:fs';
import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expect, test } from '@playwright/test';

const nodeFixture = JSON.parse(
  readFileSync(resolve(process.cwd(), 'tests/fixtures/cipherex-v1-node-fixture.json'), 'utf8')
);

test.describe('Phase 02A Cryptographic Hardening E2E', () => {
  test('decrypts independent Node.js native crypto fixture byte-for-byte', async ({ page }) => {
    const fixtureBytes = Buffer.from(nodeFixture.containerHex, 'hex');

    await page.goto('/#tool/decrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'node-fixture.cipherex',
      mimeType: 'application/octet-stream',
      buffer: fixtureBytes,
    });
    await page.locator('#field-password').fill(nodeFixture.password);
    await page.locator('#process').click();

    const downloadPromise = page.waitForEvent('download');
    const link = page.locator(`#work-result a[download="${nodeFixture.expectedFilename}"]`);
    await expect(link).toBeVisible({ timeout: 20000 });
    await link.click();

    const download = await downloadPromise;
    const restoredPath = await download.path();
    const restoredBytes = await readFileAsync(restoredPath);
    expect(restoredBytes.toString('hex')).toBe(nodeFixture.expectedPlaintextHex);
    await expect(page.locator('#field-password')).toHaveValue('');
  });

  test('cancels active operation cleanly and prevents stale errors on rapid navigation', async ({
    page,
  }) => {
    const sample = Buffer.alloc(1024 * 1024, 0x41);

    await page.goto('/#tool/encrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'cancel-test.bin',
      mimeType: 'application/octet-stream',
      buffer: sample,
    });
    await page.locator('#field-password').fill('cancel-passphrase');
    await page.locator('#field-confirm-password').fill('cancel-passphrase');
    await page.locator('#process').click();

    // Cancel active operation
    const cancelBtn = page.locator('#cancel-op');
    if (await cancelBtn.isVisible()) {
      await cancelBtn.click();
      await expect(page.locator('#field-password')).toHaveValue('');
      await expect(page.locator('#work-result a[download]')).toHaveCount(0);
    }

    // Rapid navigation during active operation should not leak stale errors onto target workspace
    await page.locator('#file-picker').setInputFiles({
      name: 'nav-test.bin',
      mimeType: 'application/octet-stream',
      buffer: sample,
    });
    await page.locator('#field-password').fill('nav-passphrase');
    await page.locator('#field-confirm-password').fill('nav-passphrase');
    await page.locator('#process').click();
    await page.goto('/#tool/decrypt');

    await expect(page.locator('#work-title')).toHaveText('File Decryption');
    await expect(page.locator('#work-result')).toBeHidden();
  });

  test('produces unique ciphertexts across repeated encryptions after reset', async ({ page }) => {
    const payload = Buffer.from('repeatable-payload');

    await page.goto('/#tool/encrypt');
    const runOnce = async () => {
      await page.locator('#file-picker').setInputFiles({
        name: 'repeat.txt',
        mimeType: 'text/plain',
        buffer: payload,
      });
      await page.locator('#field-password').fill('repeat-passphrase');
      await page.locator('#field-confirm-password').fill('repeat-passphrase');
      await page.locator('#process').click();

      const dlPromise = page.waitForEvent('download');
      const link = page.locator('#work-result a[download="encrypted-file.cipherex"]');
      await expect(link).toBeVisible({ timeout: 20000 });
      await link.click();
      const dl = await dlPromise;
      const bytes = await readFileAsync(await dl.path());
      await page.locator('#reset').click();
      return bytes;
    };

    const first = await runOnce();
    const second = await runOnce();
    expect(first.equals(second)).toBe(false);
  });

  for (const [label, sizeBytes] of [
    ['1 MiB', 1024 * 1024],
    ['10 MiB', 10 * 1024 * 1024],
    ['50 MiB', 50 * 1024 * 1024],
  ]) {
    test(`benchmarks ${label} encryption, decryption, and UI responsiveness`, async ({
      page,
      browserName,
    }, testInfo) => {
      test.setTimeout(90000);
      const slug = label.replace(/\s+/g, '');
      const tempDir = await mkdtemp(
        join(tmpdir(), `cipherex-bench-${browserName}-${testInfo.workerIndex}-`)
      );
      const inputPath = join(tempDir, `bench-${slug}.bin`);
      const encryptedPath = join(tempDir, `bench-${slug}.cipherex`);
      const decryptedPath = join(tempDir, `bench-${slug}-restored.bin`);

      const data = Buffer.alloc(sizeBytes, 0x5a);
      data[0] = 0x01;
      data[sizeBytes - 1] = 0x02;

      try {
        await writeFile(inputPath, data);

        await page.goto('/#tool/encrypt');
        await page.locator('#file-picker').setInputFiles(inputPath);
        await page.locator('#field-password').fill('benchmark-passphrase');
        await page.locator('#field-confirm-password').fill('benchmark-passphrase');

        const encStart = Date.now();
        await page.locator('#process').click();

        // Verify main-thread UI remains responsive during Web Worker processing
        await page.locator('#more-tools summary').click();
        await expect(page.locator('#more-tools')).toHaveAttribute('open', '');
        await page.keyboard.press('Escape');
        await expect(page.locator('#more-tools')).not.toHaveAttribute('open', '');
        await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark');

        const encLink = page.locator('#work-result a[download="encrypted-file.cipherex"]');
        await expect(encLink).toBeVisible({ timeout: 60000 });
        const encMs = Date.now() - encStart;

        const encDlPromise = page.waitForEvent('download');
        await encLink.click();
        const encDl = await encDlPromise;
        await encDl.saveAs(encryptedPath);

        await page.goto('/#tool/decrypt');
        await page.locator('#file-picker').setInputFiles(encryptedPath);
        await page.locator('#field-password').fill('benchmark-passphrase');

        const decStart = Date.now();
        await page.locator('#process').click();
        const decLink = page.locator(`#work-result a[download="bench-${slug}.bin"]`);
        await expect(decLink).toBeVisible({ timeout: 60000 });
        const decMs = Date.now() - decStart;

        const decDlPromise = page.waitForEvent('download');
        await decLink.click();
        const decDl = await decDlPromise;
        await decDl.saveAs(decryptedPath);

        const restoredBytes = await readFileAsync(decryptedPath);
        expect(restoredBytes.byteLength).toBe(sizeBytes);
        expect(restoredBytes.equals(data)).toBe(true);

        // performance.memory (Chromium-only) measures main-thread JS heap only,
        // excluding dedicated Web Worker heaps and native browser/Blob buffers.
        const mainThreadHeapMiB = await page.evaluate(() => {
          if (performance && performance.memory) {
            return (performance.memory.usedJSHeapSize / (1024 * 1024)).toFixed(1);
          }
          return null;
        });

        console.log(
          `[BENCHMARK ${browserName}] ${label}: encrypt=${encMs}ms, decrypt=${decMs}ms, mainThreadJSHeap=${
            mainThreadHeapMiB ? `${mainThreadHeapMiB} MiB (excludes worker/native)` : 'unsupported'
          }`
        );
      } finally {
        await rm(tempDir, { recursive: true, force: true });
      }
    });
  }
});
