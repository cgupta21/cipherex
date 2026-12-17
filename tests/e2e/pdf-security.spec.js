import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

function buildSamplePdfBytes({ pageCount = 2, paddingBytes = 0 } = {}) {
  const objects = [];
  const pageIds = [];
  const firstPageId = 3;
  for (let i = 0; i < pageCount; i++) {
    pageIds.push(`${firstPageId + i} 0 R`);
  }
  objects.push(`1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n`);
  objects.push(`2 0 obj\n<</Type/Pages/Count ${pageCount}/Kids[${pageIds.join(' ')}]>>\nendobj\n`);
  for (let i = 0; i < pageCount; i++) {
    let padComment = '';
    if (i === 0 && paddingBytes > 0) {
      const line = `%${'A'.repeat(1000)}\n`;
      padComment = `\n${line.repeat(Math.ceil(paddingBytes / line.length))}`;
    }
    objects.push(
      `${firstPageId + i} 0 obj\n<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>${padComment}\nendobj\n`
    );
  }

  const header = '%PDF-1.4\n';
  let body = '';
  const offsets = [0];
  let cursor = header.length;
  for (const obj of objects) {
    offsets.push(cursor);
    body += obj;
    cursor += obj.length;
  }
  const xrefOffset = header.length + body.length;
  let xref = `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<</Size ${offsets.length}/Root 1 0 R>>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(header + body + xref + trailer);
}

test.describe('Phase 03 PDF Security E2E', () => {
  test('lazy-loads QPDF WASM only when PDF tools run and makes zero external requests', async ({
    page,
  }) => {
    const wasmRequests = [];
    const externalRequests = [];

    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
        externalRequests.push(req.url());
      }
      if (url.pathname.endsWith('.wasm')) {
        wasmRequests.push(url.pathname);
      }
    });

    await page.goto('/');
    await page.goto('/#tool/encrypt');
    expect(wasmRequests).toHaveLength(0);
    expect(externalRequests).toHaveLength(0);
  });

  test('protects and unlocks a PDF end-to-end with wrong-password and unencrypted rejection', async ({
    page,
    browserName,
  }, testInfo) => {
    // Aligned with 90s PDF worker operation timeout across protect + wrong-pw + unlock steps
    test.setTimeout(120000);
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-pdf-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'sample.pdf');
    const protectedPath = join(tempDir, 'sample-protected.pdf');
    const unlockedPath = join(tempDir, 'sample-unlocked.pdf');

    try {
      await writeFile(inputPath, buildSamplePdfBytes({ pageCount: 2 }));

      // Protect PDF
      await page.goto('/#tool/pdf-protect');
      await page.locator('#file-picker').setInputFiles(inputPath);
      await page.locator('#field-password').fill('pdf-open-secret');
      await page.locator('#field-confirm-password').fill('pdf-open-secret');
      await expect(page.locator('#process')).toBeEnabled();
      await page.locator('#process').click();

      const encLink = page.locator('#work-result a[download="sample-protected.pdf"]');
      await expect(encLink.or(page.locator('#work-result.work-result-error'))).toBeVisible({
        timeout: 90000,
      });
      if (await page.locator('#work-result.work-result-error').isVisible()) {
        throw new Error(
          `Unexpected PDF protection error: ${await page.locator('#work-result').textContent()}`
        );
      }
      await expect(encLink).toBeVisible();
      const encDlPromise = page.waitForEvent('download');
      await encLink.click();
      const encDl = await encDlPromise;
      await encDl.saveAs(protectedPath);

      await expect(page.locator('#field-password')).toHaveValue('');

      // Unlocking requires authorization checkbox
      await page.goto('/#tool/pdf-unlock');
      await page.locator('#file-picker').setInputFiles(protectedPath);
      await page.locator('#field-password').fill('wrong-password');
      await expect(page.locator('#process')).toBeDisabled();

      await page.locator('#field-auth-confirm').check();
      await expect(page.locator('#process')).toBeEnabled();
      await page.locator('#process').click();
      await expect(page.locator('#work-result')).toContainText(/incorrect|password/i, {
        timeout: 90000,
      });

      // Valid unlock
      await page.locator('#field-password').fill('pdf-open-secret');
      await page.locator('#process').click();

      const decLink = page.locator('#work-result a[download="sample-protected-unlocked.pdf"]');
      await expect(decLink.or(page.locator('#work-result.work-result-error'))).toBeVisible({
        timeout: 90000,
      });
      if (await page.locator('#work-result.work-result-error').isVisible()) {
        throw new Error(
          `Unexpected PDF unlock error: ${await page.locator('#work-result').textContent()}`
        );
      }
      await expect(decLink).toBeVisible();
      const decDlPromise = page.waitForEvent('download');
      await decLink.click();
      const decDl = await decDlPromise;
      await decDl.saveAs(unlockedPath);

      const unlockedBytes = await readFileAsync(unlockedPath);
      expect(unlockedBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');

      // Unencrypted PDF should report no protection present
      await page.locator('#file-picker').setInputFiles(unlockedPath);
      await page.locator('#process').click();
      await expect(page.locator('#work-result')).toContainText(/not password-protected/i, {
        timeout: 90000,
      });
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test('processes a disk-backed 5 MiB PDF reliably', async ({ page, browserName }, testInfo) => {
    test.setTimeout(90000);
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-pdf5m-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'large-5mib.pdf');
    const protectedPath = join(tempDir, 'large-5mib-protected.pdf');

    try {
      await writeFile(
        inputPath,
        buildSamplePdfBytes({ pageCount: 2, paddingBytes: 5 * 1024 * 1024 })
      );

      await page.goto('/#tool/pdf-protect');
      await page.locator('#file-picker').setInputFiles(inputPath);
      await page.locator('#field-password').fill('large-pdf-pw');
      await page.locator('#field-confirm-password').fill('large-pdf-pw');
      await page.locator('#process').click();

      const encDlPromise = page.waitForEvent('download');
      const encLink = page.locator('#work-result a[download="large-5mib-protected.pdf"]');
      await expect(encLink).toBeVisible({ timeout: 60000 });
      await encLink.click();
      const encDl = await encDlPromise;
      await encDl.saveAs(protectedPath);

      const outBytes = await readFileAsync(protectedPath);
      expect(outBytes.subarray(0, 5).toString('ascii')).toBe('%PDF-');
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test('recovers cleanly after a malformed PDF error and processes a valid PDF next', async ({
    page,
    browserName,
  }, testInfo) => {
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-pdfrec-${browserName}-${testInfo.workerIndex}-`)
    );
    const badPath = join(tempDir, 'malformed.pdf');
    const goodPath = join(tempDir, 'valid.pdf');

    try {
      await writeFile(badPath, Buffer.from('%PDF-1.4\n1 0 obj\n<<broken'));
      await writeFile(goodPath, buildSamplePdfBytes({ pageCount: 1 }));

      await page.goto('/#tool/pdf-protect');
      await page.locator('#file-picker').setInputFiles(badPath);
      await page.locator('#field-password').fill('recovery-pw');
      await page.locator('#field-confirm-password').fill('recovery-pw');
      await page.locator('#process').click();
      await expect(page.locator('#work-result')).toContainText(/damaged|not a valid PDF/i, {
        timeout: 30000,
      });

      await page.locator('#file-picker').setInputFiles(goodPath);
      await page.locator('#field-password').fill('recovery-pw');
      await page.locator('#field-confirm-password').fill('recovery-pw');
      await page.locator('#process').click();
      await expect(page.locator('#work-result a[download="valid-protected.pdf"]')).toBeVisible({
        timeout: 30000,
      });
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
