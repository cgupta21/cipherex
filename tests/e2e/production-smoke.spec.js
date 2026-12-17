import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

const TOOL_IDS = [
  'encrypt',
  'decrypt',
  'pdf-protect',
  'pdf-unlock',
  'metadata',
  'hash',
  'integrity',
  'password',
  'archive',
  'sign',
  'redact',
  'batch',
];

function buildSyntheticPdfBytes() {
  const h = '%PDF-1.4\n';
  const o1 = '1 0 obj\n<</Type/Catalog/Pages 2 0 R>>\nendobj\n';
  const o2 = '2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n';
  const o3 = '3 0 obj\n<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>\nendobj\n';
  const p1 = h.length;
  const p2 = p1 + o1.length;
  const p3 = p2 + o2.length;
  const px = p3 + o3.length;
  const pad = (n) => String(n).padStart(10, '0');
  const xref = `xref\n0 4\n0000000000 65535 f \n${pad(p1)} 00000 n \n${pad(p2)} 00000 n \n${pad(p3)} 00000 n \ntrailer\n<</Size 4/Root 1 0 R>>\nstartxref\n${px}\n%%EOF\n`;
  return Buffer.from(h + o1 + o2 + o3 + xref);
}

test.describe('CIPHEREX Production Smoke Suite', () => {
  test('starts cleanly with production CSP, zero external requests, and 4 active / 8 disabled tools', async ({
    page,
    baseURL,
  }) => {
    const prodOrigin = new URL(baseURL).origin;
    const externalRequests = [];

    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.origin !== prodOrigin && url.protocol !== 'blob:' && url.protocol !== 'data:') {
        externalRequests.push(req.url());
      }
    });

    await page.addInitScript(() => {
      window.__cspViolations = [];
      document.addEventListener('securitypolicyviolation', (e) => {
        window.__cspViolations.push({
          blockedURI: e.blockedURI,
          effectiveDirective: e.effectiveDirective,
          violatedDirective: e.violatedDirective,
          sourceFile: e.sourceFile,
          lineNumber: e.lineNumber,
          disposition: e.disposition,
          originalPolicy: e.originalPolicy,
        });
      });
    });

    const response = await page.goto('/');
    expect(response?.status()).toBe(200);
    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(12);

    // Zero CSP violations during application startup
    const startupViolations = await page.evaluate(() => window.__cspViolations);
    expect(startupViolations).toEqual([]);

    // Intentional outbound fetch probe: must be blocked by production CSP
    const fetchBlocked = await page.evaluate(async () => {
      window.__cspViolations = [];
      try {
        await fetch('https://example.com/');
        return false;
      } catch {
        return true;
      }
    });
    expect(fetchBlocked).toBe(true);

    // Verify only the intentional example.com probe triggered connect-src violations
    // (one per enforced policy: HTTP header and <meta> tag)
    const probeViolations = await page.evaluate(() => {
      const list = window.__cspViolations.slice();
      window.__cspViolations = [];
      return list;
    });
    expect(probeViolations.length).toBeGreaterThanOrEqual(1);
    for (const v of probeViolations) {
      expect(v.effectiveDirective).toBe('connect-src');
      expect(v.blockedURI).toContain('example.com');
    }

    const activeIds = new Set(['encrypt', 'decrypt', 'pdf-protect', 'pdf-unlock']);
    for (const id of TOOL_IDS) {
      await page.goto(`/#tool/${id}`);
      await expect(page.locator('#work-status')).toHaveText(
        activeIds.has(id) ? 'ACTIVE' : 'UNAVAILABLE'
      );
      await expect(page.locator('#process')).toBeDisabled();
    }

    const navigationViolations = await page.evaluate(() => window.__cspViolations);
    expect(navigationViolations).toEqual([]);
    expect(externalRequests).toEqual([]);
  });

  test('encrypts, decrypts, and rejects wrong password on synthetic file', async ({ page }) => {
    const payload = Buffer.from('CIPHEREX-PROD-SMOKE-SYNTHETIC-PAYLOAD');
    const password = 'prod-smoke-passphrase';

    await page.goto('/#tool/encrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'synthetic.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#field-password').fill(password);
    await page.locator('#field-confirm-password').fill(password);
    await page.locator('#process').click();

    const encLink = page.locator('#work-result a[download="encrypted-file.cipherex"]');
    await expect(encLink).toBeVisible({ timeout: 30000 });
    const encDlPromise = page.waitForEvent('download');
    await encLink.click();
    const encDl = await encDlPromise;
    const encBytes = await readFileAsync(await encDl.path());

    await page.goto('/#tool/decrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'encrypted-file.cipherex',
      mimeType: 'application/octet-stream',
      buffer: encBytes,
    });
    await page.locator('#field-password').fill('wrong-password');
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText(
      'Incorrect password or the encrypted file has been modified.',
      { timeout: 30000 }
    );

    await page.locator('#field-password').fill(password);
    await page.locator('#process').click();
    const decLink = page.locator('#work-result a[download="synthetic.txt"]');
    await expect(decLink).toBeVisible({ timeout: 30000 });
    const decDlPromise = page.waitForEvent('download');
    await decLink.click();
    const decDl = await decDlPromise;
    const restored = await readFileAsync(await decDl.path());
    expect(restored.equals(payload)).toBe(true);
  });

  test('protects and unlocks synthetic PDF via live QPDF WASM and rejects wrong password', async ({
    page,
    browserName,
  }, testInfo) => {
    // Aligned with 90s PDF worker operation timeout across protect + wrong-pw + unlock steps
    test.setTimeout(120000);

    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-prod-pdf-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'synthetic.pdf');
    const protectedPath = join(tempDir, 'synthetic-protected.pdf');

    let wasmResponseMime = null;
    page.on('response', (res) => {
      if (res.url().includes('qpdf-core') && res.url().endsWith('.wasm')) {
        wasmResponseMime = res.headers()['content-type'];
      }
    });

    try {
      await writeFile(inputPath, buildSyntheticPdfBytes());

      await page.goto('/#tool/pdf-protect');
      await page.locator('#file-picker').setInputFiles(inputPath);
      await page.locator('#field-password').fill('prod-pdf-pw');
      await page.locator('#field-confirm-password').fill('prod-pdf-pw');
      await page.locator('#process').click();

      const encLink = page.locator('#work-result a[download="synthetic-protected.pdf"]');
      await expect(encLink).toBeVisible({ timeout: 90000 });
      await expect(page.locator('#work-result')).not.toHaveClass(/work-result-error/);

      const encDlPromise = page.waitForEvent('download');
      await encLink.click();
      const encDl = await encDlPromise;
      await encDl.saveAs(protectedPath);

      expect(wasmResponseMime).toContain('application/wasm');

      await page.goto('/#tool/pdf-unlock');
      await page.locator('#file-picker').setInputFiles(protectedPath);
      await page.locator('#field-auth-confirm').check();
      await page.locator('#field-password').fill('wrong-pdf-pw');
      await page.locator('#process').click();
      await expect(page.locator('#work-result')).toContainText(/incorrect|password/i, {
        timeout: 90000,
      });

      await page.locator('#field-password').fill('prod-pdf-pw');
      await page.locator('#process').click();
      const decLink = page.locator('#work-result a[download="synthetic-protected-unlocked.pdf"]');
      await expect(decLink).toBeVisible({ timeout: 90000 });
      await expect(page.locator('#work-result')).not.toHaveClass(/work-result-error/);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
