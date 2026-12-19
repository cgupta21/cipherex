import { readFile } from 'node:fs/promises';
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

const VIEWPORT_WIDTHS = [320, 360, 390, 768, 1024, 1440, 1920];

test.describe('CIPHEREX Phase 02 E2E', () => {
  test('starts up cleanly with no external network requests and enforces strict CSP', async ({
    page,
  }) => {
    const externalRequests = [];
    page.on('request', (request) => {
      const url = new URL(request.url());
      if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
        externalRequests.push(request.url());
      }
    });

    await page.goto('/');
    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(12);
    await expect(page.locator('#blueprint')).toHaveClass(/animate/);

    const cspContent = await page
      .locator('meta[http-equiv="Content-Security-Policy"]')
      .getAttribute('content');
    expect(cspContent).toContain("connect-src 'self'");
    expect(cspContent).toContain("script-src 'self' 'wasm-unsafe-eval'");
    expect(cspContent).toContain("worker-src 'self'");
    expect(cspContent).toContain("default-src 'self'");

    const fetchBlocked = await page.evaluate(async () => {
      try {
        await fetch('https://example.com/');
        return false;
      } catch {
        return true;
      }
    });
    expect(fetchBlocked).toBe(true);
    expect(externalRequests).toEqual([]);
  });

  test('navigates all 12 workspaces with all 12 active tools', async ({ page }) => {
    const activeIds = new Set([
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
      'batch',
      'redact',
    ]);
    await page.goto('/');

    for (const id of TOOL_IDS) {
      await page.goto(`/#tool/${id}`);
      await expect(page.locator('#workspace')).toBeVisible();
      await expect(page.locator('#work-notice')).toBeVisible();
      if (id === 'password') {
        await expect(page.locator('#process')).toBeEnabled();
      } else {
        await expect(page.locator('#process')).toBeDisabled();
      }

      if (activeIds.has(id)) {
        await expect(page.locator('#work-status')).toHaveText('ACTIVE');
        if (id === 'encrypt' || id === 'decrypt' || id === 'pdf-protect' || id === 'pdf-unlock') {
          await expect(page.locator('#field-password')).toBeEnabled();
        } else if (id === 'metadata') {
          await expect(page.locator('#file-picker')).toBeEnabled();
          await expect(page.locator('#metadata-panel')).toBeHidden();
        } else if (id === 'hash') {
          await expect(page.locator('#hash-mode-file')).toBeEnabled();
          await expect(page.locator('#hash-mode-text')).toBeEnabled();
          await expect(page.locator('#hash-alg-SHA-256')).toBeChecked();
        } else if (id === 'integrity') {
          await expect(page.locator('#integrity-mode-checksum')).toBeEnabled();
          await expect(page.locator('#integrity-mode-compare')).toBeEnabled();
          await expect(page.locator('#field-hash-algorithm')).toBeEnabled();
          await expect(page.locator('#field-expected-checksum')).toBeEnabled();
        } else if (id === 'password') {
          await expect(page.locator('#pw-length-range')).toBeEnabled();
          await expect(page.locator('#pw-length-number')).toBeEnabled();
          await expect(page.locator('#pw-quantity')).toBeEnabled();
          await expect(page.locator('#pw-cat-uppercase')).toBeChecked();
          await expect(page.locator('#pw-entropy-info')).toContainText('Exact entropy:');
        } else if (id === 'archive') {
          await expect(page.locator('#archive-mode-create')).toBeEnabled();
          await expect(page.locator('#archive-mode-open')).toBeEnabled();
          await expect(page.locator('#field-password')).toBeEnabled();
        } else if (id === 'batch') {
          await expect(page.locator('#batch-operation')).toBeEnabled();
          await expect(page.locator('#file-picker')).toBeEnabled();
          await expect(page.locator('#batch-progress')).toContainText('Queue: 0 files');
        } else if (id === 'sign') {
          await expect(page.locator('#sign-mode-keygen')).toBeEnabled();
          await expect(page.locator('#sign-mode-sign')).toBeEnabled();
          await expect(page.locator('#sign-mode-verify')).toBeEnabled();
          await expect(page.locator('#sign-panel-keygen')).toBeVisible();
          await expect(page.locator('#sign-panel-sign')).toBeHidden();
          await expect(page.locator('#sign-panel-verify')).toBeHidden();
          await expect(page.locator('#field-sign-keygen-password')).toBeEnabled();
          await expect(page.locator('#field-sign-keygen-confirm-password')).toBeEnabled();
        } else if (id === 'redact') {
          await expect(page.locator('#file-picker')).toBeEnabled();
          await expect(page.locator('#redact-editor')).toBeHidden();
        }
      } else {
        await expect(page.locator('#work-status')).toHaveText('UNAVAILABLE');
        const fields = page.locator('#work-form input:not([type="file"]), #work-form select');
        const count = await fields.count();
        for (let i = 0; i < count; i++) {
          await expect(fields.nth(i)).toBeDisabled();
        }
      }
    }
  });

  test('encrypts and decrypts a file end-to-end with byte-for-byte integrity', async ({ page }) => {
    const originalBytes = Buffer.from([0x00, 0x43, 0x49, 0x50, 0x48, 0xff, 0xfe, 0x10, 0x20]);
    const password = '  passphrase with spaces 🚀  ';

    await page.goto('/#tool/encrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'secret-notes.bin',
      mimeType: 'application/octet-stream',
      buffer: originalBytes,
    });

    // Password confirmation mismatch keeps Encrypt disabled
    await page.locator('#field-password').fill(password);
    await page.locator('#field-confirm-password').fill('different');
    await expect(page.locator('#process')).toBeDisabled();

    // Matching password enables Encrypt
    await page.locator('#field-confirm-password').fill(password);
    await expect(page.locator('#process')).toBeEnabled();
    await page.locator('#process').click();

    const downloadPromise = page.waitForEvent('download');
    const downloadLink = page.locator('#work-result a[download="encrypted-file.cipherex"]');
    await expect(downloadLink).toBeVisible({ timeout: 20000 });
    await downloadLink.click();

    const encDownload = await downloadPromise;
    expect(encDownload.suggestedFilename()).toBe('encrypted-file.cipherex');
    const encPath = await encDownload.path();
    const encryptedBytes = await readFile(encPath);
    expect(encryptedBytes.subarray(0, 8).toString('ascii')).toBe('CIPHEREX');

    // Password inputs cleared after completion
    await expect(page.locator('#field-password')).toHaveValue('');

    // Wrong password rejection
    await page.goto('/#tool/decrypt');
    await page.locator('#file-picker').setInputFiles({
      name: 'encrypted-file.cipherex',
      mimeType: 'application/octet-stream',
      buffer: encryptedBytes,
    });
    await page.locator('#field-password').fill('wrong-password');
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText(
      'Incorrect password or the encrypted file has been modified.',
      { timeout: 20000 }
    );

    // Tampered container rejection
    const tampered = Buffer.from(encryptedBytes);
    tampered[tampered.length - 1] ^= 0xff;
    await page.locator('#file-picker').setInputFiles({
      name: 'tampered.cipherex',
      mimeType: 'application/octet-stream',
      buffer: tampered,
    });
    await page.locator('#field-password').fill(password);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText(
      'Incorrect password or the encrypted file has been modified.',
      { timeout: 20000 }
    );

    // Valid decryption and byte-for-byte restoration
    await page.locator('#file-picker').setInputFiles({
      name: 'encrypted-file.cipherex',
      mimeType: 'application/octet-stream',
      buffer: encryptedBytes,
    });
    await page.locator('#field-password').fill(password);
    await page.locator('#process').click();

    const restorePromise = page.waitForEvent('download');
    const restoreLink = page.locator('#work-result a[download="secret-notes.bin"]');
    await expect(restoreLink).toBeVisible({ timeout: 20000 });
    await restoreLink.click();

    const decDownload = await restorePromise;
    expect(decDownload.suggestedFilename()).toBe('secret-notes.bin');
    const decPath = await decDownload.path();
    const restoredBytes = await readFile(decPath);
    expect(restoredBytes.equals(originalBytes)).toBe(true);

    // Reset clears file list and result
    await page.locator('#reset').click();
    await expect(page.locator('.file-list li')).toHaveCount(0);
    await expect(page.locator('#work-result')).toBeHidden();
  });

  test('supports tool search, category filtering, and permanent dark mode', async ({ page }) => {
    await page.goto('/');

    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(3);

    await page.getByRole('button', { name: 'All' }).click();
    // Searching 'Hash' legitimately matches Hash Generator and Batch Processing (which supports hashing)
    await page.getByLabel('Find a security tool').fill('Hash');
    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(2);
    await expect(page.locator('#tool-grid .tool-card[href="#tool/hash"]')).toBeVisible();
    await expect(page.locator('#tool-grid .tool-card[href="#tool/batch"]')).toBeVisible();

    await expect(page.locator('#theme')).toHaveCount(0);
    await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark');
    expect(await page.evaluate(() => Object.keys(localStorage))).toEqual([]);
    await page.evaluate(() => localStorage.setItem('cipherex-theme', 'light'));
    await page.emulateMedia({ colorScheme: 'light' });
    await page.reload();
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark');
    await expect(page.locator('html')).toHaveCSS('color-scheme', 'dark');
    await expect(page.locator('body')).toHaveCSS('background-color', 'rgb(16, 17, 14)');
    expect(await page.evaluate(() => localStorage.getItem('cipherex-theme'))).toBe('light');
  });

  test('handles PDF type validation and workspace reset', async ({ page }) => {
    await page.goto('/#tool/pdf-protect');

    await page.locator('#file-picker').setInputFiles({
      name: 'notes.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('plain text'),
    });
    await expect(page.locator('.error-list')).toBeVisible();
    await expect(page.locator('.file-list li')).toHaveCount(0);

    await page.locator('#file-picker').setInputFiles({
      name: 'document.pdf',
      mimeType: 'application/pdf',
      buffer: Buffer.from('%PDF-1.4 sample'),
    });
    await expect(page.locator('.error-list')).toBeHidden();
    await expect(page.locator('.file-list li')).toHaveCount(1);
    await expect(page.locator('#process')).toBeDisabled();

    await page.locator('#reset').click();
    await expect(page.locator('.file-list li')).toHaveCount(0);
  });

  test('supports keyboard navigation and More Tools menu', async ({ page }) => {
    await page.goto('/');

    const moreDetails = page.locator('#more-tools');
    await moreDetails.locator('summary').click();
    await expect(moreDetails).toHaveAttribute('open', '');

    await expect(moreDetails.getByRole('link', { name: 'GRAVIPRESS' })).toHaveAttribute(
      'href',
      'https://gravipress.pages.dev/'
    );
    await expect(moreDetails.getByRole('link', { name: 'PRISMEX' })).toHaveAttribute(
      'href',
      'https://prismex.pages.dev/'
    );
    await expect(moreDetails.locator('.pending-link')).toContainText('REVIX');

    await page.keyboard.press('Escape');
    await expect(moreDetails).not.toHaveAttribute('open', '');
  });

  test('respects reduced-motion preference', async ({ browser }) => {
    const context = await browser.newContext({ reducedMotion: 'reduce' });
    const page = await context.newPage();
    await page.goto('/');

    await expect(page.locator('#blueprint')).toHaveAttribute('data-reduced-motion', 'true');
    await expect(page.locator('#blueprint')).not.toHaveClass(/animate/);
    await context.close();
  });

  for (const width of VIEWPORT_WIDTHS) {
    test(`has no horizontal overflow at ${width}px`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.goto('/');

      const landingOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth
      );
      expect(landingOverflow).toBe(false);

      await page.goto('/#tool/encrypt');
      const workspaceOverflow = await page.evaluate(
        () => document.documentElement.scrollWidth > window.innerWidth
      );
      expect(workspaceOverflow).toBe(false);
    });
  }
});
