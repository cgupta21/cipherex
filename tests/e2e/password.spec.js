import { expect, test } from '@playwright/test';

test.describe('Phase 06 Password Generator E2E', () => {
  test('generates, customizes, toggles visibility, regenerates, and clears passwords with zero external requests', async ({
    page,
  }) => {
    const externalRequests = [];
    const wasmRequests = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
        externalRequests.push(req.url());
      }
      if (url.pathname.endsWith('.wasm')) {
        wasmRequests.push(req.url());
      }
    });

    await page.goto('/#tool/password');
    await expect(page.locator('#work-status')).toHaveText('ACTIVE');
    await expect(page.locator('#process')).toBeEnabled();
    await expect(page.locator('#pw-entropy-info')).toContainText('Exact entropy:');

    // Default 24-character generation
    await page.locator('#process').click();
    const firstVal = page.locator('.pw-output-value').first();
    await expect(firstVal).toBeVisible();
    const pw1 = (await firstVal.textContent()).trim();
    expect(pw1).toHaveLength(24);
    expect(pw1).toMatch(/[A-Z]/);
    expect(pw1).toMatch(/[a-z]/);
    expect(pw1).toMatch(/[0-9]/);
    expect(pw1).toMatch(/[!@#$%^&*()\-_=+[\]{}:;,.?/~]/);

    // Show/hide toggle
    await page.locator('#pw-visibility-toggle').click();
    await expect(firstVal).toHaveAttribute('data-visible', 'false');
    await expect(firstVal).toHaveText('•'.repeat(24));
    await page.locator('#pw-visibility-toggle').click();
    await expect(firstVal).toHaveText(pw1);

    // Regenerate produces a fresh password
    await page.locator('#pw-regenerate').click();
    const pw2 = (await firstVal.textContent()).trim();
    expect(pw2).toHaveLength(24);
    expect(pw2).not.toBe(pw1);

    // Customize: length 32, quantity 5, exclude ambiguous
    await page.locator('#pw-length-number').fill('32');
    await page.locator('#pw-quantity').fill('5');
    await page.locator('#pw-exclude-ambiguous').check();
    await page.locator('#process').click();

    await expect(page.locator('.pw-output-value')).toHaveCount(5);
    await expect(page.locator('#pw-copy-all')).toBeVisible();
    for (let i = 0; i < 5; i += 1) {
      const text = (await page.locator('.pw-output-value').nth(i).textContent()).trim();
      expect(text).toHaveLength(32);
      expect(text).not.toMatch(/[0Oo1lI|]/);
    }

    // Invalid configuration disables generate button
    await page.locator('#pw-cat-uppercase').uncheck();
    await page.locator('#pw-cat-lowercase').uncheck();
    await page.locator('#pw-cat-numbers').uncheck();
    await page.locator('#pw-cat-special').uncheck();
    await expect(page.locator('#pw-validation-error')).toBeVisible();
    await expect(page.locator('#process')).toBeDisabled();

    // Reset restores defaults and clears output
    await page.locator('#reset').click();
    await expect(page.locator('#work-result')).toBeHidden();
    await expect(page.locator('#pw-length-number')).toHaveValue('24');
    await expect(page.locator('#process')).toBeEnabled();

    expect(externalRequests).toHaveLength(0);
    expect(wasmRequests).toHaveLength(0);
  });
});
