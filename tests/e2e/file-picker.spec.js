import { expect, test } from '@playwright/test';

const file = (name, text = 'synthetic file', mimeType = 'application/octet-stream') => ({
  name,
  mimeType,
  buffer: Buffer.from(text),
});

async function assertPickers(page, count, width) {
  const pickers = page.locator('.drop:visible');
  await expect(pickers).toHaveCount(count);
  for (const picker of await pickers.all()) {
    await expect(picker.getByRole('button', { name: /Browse Files/ })).toBeVisible();
    const input = picker.locator('input[type="file"]');
    await expect(input).toHaveAttribute('tabindex', '-1');
    await expect(input).toHaveAttribute('aria-hidden', 'true');
    expect(await input.evaluate((el) => el.getBoundingClientRect().width)).toBeLessThanOrEqual(1);
    const bounds = await picker.boundingBox();
    expect(bounds.x).toBeGreaterThanOrEqual(0);
    expect(bounds.x + bounds.width).toBeLessThanOrEqual(width + 1);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    width
  );
}

test.describe('Shared custom file selection', () => {
  for (const width of [1440, 390]) {
    test(`shows accessible custom pickers in every file workspace at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 900 });
      for (const tool of [
        'encrypt',
        'decrypt',
        'pdf-protect',
        'pdf-unlock',
        'metadata',
        'hash',
        'integrity',
        'archive',
        'batch',
        'redact',
      ]) {
        await page.goto(`/#tool/${tool}`);
        await expect(page.locator('#tool-nav a[aria-current="page"]')).toHaveAttribute(
          'href',
          `#tool/${tool}`
        );
        await assertPickers(page, 1, width);
      }

      await page.goto('/#tool/hash');
      await page.locator('#hash-mode-text').click();
      await assertPickers(page, 0, width);
      await page.locator('#hash-mode-file').click();
      await assertPickers(page, 1, width);

      await page.goto('/#tool/integrity');
      await page.locator('#integrity-mode-compare').click();
      await assertPickers(page, 2, width);

      await page.goto('/#tool/archive');
      await expect(page.locator('#file-picker')).toHaveAttribute('multiple', '');
      await page.locator('#archive-mode-open').click();
      await assertPickers(page, 1, width);
      await expect(page.locator('#file-picker')).toHaveAttribute('accept', '.cipherex');
      await expect(page.locator('#file-picker')).not.toHaveAttribute('multiple', '');

      await page.goto('/#tool/sign');
      await assertPickers(page, 0, width);
      await page.locator('#sign-mode-sign').click();
      await assertPickers(page, 2, width);
      await page.locator('#sign-mode-verify').click();
      await assertPickers(page, 3, width);
    });
  }

  test('supports keyboard browse, replacement, same-file reselection, drag-and-drop and removal', async ({
    page,
  }) => {
    await page.goto('/#tool/encrypt');
    const picker = page.locator('.drop');
    const browse = picker.locator('.file-browse');
    await browse.focus();
    await expect(browse).toBeFocused();
    const chooser = page.waitForEvent('filechooser');
    await browse.press('Enter');
    await (await chooser).setFiles(file('keyboard.txt', 'hello', 'text/plain'));
    await expect(page.locator('.selected-file-name')).toHaveText('keyboard.txt');
    await expect(page.locator('.selected-file-meta')).toContainText('5 B');
    await expect(browse).toHaveText('Replace File');

    const replacement = page.waitForEvent('filechooser');
    await browse.click();
    await (await replacement).setFiles(file('replacement.txt'));
    await expect(page.locator('.selected-file-name')).toHaveText('replacement.txt');
    await page.locator('.file-remove').press('Enter');
    await expect(page.locator('.selected-file')).toHaveCount(0);
    await expect(browse).toBeFocused();
    await expect(browse).toHaveText('Browse Files');
    await expect(page.locator('#process')).toBeDisabled();

    await page.locator('#file-picker').setInputFiles(file('replacement.txt'));
    await expect(page.locator('.selected-file-name')).toHaveText('replacement.txt');
    await page.locator('.file-remove').click();

    const dataTransfer = await page.evaluateHandle(() => {
      const transfer = new DataTransfer();
      transfer.items.add(new File(['drop me'], 'dropped.txt', { type: 'text/plain' }));
      return transfer;
    });
    await picker.dispatchEvent('dragover', { dataTransfer });
    await expect(picker).toHaveClass(/is-dragover/);
    await picker.dispatchEvent('drop', { dataTransfer });
    await expect(picker).not.toHaveClass(/is-dragover/);
    await expect(picker).toHaveClass(/has-files/);
    await expect(page.locator('.selected-file-name')).toHaveText('dropped.txt');
    await dataTransfer.dispose();
  });

  test('preserves validation, multiple selections and per-input removal', async ({ page }) => {
    await page.goto('/#tool/pdf-protect');
    await page
      .locator('#file-picker')
      .setInputFiles(file('unsupported.txt', 'hello', 'text/plain'));
    await expect(page.locator('.error-list')).toContainText('Unsupported file type');
    await expect(page.locator('.selected-file')).toHaveCount(0);
    await expect(page.locator('#process')).toBeDisabled();
    const large = await page.evaluateHandle(() => {
      const transfer = new DataTransfer();
      transfer.items.add(
        new File([new ArrayBuffer(25 * 1024 * 1024 + 1)], 'large.pdf', { type: 'application/pdf' })
      );
      return transfer;
    });
    await page.locator('.drop').dispatchEvent('drop', { dataTransfer: large });
    await expect(page.locator('.error-list')).toContainText(
      'Exceeds maximum file size of 25.00 MiB'
    );
    await expect(page.locator('#process')).toBeDisabled();
    await large.dispose();

    await page.goto('/#tool/archive');
    await page.locator('#file-picker').setInputFiles([file('a.txt'), file('b.txt')]);
    await expect(page.locator('#archive-file-list .selected-file')).toHaveCount(2);
    await expect(page.locator('.file-browse')).toHaveText('Add Files');
    await page.getByRole('button', { name: 'Remove a.txt', exact: true }).click();
    await expect(page.locator('#archive-file-list .selected-file-name')).toHaveText('b.txt');
    await page.locator('#archive-mode-open').click();
    await page.locator('#file-picker').setInputFiles(file('archive.cipherex', 'x'.repeat(66)));
    await expect(page.locator('#archive-file-list .selected-file-name')).toHaveText(
      'archive.cipherex'
    );
    await page.getByRole('button', { name: 'Remove archive.cipherex', exact: true }).click();
    await expect(page.locator('#archive-file-list .selected-file')).toHaveCount(0);

    await page.goto('/#tool/batch');
    await page.locator('#batch-operation').selectOption('hash');
    await page.locator('#file-picker').setInputFiles([file('first.bin'), file('second.bin')]);
    await expect(page.locator('#batch-queue-list .batch-item')).toHaveCount(2);
    await page.getByRole('button', { name: 'Remove first.bin', exact: true }).click();
    await expect(page.locator('#batch-queue-list .batch-item')).toHaveCount(1);
    await page.locator('#batch-clear').click();
    await expect(page.locator('#batch-queue-list .batch-item')).toHaveCount(0);

    await page.goto('/#tool/integrity');
    await page.locator('#integrity-mode-compare').click();
    await page.locator('#file-picker').setInputFiles(file('original.bin'));
    await page.locator('#file-picker-compare').setInputFiles(file('comparison.bin'));
    await expect(page.locator('#process')).toBeEnabled();
    await page.getByRole('button', { name: 'Remove comparison.bin', exact: true }).click();
    await expect(page.locator('#compare-file-list .selected-file')).toHaveCount(0);
    await expect(page.locator('#process')).toBeDisabled();

    await page.goto('/#tool/sign');
    await page.locator('#sign-mode-sign').click();
    await page.locator('#sign-file-picker').setInputFiles(file('original.bin'));
    await page.locator('#sign-key-picker').setInputFiles(file('key.cipherex'));
    await page.locator('#field-sign-sign-password').fill('local-password');
    await expect(page.locator('#process')).toBeEnabled();
    await page.getByRole('button', { name: 'Remove key.cipherex', exact: true }).click();
    await expect(page.locator('#process')).toBeDisabled();
    await expect(page.locator('#sign-panel-sign .selected-file-name')).toHaveText('original.bin');
  });
});
