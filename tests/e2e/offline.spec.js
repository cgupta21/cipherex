import { expect, test } from '@playwright/test';

test.describe('CIPHEREX Phase 10 Offline Support', () => {
  test('registers the service worker and exposes the offline manifest', async ({ page }) => {
    const swRequests = [];
    page.on('request', (request) => {
      if (request.url().includes('sw.js') || request.url().includes('offline-manifest.json')) {
        swRequests.push(request.url());
      }
    });

    await page.goto('/');
    await expect(page.locator('#offline-toggle')).toBeVisible();
    await expect(page.locator('#offline-panel')).toBeHidden();

    await page.waitForTimeout(1500);
    const swRegistered = await page.evaluate(() => {
      return new Promise((resolve) => {
        navigator.serviceWorker.ready.then(
          () => resolve(true),
          () => resolve(false)
        );
        setTimeout(() => resolve(false), 5000);
      });
    });
    expect(swRegistered).toBe(true);

    const manifestResp = await page.request.get('/offline-manifest.json');
    expect(manifestResp.status()).toBe(200);
    const manifest = await manifestResp.json();
    expect(manifest.buildId).toBeTruthy();
    expect(manifest.assets.length).toBeGreaterThan(0);
    expect(manifest.shell.some((s) => s.url === 'index.html')).toBe(true);
  });

  test('offline panel shows not-prepared state for fresh visitors', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1500);

    await page.locator('#offline-toggle').click();
    await expect(page.locator('#offline-panel')).toBeVisible();
    await expect(page.locator('#offline-status')).toContainText('not prepared');
    await expect(page.locator('#offline-enable')).toBeVisible();
    await expect(page.locator('#offline-enable')).toHaveText('Enable Full Offline Mode');
  });

  test('preparing full offline mode reports progress and reaches ready state', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1500);

    await page.locator('#offline-toggle').click();
    await page.locator('#offline-enable').click();

    // Preparation should start and show progress
    await expect(page.locator('#offline-progress')).toBeVisible({ timeout: 5000 });
    await expect(page.locator('#offline-status')).toContainText('Preparing', { timeout: 5000 });

    // Wait for preparation to complete (full offline assets ~8 MB; allow generous time)
    await expect(page.locator('#offline-status')).toContainText('Full offline mode ready', {
      timeout: 120000,
    });
    await expect(page.locator('#offline-enable')).toHaveText('Re-prepare offline assets');
  });

  test('service worker serves cached shell assets when offline', async ({ page }) => {
    await page.goto('/');
    await page.waitForTimeout(1500);

    await page.locator('#offline-toggle').click();
    await page.locator('#offline-enable').click();
    await expect(page.locator('#offline-status')).toContainText('Full offline mode ready', {
      timeout: 120000,
    });

    // Simulate offline by intercepting and failing network, then hard-reload
    await page.context().setOffline(true);
    await page.reload({ waitUntil: 'load' });
    await page.waitForTimeout(1000);

    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(12);
    await expect(page.locator('#offline-status')).toContainText('Offline', { timeout: 10000 });
  });
});
