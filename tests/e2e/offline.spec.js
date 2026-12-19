import { createHash } from 'node:crypto';
import { readFile as readFileAsync } from 'node:fs/promises';
import { deflateSync } from 'node:zlib';
import { expect, test } from '@playwright/test';

function makePngChunk(type, data) {
  const table = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c >>> 0;
  }
  const typeBytes = Buffer.from(type, 'ascii');
  const out = Buffer.alloc(12 + data.length);
  out.writeUInt32BE(data.length, 0);
  typeBytes.copy(out, 4);
  data.copy(out, 8);
  let crc = 0xffffffff;
  for (let i = 4; i < 8 + data.length; i++) crc = table[(crc ^ out[i]) & 0xff] ^ (crc >>> 8);
  out.writeUInt32BE((crc ^ 0xffffffff) >>> 0, 8 + data.length);
  return out;
}

function buildOfflinePng() {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const width = 12;
  const height = 12;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const raw = Buffer.alloc(height * (1 + width * 4), 200);
  for (let y = 0; y < height; y += 1) raw[y * (1 + width * 4)] = 0;
  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('tEXt', Buffer.from('Author\0OfflineUser')),
    makePngChunk('IDAT', deflateSync(raw)),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildOfflinePdf() {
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

  test('keeps offline controls available when an existing worker registers in another tab', async ({
    page,
    context,
  }) => {
    await page.goto('/');
    await page.evaluate(() => navigator.serviceWorker.ready.then(() => true));

    const secondTab = await context.newPage();
    await secondTab.addInitScript(() => {
      window.__unsupportedOfflineState = false;
      window.__workerReadinessAccess = false;
      const ready = Object.getOwnPropertyDescriptor(ServiceWorkerContainer.prototype, 'ready');
      Object.defineProperty(ServiceWorkerContainer.prototype, 'ready', {
        ...ready,
        get() {
          window.__workerReadinessAccess = true;
          return ready.get.call(this);
        },
      });
      new MutationObserver((records) => {
        if (
          records.some(
            (record) =>
              record.target.id === 'offline-status' &&
              (record.oldValue === 'unsupported' || record.target.dataset.state === 'unsupported')
          )
        ) {
          window.__unsupportedOfflineState = true;
        }
      }).observe(document, {
        subtree: true,
        attributes: true,
        attributeFilter: ['data-state'],
        attributeOldValue: true,
      });
    });
    await secondTab.goto('/');
    await expect.poll(() => secondTab.evaluate(() => window.__workerReadinessAccess)).toBe(true);
    await expect(secondTab.locator('#offline-status')).toHaveText('Offline not prepared');
    // The registration completion handler must not overwrite valid worker status.
    await secondTab.waitForTimeout(500);
    await expect(secondTab.locator('#offline-status')).toHaveText('Offline not prepared');
    expect(await secondTab.evaluate(() => window.__unsupportedOfflineState)).toBe(false);
    await secondTab.locator('#offline-toggle').click();
    await expect(secondTab.locator('#offline-enable')).toBeVisible();
    await secondTab.close();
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

  test('executes all 12 tools fully offline including lazy-loaded engines and recovers after cache clear', async ({
    page,
    browserName,
  }) => {
    test.setTimeout(180000);
    await page.goto('/');
    await page.waitForTimeout(1500);

    await page.locator('#offline-toggle').click();
    await page.locator('#offline-enable').click();
    await expect(page.locator('#offline-status')).toContainText('Full offline mode ready', {
      timeout: 120000,
    });

    // Go offline and reload from service worker cache
    await page.context().setOffline(true);
    if (browserName === 'chromium') {
      const session = await page.context().newCDPSession(page);
      await session.send('ServiceWorker.enable');
      await session.send('ServiceWorker.stopAllWorkers');
      await session.detach();
    }
    await page.reload({ waitUntil: 'load' });
    await expect(page.locator('#tool-grid .tool-card')).toHaveCount(12);

    const payload = Buffer.from('CIPHEREX-OFFLINE-ALL-12-PAYLOAD');
    const payloadHash = createHash('sha256').update(payload).digest('hex');
    const pngBytes = buildOfflinePng();
    const pdfBytes = buildOfflinePdf();

    // 1 & 2: Encrypt and Decrypt
    await page.goto('/#tool/encrypt');
    await expect(page.locator('#work-title')).toHaveText('File Encryption');
    await page.locator('#file-picker').setInputFiles({
      name: 'offline.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#field-password').fill('offline-pw-123');
    await page.locator('#field-confirm-password').fill('offline-pw-123');
    await page.locator('#process').click();
    const encLink = page.locator('#work-result a[download="encrypted-file.cipherex"]');
    await expect(encLink).toBeVisible({ timeout: 30000 });
    const encDlP = page.waitForEvent('download');
    await encLink.click();
    const encBytes = await readFileAsync(await (await encDlP).path());

    await page.goto('/#tool/decrypt');
    await expect(page.locator('#work-title')).toHaveText('File Decryption');
    await page.locator('#file-picker').setInputFiles({
      name: 'encrypted-file.cipherex',
      mimeType: 'application/octet-stream',
      buffer: encBytes,
    });
    await page.locator('#field-password').fill('offline-pw-123');
    await page.locator('#process').click();
    const decLink = page.locator('#work-result a[download="offline.txt"]');
    await expect(decLink).toBeVisible({ timeout: 30000 });
    const decDlP = page.waitForEvent('download');
    await decLink.click();
    expect((await readFileAsync(await (await decDlP).path())).equals(payload)).toBe(true);

    // 3 & 4: PDF Protect and PDF Unlock (lazy QPDF WASM)
    await page.goto('/#tool/pdf-protect');
    await expect(page.locator('#work-title')).toHaveText('PDF Protection');
    await page.locator('#file-picker').setInputFiles({
      name: 'offline.pdf',
      mimeType: 'application/pdf',
      buffer: pdfBytes,
    });
    await page.locator('#field-password').fill('offline-pdf-pw');
    await page.locator('#field-confirm-password').fill('offline-pdf-pw');
    await page.locator('#process').click();
    const protLink = page.locator('#work-result a[download="offline-protected.pdf"]');
    await expect(protLink).toBeVisible({ timeout: 60000 });
    const protDlP = page.waitForEvent('download');
    await protLink.click();
    const protBytes = await readFileAsync(await (await protDlP).path());

    await page.goto('/#tool/pdf-unlock');
    await expect(page.locator('#work-title')).toHaveText('PDF Unlocking');
    await page.locator('#file-picker').setInputFiles({
      name: 'offline-protected.pdf',
      mimeType: 'application/pdf',
      buffer: protBytes,
    });
    await page.locator('#field-password').fill('offline-pdf-pw');
    await page.locator('#field-auth-confirm').check();
    await page.locator('#process').click();
    await expect(
      page.locator('#work-result a[download="offline-protected-unlocked.pdf"]')
    ).toBeVisible({
      timeout: 60000,
    });

    // 5: Metadata Removal (PNG)
    await page.goto('/#tool/metadata');
    await expect(page.locator('#work-title')).toHaveText('Metadata Removal');
    await page.locator('#file-picker').setInputFiles({
      name: 'offline-meta.png',
      mimeType: 'image/png',
      buffer: pngBytes,
    });
    await expect(page.locator('#process')).toBeEnabled({ timeout: 20000 });
    await page.locator('#process').click();
    await expect(page.locator('#work-result a[download="offline-meta-cleaned.png"]')).toBeVisible({
      timeout: 30000,
    });

    // 6: Hash Generator (text)
    await page.goto('/#tool/hash');
    await expect(page.locator('#work-title')).toHaveText('Hash Generator');
    await page.locator('#hash-mode-text').click();
    await page.locator('#field-hash-text').fill(payload.toString('utf8'));
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText(payloadHash, { timeout: 20000 });

    // 7: Integrity Verification (MATCH)
    await page.goto('/#tool/integrity');
    await expect(page.locator('#work-title')).toHaveText('Integrity Verification');
    await page.locator('#file-picker').setInputFiles({
      name: 'verify.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#field-expected-checksum').fill(payloadHash);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MATCH', { timeout: 20000 });

    // 8: Password Generator
    await page.goto('/#tool/password');
    await expect(page.locator('#work-title')).toHaveText('Password Generator');
    await page.locator('#process').click();
    await expect(page.locator('.pw-output-value').first()).toBeVisible({
      timeout: 15000,
    });

    // 9: Secure Archives (create encrypted ZIP)
    await page.goto('/#tool/archive');
    await expect(page.locator('#work-title')).toHaveText('Secure Archives');
    await page
      .locator('#file-picker')
      .setInputFiles([{ name: 'a.txt', mimeType: 'text/plain', buffer: payload }]);
    await page.locator('#field-password').fill('offline-arch-pw');
    await page.locator('#field-confirm-password').fill('offline-arch-pw');
    await page.locator('#process').click();
    await expect(page.locator('#work-result a[download="archive.cipherex"]')).toBeVisible({
      timeout: 30000,
    });

    // 10: Digital Signatures (ECDSA P-256 keypair generation)
    await page.goto('/#tool/sign');
    await expect(page.locator('#work-title')).toHaveText('Digital Signatures');
    await page.locator('#field-sign-keygen-password').fill('Offline-Sign-Pass-1!');
    await page.locator('#field-sign-keygen-confirm-password').fill('Offline-Sign-Pass-1!');
    await page.locator('#process').click();
    await expect(page.locator('#sign-download-public-key')).toBeVisible({ timeout: 45000 });

    // 11: Permanent Redaction (PNG)
    await page.goto('/#tool/redact');
    await expect(page.locator('#work-title')).toHaveText('Permanent Redaction');
    await page.locator('#file-picker').setInputFiles({
      name: 'offline-redact.png',
      mimeType: 'image/png',
      buffer: pngBytes,
    });
    await expect(page.locator('#redact-editor')).toBeVisible({ timeout: 30000 });
    await page.locator('#redact-add-region').click();
    await page.locator('#redact-confirm-export').check();
    await page.locator('#process').click();
    await expect(
      page.locator('#work-result a[download="offline-redact-redacted.png"]')
    ).toBeVisible({
      timeout: 30000,
    });

    // 12: Batch Processing (hash)
    await page.goto('/#tool/batch');
    await expect(page.locator('#work-title')).toHaveText('Batch Processing');
    await page.locator('#batch-operation').selectOption('hash');
    await page.locator('#file-picker').setInputFiles([
      { name: 'b1.txt', mimeType: 'text/plain', buffer: payload },
      { name: 'b2.txt', mimeType: 'text/plain', buffer: payload },
    ]);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('Batch complete (2/2 succeeded)', {
      timeout: 30000,
    });

    // Storage privacy check: no sensitive data persisted offline
    const storage = await page.evaluate(() => ({
      localKeys: Object.keys(localStorage),
      sessionKeys: Object.keys(sessionStorage),
      cookies: document.cookie,
    }));
    expect(storage.localKeys).toEqual([]);
    expect(storage.sessionKeys).toEqual([]);
    expect(storage.cookies).toBe('');

    // Return online and verify cache clear & recovery
    await page.context().setOffline(false);
    await page.locator('#offline-toggle').click();
    page.once('dialog', (dialog) => dialog.accept());
    await page.locator('#offline-clear').click();
    await expect(page.locator('#offline-status')).toContainText('not prepared', { timeout: 15000 });
  });
});
