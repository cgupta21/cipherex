import { mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { createHash } from 'node:crypto';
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

function buildSyntheticPngWithMetadata() {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const width = 12;
  const height = 12;
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6; // RGBA
  // Valid 12x12 RGBA scanlines so browsers can decode the fixture for redaction.
  const raw = Buffer.alloc(height * (1 + width * 4));
  for (let y = 0; y < height; y += 1) {
    const rowStart = y * (1 + width * 4);
    raw[rowStart] = 0; // filter None
    for (let x = 0; x < width; x += 1) {
      const px = rowStart + 1 + x * 4;
      const color = x < width / 2 ? [220, 40, 40, 255] : [30, 150, 230, 255];
      raw[px] = color[0];
      raw[px + 1] = color[1];
      raw[px + 2] = color[2];
      raw[px + 3] = color[3];
    }
  }
  return Buffer.concat([
    sig,
    makePngChunk('IHDR', ihdr),
    makePngChunk('tEXt', Buffer.from('Author\0ProdSmokeUser')),
    makePngChunk('IDAT', deflateSync(raw)),
    makePngChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildSyntheticPdfWithMetadata() {
  const h = '%PDF-1.4\n';
  const o1 = '1 0 obj\n<</Type/Catalog/Pages 2 0 R/Metadata 4 0 R>>\nendobj\n';
  const o2 = '2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n';
  const o3 = '3 0 obj\n<</Type/Page/MediaBox[0 0 612 792]/Parent 2 0 R>>\nendobj\n';
  const xmp = '<x:xmpmeta>ProdSmokeXmp</x:xmpmeta>';
  const o4 = `4 0 obj\n<</Type/Metadata/Subtype/XML/Length ${xmp.length}>>\nstream\n${xmp}\nendstream\nendobj\n`;
  const o5 = '5 0 obj\n<</Title(ProdSmokeDoc)/Author(Alice)/ModDate(D:20260101000000Z)>>\nendobj\n';
  const objs = [o1, o2, o3, o4, o5];
  let body = '';
  const off = [0];
  let c = h.length;
  for (const o of objs) {
    off.push(c);
    body += o;
    c += o.length;
  }
  const px = h.length + body.length;
  let xref = 'xref\n0 6\n0000000000 65535 f \n';
  for (let i = 1; i < off.length; i++) xref += `${String(off[i]).padStart(10, '0')} 00000 n \n`;
  return Buffer.from(
    `${h}${body}${xref}trailer\n<</Size 6/Root 1 0 R/Info 5 0 R>>\nstartxref\n${px}\n%%EOF\n`
  );
}

test.describe('CIPHEREX Production Smoke Suite', () => {
  test('starts cleanly with production CSP, zero external requests, and all 12 active tools', async ({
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
    for (const id of TOOL_IDS) {
      await page.goto(`/#tool/${id}`);
      await expect(page.locator('#work-status')).toHaveText(
        activeIds.has(id) ? 'ACTIVE' : 'UNAVAILABLE'
      );
      if (id === 'password') {
        await expect(page.locator('#process')).toBeEnabled();
      } else {
        await expect(page.locator('#process')).toBeDisabled();
      }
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

  test('removes PNG metadata in production and confirms zero metadata on re-inspection', async ({
    page,
  }) => {
    const png = buildSyntheticPngWithMetadata();

    await page.goto('/#tool/metadata');
    await page.locator('#file-picker').setInputFiles({
      name: 'prod-photo.png',
      mimeType: 'image/png',
      buffer: png,
    });

    await expect(page.locator('#metadata-panel')).toBeVisible({ timeout: 30000 });
    await expect(page.locator('#metadata-panel')).toContainText('Author: ProdSmokeUser');
    await page.locator('#process').click();

    const dlLink = page.locator('#work-result a[download="prod-photo-cleaned.png"]');
    await expect(dlLink).toBeVisible({ timeout: 30000 });
    await expect(page.locator('#work-result')).not.toHaveClass(/work-result-error/);

    const dlPromise = page.waitForEvent('download');
    await dlLink.click();
    const dl = await dlPromise;
    const cleanedBytes = await readFileAsync(await dl.path());

    await page.locator('#file-picker').setInputFiles({
      name: 'prod-photo-cleaned.png',
      mimeType: 'image/png',
      buffer: cleanedBytes,
    });
    await expect(page.locator('#metadata-panel')).toContainText(
      'No supported metadata fields detected.',
      { timeout: 30000 }
    );
  });

  test('removes PDF metadata including ModDate in production via live QPDF WASM', async ({
    page,
    browserName,
  }, testInfo) => {
    test.setTimeout(120000);
    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-prod-meta-pdf-${browserName}-${testInfo.workerIndex}-`)
    );
    const inputPath = join(tempDir, 'prod-meta.pdf');

    try {
      await writeFile(inputPath, buildSyntheticPdfWithMetadata());

      await page.goto('/#tool/metadata');
      await page.locator('#file-picker').setInputFiles(inputPath);
      await expect(page.locator('#metadata-panel')).toContainText('Title: ProdSmokeDoc', {
        timeout: 90000,
      });
      await expect(page.locator('#metadata-panel')).toContainText('ModDate: D:20260101000000Z');

      await page.locator('#process').click();
      const dlLink = page.locator('#work-result a[download="prod-meta-cleaned.pdf"]');
      await expect(dlLink).toBeVisible({ timeout: 90000 });
      await expect(page.locator('#work-result')).not.toHaveClass(/work-result-error/);

      const dlPromise = page.waitForEvent('download');
      await dlLink.click();
      const dl = await dlPromise;
      const cleanedBytes = await readFileAsync(await dl.path());
      const cleanedText = cleanedBytes.toString('latin1');
      expect(cleanedText).not.toContain('ProdSmokeDoc');
      expect(cleanedText).not.toContain('ProdSmokeXmp');
      expect(cleanedText).not.toContain('20260101000000Z');
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test('computes SHA-256 and verifies integrity MATCH and MISMATCH in production', async ({
    page,
  }) => {
    const payload = Buffer.from('CIPHEREX-PROD-HASH-TEST');

    await page.goto('/#tool/hash');
    await page.locator('#file-picker').setInputFiles({
      name: 'digest-sample.bin',
      mimeType: 'application/octet-stream',
      buffer: payload,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('SHA-256', { timeout: 30000 });
    const hex = (await page.locator('#work-result .digest-hex').first().textContent()).trim();
    expect(hex).toMatch(/^[0-9a-f]{64}$/);

    await page.goto('/#tool/integrity');
    await page.locator('#file-picker').setInputFiles({
      name: 'digest-sample.bin',
      mimeType: 'application/octet-stream',
      buffer: payload,
    });
    await page.locator('#field-expected-checksum').fill(hex.toUpperCase());
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MATCH — SHA-256', { timeout: 30000 });

    const tampered = Buffer.from(payload);
    tampered[0] ^= 0xff;
    await page.locator('#file-picker').setInputFiles({
      name: 'digest-sample-tampered.bin',
      mimeType: 'application/octet-stream',
      buffer: tampered,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('MISMATCH — SHA-256', {
      timeout: 30000,
    });
  });

  test('generates customized passwords locally in production without persisting sensitive state', async ({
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

    const readStorageSnapshot = () =>
      page.evaluate(async () => {
        const local = {};
        for (let i = 0; i < window.localStorage.length; i += 1) {
          const k = window.localStorage.key(i);
          local[k] = window.localStorage.getItem(k);
        }
        const session = {};
        for (let i = 0; i < window.sessionStorage.length; i += 1) {
          const k = window.sessionStorage.key(i);
          session[k] = window.sessionStorage.getItem(k);
        }
        let idbNames = [];
        if (window.indexedDB && typeof window.indexedDB.databases === 'function') {
          try {
            const dbs = await window.indexedDB.databases();
            idbNames = dbs.map((d) => d.name).filter(Boolean);
          } catch {
            idbNames = [];
          }
        }
        return {
          local,
          session,
          cookies: document.cookie,
          idbNames,
        };
      });

    await page.goto('/#tool/password');
    await expect(page.locator('#pw-entropy-info')).toContainText('Exact entropy:');

    const baseline = await readStorageSnapshot();
    expect(Object.keys(baseline.local)).toEqual(['cipherex-theme']);
    expect(['dark', 'light']).toContain(baseline.local['cipherex-theme']);
    expect(baseline.session).toEqual({});
    expect(baseline.cookies).toBe('');
    expect(baseline.idbNames).toEqual([]);

    await page.locator('#pw-length-number').fill('20');
    await page.locator('#pw-quantity').fill('2');
    await page.locator('#pw-exclude-ambiguous').check();
    await page.locator('#process').click();

    await expect(page.locator('.pw-output-value')).toHaveCount(2);
    const pw0 = (await page.locator('.pw-output-value').nth(0).textContent()).trim();
    const pw1 = (await page.locator('.pw-output-value').nth(1).textContent()).trim();
    expect(pw0).toHaveLength(20);
    expect(pw1).toHaveLength(20);
    expect(pw0).not.toMatch(/[0Oo1lI|]/);
    expect(pw1).not.toMatch(/[0Oo1lI|]/);

    const afterGen = await readStorageSnapshot();
    expect(afterGen).toEqual(baseline);
    expect(JSON.stringify(afterGen)).not.toContain(pw0);
    expect(JSON.stringify(afterGen)).not.toContain(pw1);

    // Regenerate and verify storage remains unchanged and new passwords are not persisted
    await page.locator('#pw-regenerate').click();
    const regen0 = (await page.locator('.pw-output-value').nth(0).textContent()).trim();
    const regen1 = (await page.locator('.pw-output-value').nth(1).textContent()).trim();
    expect(regen0).toHaveLength(20);
    expect(regen0).not.toBe(pw0);
    const afterRegen = await readStorageSnapshot();
    expect(afterRegen).toEqual(baseline);
    expect(JSON.stringify(afterRegen)).not.toContain(regen0);
    expect(JSON.stringify(afterRegen)).not.toContain(regen1);

    // Clear and verify DOM & storage
    await page.locator('#pw-clear').click();
    await expect(page.locator('#work-result')).toBeHidden();
    await expect(page.locator('.pw-output-value')).toHaveCount(0);
    expect(await readStorageSnapshot()).toEqual(baseline);

    // Navigate away and verify storage remains unchanged
    await page.goto('/#tool/hash');
    await expect(page.locator('.pw-output-value')).toHaveCount(0);
    expect(await readStorageSnapshot()).toEqual(baseline);
    expect(externalRequests).toEqual([]);
  });

  test('creates and opens a Secure Archive and runs Batch Hashing in production', async ({
    page,
  }) => {
    const f1 = Buffer.from('CIPHEREX-PROD-ARCHIVE-1');
    await page.goto('/#tool/archive');
    await page
      .locator('#file-picker')
      .setInputFiles([{ name: 'doc1.txt', mimeType: 'text/plain', buffer: f1 }]);
    await page.locator('#field-password').fill('prod-arch-pw');
    await page.locator('#field-confirm-password').fill('prod-arch-pw');
    await page.locator('#process').click();
    const archLink = page.locator('#work-result a[download="archive.cipherex"]');
    await expect(archLink).toBeVisible({ timeout: 30000 });

    const dlPromise = page.waitForEvent('download');
    await archLink.click();
    const archBytes = await readFileAsync(await (await dlPromise).path());

    await page.locator('#archive-mode-open').click();
    await page.locator('#file-picker').setInputFiles({
      name: 'archive.cipherex',
      mimeType: 'application/octet-stream',
      buffer: archBytes,
    });
    await page.locator('#field-password').fill('prod-arch-pw');
    await page.locator('#process').click();
    await expect(page.locator('#work-result a[download="doc1.txt"]')).toBeVisible({
      timeout: 30000,
    });

    await page.goto('/#tool/batch');
    await page.locator('#batch-operation').selectOption('hash');
    await page
      .locator('#file-picker')
      .setInputFiles([{ name: 'b1.txt', mimeType: 'text/plain', buffer: f1 }]);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toContainText('Batch complete (1/1 succeeded)', {
      timeout: 30000,
    });

    await page.locator('#batch-operation').selectOption('encrypt');
    await page
      .locator('#file-picker')
      .setInputFiles([{ name: 'b1.txt', mimeType: 'text/plain', buffer: f1 }]);
    await page.locator('#field-password').fill('prod-batch-pw');
    await page.locator('#field-confirm-password').fill('prod-batch-pw');
    await page.locator('#process').click();
    await expect(page.locator('#batch-download-zip')).toBeVisible({ timeout: 30000 });
  });

  test('permanently redacts an image in production with zero external requests', async ({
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

    const png = buildSyntheticPngWithMetadata();
    await page.goto('/#tool/redact');
    await page.locator('#file-picker').setInputFiles({
      name: 'prod-redact.png',
      mimeType: 'image/png',
      buffer: png,
    });
    await expect(page.locator('#redact-editor')).toBeVisible({ timeout: 15000 });
    await page.locator('#redact-add-region').click();
    await page.locator('#redact-confirm-export').check();
    await page.locator('#process').click();

    const dlLink = page.locator('#work-result a[download="prod-redact-redacted.png"]');
    await expect(dlLink).toBeVisible({ timeout: 15000 });
    await expect(page.locator('#work-result')).not.toHaveClass(/work-result-error/);

    const dlPromise = page.waitForEvent('download');
    await dlLink.click();
    const dl = await dlPromise;
    const outBytes = await readFileAsync(await dl.path());
    expect(outBytes.subarray(0, 8)).toEqual(
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])
    );
    expect(outBytes.readUInt32BE(16)).toBe(12);
    expect(outBytes.readUInt32BE(20)).toBe(12);
    expect(outBytes.toString('latin1')).not.toContain('ProdSmokeUser');
    expect(externalRequests).toEqual([]);
  });

  test('generates a key pair, signs a file, and verifies VALID/INVALID in production with zero external requests', async ({
    page,
    baseURL,
  }) => {
    test.setTimeout(90000);
    const prodOrigin = new URL(baseURL).origin;
    const externalRequests = [];
    page.on('request', (req) => {
      const url = new URL(req.url());
      if (url.origin !== prodOrigin && url.protocol !== 'blob:' && url.protocol !== 'data:') {
        externalRequests.push(req.url());
      }
    });

    const password = 'prod-signing-smoke-pw';
    const payload = Buffer.from('CIPHEREX-PROD-SIGNATURE-SMOKE');

    await page.goto('/#tool/sign');
    await page.locator('#field-sign-keygen-password').fill(password);
    await page.locator('#field-sign-keygen-confirm-password').fill(password);
    await page.locator('#process').click();
    await expect(page.locator('#sign-download-public-key')).toBeVisible({ timeout: 45000 });

    const pubPromise = page.waitForEvent('download');
    await page.locator('#sign-download-public-key').click();
    const publicKeyBytes = await readFileAsync(await (await pubPromise).path());
    expect(publicKeyBytes.toString('utf8')).toContain('-----BEGIN PUBLIC KEY-----');

    const privPromise = page.waitForEvent('download');
    await page.locator('#sign-download-private-key').click();
    const privateKeyContainer = await readFileAsync(await (await privPromise).path());
    expect(privateKeyContainer.subarray(0, 8).toString('ascii')).toBe('CIPHEREX');

    await page.locator('#sign-mode-sign').click();
    await page.locator('#sign-file-picker').setInputFiles({
      name: 'prod-sign.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#sign-key-picker').setInputFiles({
      name: 'private.cipherex',
      mimeType: 'application/octet-stream',
      buffer: privateKeyContainer,
    });
    await page.locator('#field-sign-sign-password').fill(password);
    await page.locator('#process').click();
    const sigLink = page.locator('#work-result a[download="prod-sign.txt.sig"]');
    await expect(sigLink).toBeVisible({ timeout: 45000 });
    const sigPromise = page.waitForEvent('download');
    await sigLink.click();
    const signatureBytes = await readFileAsync(await (await sigPromise).path());
    expect(signatureBytes.length).toBe(64);

    await page.locator('#sign-mode-verify').click();
    await page.locator('#sign-verify-file-picker').setInputFiles({
      name: 'prod-sign.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'prod-sign.txt.sig',
      mimeType: 'application/octet-stream',
      buffer: signatureBytes,
    });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'public.pem',
      mimeType: 'text/plain',
      buffer: publicKeyBytes,
    });
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveAttribute('data-state', 'ready', {
      timeout: 20000,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
      timeout: 30000,
    });

    const tampered = Buffer.from(payload);
    tampered[0] ^= 0xff;
    await page.locator('#sign-verify-file-picker').setInputFiles({
      name: 'prod-sign-tampered.txt',
      mimeType: 'text/plain',
      buffer: tampered,
    });
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'prod-sign.txt.sig',
      mimeType: 'application/octet-stream',
      buffer: signatureBytes,
    });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'public.pem',
      mimeType: 'text/plain',
      buffer: publicKeyBytes,
    });
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveAttribute('data-state', 'ready', {
      timeout: 20000,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'invalid', {
      timeout: 30000,
    });
    expect(externalRequests).toEqual([]);
  });

  test('verifies offline readiness, service worker, manifest, and deployed asset integrity', async ({
    page,
  }) => {
    test.setTimeout(180000);

    const fetchAsset = async (asset) => {
      let lastError;
      for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
          const res = await page.request.get(`/${asset.url}`, {
            headers: { 'Cache-Control': 'no-cache' },
            timeout: 45000,
          });
          const body = await res.body();
          return { res, body };
        } catch (error) {
          lastError = error;
          await new Promise((resolve) => setTimeout(resolve, 250 * (attempt + 1)));
        }
      }
      throw lastError;
    };

    const swResp = await page.request.get('/sw.js');
    expect(swResp.status()).toBe(200);
    expect(swResp.headers()['content-type']).toContain('javascript');

    // Offline manifest is available via an independent uncached request
    const manifestResp = await page.request.get('/offline-manifest.json', {
      headers: { 'Cache-Control': 'no-cache' },
    });
    expect(manifestResp.status()).toBe(200);
    const manifest = await manifestResp.json();
    expect(manifest.buildId).toMatch(/^[0-9a-f]{16}$/);
    expect(manifest.assets.length).toBeGreaterThan(0);
    expect(Array.isArray(manifest.shell)).toBe(true);
    expect(manifest.shell.length).toBeGreaterThan(0);
    expect(manifest.shell.some((entry) => entry.url === 'index.html')).toBe(true);
    expect(manifest.totalBytes).toBe(manifest.assets.reduce((sum, entry) => sum + entry.size, 0));
    for (const entry of manifest.shell) {
      expect(entry.sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(typeof entry.size).toBe('number');
      expect(typeof entry.mime).toBe('string');
      expect(manifest.assets.some((asset) => asset.url === entry.url)).toBe(true);
    }

    // Verify each manifest asset exists, has expected size, hash, and MIME via uncached requests
    const failures = [];
    for (const asset of manifest.assets) {
      let fetched;
      try {
        fetched = await fetchAsset(asset);
      } catch (error) {
        failures.push(`${asset.url}: request failed after retries (${error.message})`);
        continue;
      }
      const res = fetched.res;
      const body = fetched.body;
      if (res.status() !== 200) {
        failures.push(`${asset.url}: HTTP ${res.status()}`);
        continue;
      }
      if (body.byteLength !== asset.size) {
        failures.push(`${asset.url}: size mismatch ${body.byteLength} !== ${asset.size}`);
      }
      // Hash check
      const hash = createHash('sha256').update(body).digest('hex');
      if (hash !== asset.sha256) {
        failures.push(`${asset.url}: hash mismatch`);
      }
      const ct = res.headers()['content-type'] ?? '';
      const expected = asset.mime.split(';')[0].trim().toLowerCase();
      const actual = ct.split(';')[0].trim().toLowerCase();
      if (
        actual !== expected &&
        !(expected === 'text/javascript' && actual === 'application/javascript')
      ) {
        failures.push(`${asset.url}: MIME mismatch ${ct} !== ${asset.mime}`);
      }
    }
    expect(failures).toEqual([]);

    // Service worker registration and offline readiness status through the offline panel
    await page.goto('/');
    await page.waitForTimeout(1500);
    await expect(page.locator('#offline-toggle')).toBeVisible();
    await page.locator('#offline-toggle').click();
    await expect(page.locator('#offline-panel')).toBeVisible();

    const swReady = await page.evaluate(
      () =>
        new Promise((resolve) => {
          let settled = false;
          const finish = (value) => {
            if (!settled) {
              settled = true;
              resolve(value);
            }
          };
          navigator.serviceWorker.ready.then(
            () => finish(true),
            () => finish(false)
          );
          setTimeout(() => finish(false), 15000);
        })
    );
    expect(swReady).toBe(true);

    // Fresh visitor: shell cached after install, full offline not ready until prepared
    await expect(page.locator('#offline-status')).toContainText('Offline not prepared', {
      timeout: 15000,
    });
  });

  test('confirms no sensitive user data enters any browser storage in production', async ({
    page,
  }) => {
    await page.goto('/#tool/encrypt');
    const payload = Buffer.from('CIPHEREX-PROD-STORAGE-PROBE');
    await page.locator('#file-picker').setInputFiles({
      name: 'storage-probe.txt',
      mimeType: 'text/plain',
      buffer: payload,
    });
    await page.locator('#field-password').fill('probe-pw');
    await page.locator('#field-confirm-password').fill('probe-pw');
    await page.locator('#process').click();

    const encLink = page.locator('#work-result a[download="encrypted-file.cipherex"]');
    await expect(encLink).toBeVisible({ timeout: 30000 });
    const dlPromise = page.waitForEvent('download');
    await encLink.click();
    await dlPromise;

    const storage = await page.evaluate(() => {
      const local = {};
      for (let i = 0; i < localStorage.length; i += 1) {
        const k = localStorage.key(i);
        local[k] = localStorage.getItem(k);
      }
      const session = {};
      for (let i = 0; i < sessionStorage.length; i += 1) {
        const k = sessionStorage.key(i);
        session[k] = sessionStorage.getItem(k);
      }
      return { local, session, cookies: document.cookie };
    });

    // Only the legitimate theme preference may persist
    expect(Object.keys(storage.local)).toEqual(['cipherex-theme']);
    expect(storage.session).toEqual({});
    expect(storage.cookies).toBe('');

    // Probe payload and password must not appear in persisted storage strings
    const allStorage = JSON.stringify(storage);
    expect(allStorage).not.toContain('CIPHEREX-PROD-STORAGE-PROBE');
    expect(allStorage).not.toContain('probe-pw');
  });
});
