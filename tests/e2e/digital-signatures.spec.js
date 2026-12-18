import crypto from 'node:crypto';
import { open, mkdtemp, readFile as readFileAsync, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, test } from '@playwright/test';

const KEYGEN_PASSWORD = 'Signing-Key-Passphrase-9!';
const SIGN_PASSWORD = 'Signing-Key-Passphrase-9!';

function decryptContainerWithNode(containerBytes, password) {
  const buf = Buffer.from(containerBytes);
  const header = buf.subarray(0, 44);
  const iterations = header.readUInt32BE(12);
  const salt = header.subarray(16, 32);
  const iv = header.subarray(32, 44);
  const ciphertext = buf.subarray(44, buf.length - 16);
  const tag = buf.subarray(buf.length - 16);
  const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  const inner = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const metaLen = inner.readUInt32BE(0);
  const metadata = JSON.parse(inner.subarray(4, 4 + metaLen).toString('utf8'));
  const fileBytes = inner.subarray(4 + metaLen);
  return { metadata, fileBytes };
}

function publicKeyInfo(publicPem) {
  const keyObject = crypto.createPublicKey(publicPem);
  const spki = keyObject.export({ type: 'spki', format: 'der' });
  const fingerprint = crypto.createHash('sha256').update(spki).digest('hex');
  return { keyObject, spki, fingerprint };
}

function verifyWithNode(publicPem, data, signature) {
  return crypto.verify(
    'sha256',
    data,
    { key: crypto.createPublicKey(publicPem), dsaEncoding: 'ieee-p1363' },
    signature
  );
}

async function installWorkerTracker(page) {
  await page.addInitScript(() => {
    window.__cipherexWorkerStats = { created: 0, terminated: 0, urls: [] };
    const NativeWorker = window.Worker;
    function TrackingWorker(...args) {
      window.__cipherexWorkerStats.created += 1;
      try {
        window.__cipherexWorkerStats.urls.push(String(args[0]));
      } catch {
        // Ignore URL stringification failures.
      }
      const worker = new NativeWorker(...args);
      const terminate = worker.terminate.bind(worker);
      worker.terminate = () => {
        window.__cipherexWorkerStats.terminated += 1;
        return terminate();
      };
      return worker;
    }
    TrackingWorker.prototype = NativeWorker.prototype;
    window.Worker = TrackingWorker;
  });
}

function trackNetwork(page) {
  const stats = {
    external: [],
    wasm: [],
    pdf: [],
    workers: [],
  };
  page.on('request', (request) => {
    const url = new URL(request.url());
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return;
    }
    if (url.hostname !== '127.0.0.1' && url.hostname !== 'localhost') {
      stats.external.push(request.url());
    }
    if (url.pathname.endsWith('.wasm')) {
      stats.wasm.push(request.url());
    }
    if (
      request.url().includes('qpdf') ||
      request.url().includes('pdfjs') ||
      request.url().includes('pdf.worker') ||
      request.url().includes('pdf-lib')
    ) {
      stats.pdf.push(request.url());
    }
    if (request.resourceType() === 'worker' || /worker[^/]*\.js/.test(url.pathname)) {
      stats.workers.push(request.url());
    }
  });
  return stats;
}

async function waitForWorkersIdle(page) {
  await expect
    .poll(
      async () => {
        const stats = await page.evaluate(() => window.__cipherexWorkerStats);
        return stats.created - stats.terminated;
      },
      { timeout: 15000 }
    )
    .toBe(0);
}

async function downloadBytes(page, linkLocator) {
  const downloadPromise = page.waitForEvent('download');
  await linkLocator.click();
  const download = await downloadPromise;
  const bytes = await readFileAsync(await download.path());
  return { name: download.suggestedFilename(), bytes };
}

async function generateKeyPairInBrowser(page, password = KEYGEN_PASSWORD) {
  await page.goto('/#tool/sign');
  await page.locator('#field-sign-keygen-password').fill(password);
  await page.locator('#field-sign-keygen-confirm-password').fill(password);
  await expect(page.locator('#process')).toBeEnabled();
  await page.locator('#process').click();
  await expect(page.locator('#sign-download-public-key')).toBeVisible({ timeout: 45000 });

  const fingerprint = (await page.locator('#sign-keypair-fingerprint').textContent()).trim();
  const publicDownload = await downloadBytes(page, page.locator('#sign-download-public-key'));
  const privateDownload = await downloadBytes(page, page.locator('#sign-download-private-key'));
  return {
    fingerprint,
    publicPem: publicDownload.bytes,
    publicName: publicDownload.name,
    privateContainer: privateDownload.bytes,
    privateName: privateDownload.name,
  };
}

async function signFileInBrowser(page, { fileName, bytes, privateContainer, password }) {
  await page.locator('#sign-mode-sign').click();
  await expect(page.locator('#sign-panel-sign')).toBeVisible();
  await page.locator('#sign-file-picker').setInputFiles({
    name: fileName,
    mimeType: 'application/octet-stream',
    buffer: bytes,
  });
  await page.locator('#sign-key-picker').setInputFiles({
    name: 'signing-key.cipherex',
    mimeType: 'application/octet-stream',
    buffer: privateContainer,
  });
  await page.locator('#field-sign-sign-password').fill(password);
  await expect(page.locator('#process')).toBeEnabled();
  await page.locator('#process').click();
  const link = page.locator(`#work-result a[download="${fileName}.sig"]`);
  await expect(link).toBeVisible({ timeout: 45000 });
  return downloadBytes(page, link);
}

async function verifyInBrowser(
  page,
  { fileName, bytes, filePath, signatureBytes, publicPem, expectedFp }
) {
  if (
    !(await page.locator('#sign-panel-verify').isVisible()) ||
    !(await page.locator('#sign-verify-file-picker').isVisible())
  ) {
    await page.locator('#sign-mode-verify').click();
  }
  await expect(page.locator('#sign-panel-verify')).toBeVisible();
  await page.locator('#sign-verify-file-picker').setInputFiles(
    filePath || {
      name: fileName,
      mimeType: 'application/octet-stream',
      buffer: bytes,
    }
  );
  await page.locator('#sign-sig-picker').setInputFiles({
    name: `${fileName}.sig`,
    mimeType: 'application/octet-stream',
    buffer: signatureBytes,
  });
  await page.locator('#sign-pubkey-picker').setInputFiles({
    name: 'public.pem',
    mimeType: 'text/plain',
    buffer: publicPem,
  });
  await expect(page.locator('#sign-pubkey-fingerprint')).toHaveAttribute('data-state', 'ready', {
    timeout: 20000,
  });
  await expect(page.locator('#sign-pubkey-fingerprint')).toHaveText(expectedFp);
  await expect(page.locator('#process')).toBeEnabled();
  await page.locator('#process').click();
}

test.describe('Phase 09 Digital Signatures E2E', () => {
  test('generates an ECDSA P-256 key pair, exports encrypted PKCS#8, and meets key-loss UI requirements', async ({
    page,
  }) => {
    test.setTimeout(90000);
    const network = trackNetwork(page);
    await installWorkerTracker(page);

    await page.goto('/#tool/sign');
    await expect(page.locator('#work-status')).toHaveText('ACTIVE');
    await expect(page.locator('#sign-mode-keygen')).toHaveAttribute('aria-pressed', 'true');
    await expect(page.locator('#sign-mode-sign')).toBeEnabled();
    await expect(page.locator('#sign-mode-verify')).toBeEnabled();
    await expect(page.locator('#process')).toBeDisabled();
    await expect(page.locator('#process')).toHaveText('Generate key pair');

    const disclosures = page.locator('#sign-keygen-disclosures');
    await expect(disclosures).toBeVisible();
    await expect(disclosures).toContainText('ECDSA P-256 / SHA-256');
    await expect(disclosures).toContainText('p-256 (prime256v1)'.replace('p-256', 'P-256'));
    await expect(disclosures).toContainText('cannot recover keys or passwords');
    await expect(disclosures).toContainText(
      'Decrypting it with the general File Decryption tool exposes the raw PKCS#8 private key.'
    );
    await expect(disclosures).toContainText('JavaScript cannot guarantee physical RAM erasure');
    await expect(disclosures).toContainText('never copied automatically');

    // Password visibility toggle + confirmation + strength hints.
    const pwInput = page.locator('#field-sign-keygen-password');
    const confirmInput = page.locator('#field-sign-keygen-confirm-password');
    const toggle = pwInput.locator('xpath=..').locator('button.toggle-pw');
    await pwInput.fill(KEYGEN_PASSWORD);
    await expect(toggle).toHaveText('Show');
    await toggle.click();
    await expect(pwInput).toHaveAttribute('type', 'text');
    await expect(toggle).toHaveText('Hide');
    await toggle.click();
    await expect(pwInput).toHaveAttribute('type', 'password');

    await confirmInput.fill('mismatch-password');
    await expect(page.locator('#process')).toBeDisabled();
    await confirmInput.fill(KEYGEN_PASSWORD);
    await expect(page.locator('#process')).toBeEnabled();
    await expect(
      pwInput.locator('xpath=..').locator('xpath=..').locator('small[data-strength]')
    ).toHaveAttribute('data-strength', 'strong');

    await page.locator('#process').click();
    await expect(page.locator('#sign-download-public-key')).toBeVisible({ timeout: 45000 });
    await expect(page.locator('#sign-download-private-key')).toBeVisible();
    await expect(page.locator('#work-result')).toContainText('Signing key pair generated locally');
    await expect(page.locator('#work-result')).toContainText('Save both files now');
    await expect(page.locator('#work-result')).toContainText(
      'Decrypting it with the general File Decryption tool exposes the raw PKCS#8 private key.'
    );
    await expect(page.locator('#work-result')).toContainText('never copied automatically');
    await expect(page.locator('#work-result')).toContainText(
      'JavaScript cannot guarantee physical RAM erasure'
    );
    await expect(pwInput).toHaveValue('');
    await expect(confirmInput).toHaveValue('');
    await expect(page.locator('#process')).toBeDisabled();

    const fingerprint = (await page.locator('#sign-keypair-fingerprint').textContent()).trim();
    expect(fingerprint).toMatch(/^[0-9a-f]{64}$/);

    const pubDl = await downloadBytes(page, page.locator('#sign-download-public-key'));
    const privDl = await downloadBytes(page, page.locator('#sign-download-private-key'));
    expect(pubDl.name).toBe('cipherex-signing-public-key.pem');
    expect(privDl.name).toBe('cipherex-signing-private-key-encrypted.cipherex');
    expect(pubDl.bytes.toString('utf8').startsWith('-----BEGIN PUBLIC KEY-----')).toBe(true);
    expect(privDl.bytes.subarray(0, 8).toString('ascii')).toBe('CIPHEREX');
    expect(privDl.bytes.toString('utf8')).not.toContain(KEYGEN_PASSWORD);
    expect(privDl.bytes.toString('utf8')).not.toContain('BEGIN PUBLIC KEY');

    // Independent Node.js validation of exported public key, fingerprint, and encrypted private key.
    const nodeInfo = publicKeyInfo(pubDl.bytes);
    expect(nodeInfo.keyObject.asymmetricKeyType).toBe('ec');
    expect(nodeInfo.keyObject.asymmetricKeyDetails.namedCurve).toBe('prime256v1');
    expect(nodeInfo.fingerprint).toBe(fingerprint);

    const decrypted = decryptContainerWithNode(privDl.bytes, KEYGEN_PASSWORD);
    expect(decrypted.metadata.name).toBe('cipherex-signing-private-key.pkcs8');
    const nodePrivate = crypto.createPrivateKey({
      key: decrypted.fileBytes,
      format: 'der',
      type: 'pkcs8',
    });
    expect(nodePrivate.asymmetricKeyType).toBe('ec');
    expect(nodePrivate.asymmetricKeyDetails.namedCurve).toBe('prime256v1');
    const derivedPublic = crypto.createPublicKey(nodePrivate).export({
      type: 'spki',
      format: 'der',
    });
    expect(Buffer.from(derivedPublic).equals(Buffer.from(nodeInfo.spki))).toBe(true);

    // Regeneration requires explicit confirmation after a key pair exists.
    const regenWrap = page.locator('#sign-keygen-regenerate-wrap');
    await expect(regenWrap).toBeVisible();
    await pwInput.fill('Second-Key-Passphrase-9!');
    await confirmInput.fill('Second-Key-Passphrase-9!');
    await expect(page.locator('#process')).toBeDisabled();
    await page.locator('#sign-keygen-confirm-regenerate').check();
    await expect(page.locator('#process')).toBeEnabled();

    // Reset clears state and terminates the dedicated signing worker.
    await page.locator('#reset').click();
    await expect(page.locator('#work-result')).toBeHidden();
    await expect(page.locator('#sign-keygen-regenerate-wrap')).toBeHidden();
    await expect(page.locator('#field-sign-keygen-password')).toHaveValue('');
    await expect(page.locator('#process')).toBeDisabled();
    await waitForWorkersIdle(page);

    const workerStats = await page.evaluate(() => window.__cipherexWorkerStats);
    expect(workerStats.created).toBeGreaterThan(0);
    expect(workerStats.urls.some((url) => url.includes('sign.worker'))).toBe(true);
    expect(network.external).toEqual([]);
    expect(network.wasm).toEqual([]);
    expect(network.pdf).toEqual([]);
  });

  test('signs exact binary bytes, verifies VALID/INVALID, downloads report, and interoperates with Node.js', async ({
    page,
  }) => {
    test.setTimeout(90000);
    const network = trackNetwork(page);
    await installWorkerTracker(page);

    const keys = await generateKeyPairInBrowser(page);
    const nodeInfo = publicKeyInfo(keys.publicPem);
    expect(keys.fingerprint).toBe(nodeInfo.fingerprint);

    const original = Buffer.from([
      0x00, 0x43, 0x49, 0x50, 0x48, 0x45, 0x52, 0x45, 0x58, 0xff, 0xfe, 0x80, 0x7f, 0x0a, 0x0d,
      0x00, 0x01, 0x02, 0x03,
    ]);
    const fileName = 'résumé 文件.bin';

    // Sign binary file with Unicode filename in browser.
    const sigDownload = await signFileInBrowser(page, {
      fileName,
      bytes: original,
      privateContainer: keys.privateContainer,
      password: SIGN_PASSWORD,
    });
    expect(sigDownload.name).toBe(`${fileName}.sig`);
    expect(sigDownload.bytes.length).toBe(64);
    expect(verifyWithNode(keys.publicPem, original, sigDownload.bytes)).toBe(true);
    const mutated = Buffer.from(original);
    mutated[0] ^= 0xff;
    expect(verifyWithNode(keys.publicPem, mutated, sigDownload.bytes)).toBe(false);
    await expect(page.locator('#work-result')).toContainText('Detached signature created');
    await expect(page.locator('#work-result')).toContainText('not modified or encrypted');
    await expect(page.locator('#field-sign-sign-password')).toHaveValue('');

    // Verify VALID in browser and download the verification report.
    await verifyInBrowser(page, {
      fileName,
      bytes: original,
      signatureBytes: sigDownload.bytes,
      publicPem: keys.publicPem,
      expectedFp: keys.fingerprint,
    });
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
      timeout: 30000,
    });
    await expect(page.locator('#work-result')).toContainText('VALID');
    await expect(page.locator('#work-result')).toContainText(keys.fingerprint);
    await expect(page.locator('#work-result')).toContainText(
      'This is not an X.509, CMS, PAdES, OpenPGP, or certificate signature'
    );
    const reportLink = page.locator(
      `#work-result a[download="${fileName}-signature-verification-report.txt"]`
    );
    await expect(reportLink).toBeVisible();
    const reportDl = await downloadBytes(page, reportLink);
    const reportText = reportDl.bytes.toString('utf8');
    expect(reportText).toContain('Result: VALID');
    expect(reportText).toContain('ECDSA P-256 / SHA-256');
    expect(reportText).toContain('Detached IEEE P1363 ECDSA signature (64 bytes, raw r||s)');
    expect(reportText).toContain(`Original File: ${fileName}`);
    expect(reportText).toContain('File Size: 19 bytes');
    expect(reportText).toContain('Signature Size: 64 bytes');
    expect(reportText).toContain(keys.fingerprint);
    expect(reportText).toContain(
      'does not prove identity, ownership, key trustworthiness, or when'
    );
    expect(reportText).toContain('independent trusted channel');
    expect(reportText).toContain('Filenames, timestamps, and metadata are not authenticated');
    expect(reportText).toContain('do not encrypt files and do not modify the original file');
    expect(reportText).not.toContain(SIGN_PASSWORD);
    expect(reportText).not.toContain('PRIVATE KEY-----');
    expect(reportText).not.toContain('BEGIN PUBLIC KEY');

    // Tampered original file -> INVALID (not an operational error).
    await page.locator('#sign-verify-file-picker').setInputFiles({
      name: fileName,
      mimeType: 'application/octet-stream',
      buffer: mutated,
    });
    await expect(page.locator('#process')).toBeEnabled();
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'invalid', {
      timeout: 30000,
    });
    await expect(page.locator('#work-result')).toContainText('INVALID');
    await expect(page.locator('#work-result')).not.toContainText('Operation failed');
    await expect(page.locator('#work-result')).not.toContainText('Result: VALID');

    // Tampered 64-byte signature -> INVALID.
    const tamperedSig = Buffer.from(sigDownload.bytes);
    tamperedSig[63] ^= 0x01;
    await page.locator('#sign-verify-file-picker').setInputFiles({
      name: fileName,
      mimeType: 'application/octet-stream',
      buffer: original,
    });
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'tampered.sig',
      mimeType: 'application/octet-stream',
      buffer: tamperedSig,
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'invalid', {
      timeout: 30000,
    });

    // Wrong public key (independent Node-generated key pair) -> INVALID.
    const wrongPair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const wrongPubPem = wrongPair.publicKey.export({ type: 'spki', format: 'pem' });
    const wrongFp = publicKeyInfo(wrongPubPem).fingerprint;
    await page.locator('#sign-sig-picker').setInputFiles({
      name: `${fileName}.sig`,
      mimeType: 'application/octet-stream',
      buffer: sigDownload.bytes,
    });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'wrong-public.pem',
      mimeType: 'text/plain',
      buffer: Buffer.from(wrongPubPem),
    });
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveAttribute('data-state', 'ready');
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveText(wrongFp);
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'invalid', {
      timeout: 30000,
    });

    // Node.js-generated key signature is accepted by the browser workspace.
    const nodeMessage = Buffer.from('CIPHEREX-NODE-TO-BROWSER-INTEROP');
    const nodeSignature = crypto.sign('sha256', nodeMessage, {
      key: wrongPair.privateKey,
      dsaEncoding: 'ieee-p1363',
    });
    await verifyInBrowser(page, {
      fileName: 'node-signed.bin',
      bytes: nodeMessage,
      signatureBytes: nodeSignature,
      publicPem: Buffer.from(wrongPubPem),
      expectedFp: wrongFp,
    });
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
      timeout: 30000,
    });
    await expect(page.locator('#work-result')).toContainText('VALID');

    await waitForWorkersIdle(page);
    expect(network.external).toEqual([]);
    expect(network.wasm).toEqual([]);
    expect(network.pdf).toEqual([]);
  });

  test('supports empty files, and distinguishes malformed signing inputs from INVALID verdicts', async ({
    page,
  }) => {
    test.setTimeout(120000);
    const network = trackNetwork(page);
    await installWorkerTracker(page);

    const keys = await generateKeyPairInBrowser(page);
    const nodeInfo = publicKeyInfo(keys.publicPem);

    // Empty (0 B) files have valid detached signatures.
    const emptySig = await signFileInBrowser(page, {
      fileName: 'empty.bin',
      bytes: Buffer.alloc(0),
      privateContainer: keys.privateContainer,
      password: SIGN_PASSWORD,
    });
    expect(emptySig.bytes.length).toBe(64);
    expect(verifyWithNode(keys.publicPem, Buffer.alloc(0), emptySig.bytes)).toBe(true);
    await expect(page.locator('#work-result')).toContainText('Detached signature created');

    await verifyInBrowser(page, {
      fileName: 'empty.bin',
      bytes: Buffer.alloc(0),
      signatureBytes: emptySig.bytes,
      publicPem: keys.publicPem,
      expectedFp: keys.fingerprint,
    });
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
      timeout: 30000,
    });

    // Wrong password for encrypted private key -> operational error, no signature download.
    await page.locator('#sign-mode-sign').click();
    await page.locator('#sign-file-picker').setInputFiles({
      name: 'secret.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.from('wrong password test'),
    });
    await page.locator('#sign-key-picker').setInputFiles({
      name: 'key.cipherex',
      mimeType: 'application/octet-stream',
      buffer: keys.privateContainer,
    });
    await page.locator('#field-sign-sign-password').fill('definitely-wrong-password');
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'Incorrect password or the encrypted private key file has been modified.',
      { timeout: 30000 }
    );
    await expect(page.locator('#work-result a[download]')).toHaveCount(0);
    await expect(page.locator('#field-sign-sign-password')).toHaveValue('');
    await expect(page.locator('#work-result')).not.toHaveAttribute('data-verdict', /.+/);

    // Tampered encrypted private key container -> authentication failure.
    const tamperedKey = Buffer.from(keys.privateContainer);
    tamperedKey[tamperedKey.length - 1] ^= 0x01;
    await page.locator('#sign-key-picker').setInputFiles({
      name: 'tampered-key.cipherex',
      mimeType: 'application/octet-stream',
      buffer: tamperedKey,
    });
    await page.locator('#field-sign-sign-password').fill(SIGN_PASSWORD);
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'Incorrect password or the encrypted private key file has been modified.',
      { timeout: 30000 }
    );

    // Non-container encrypted key file -> invalid container error.
    await page.locator('#sign-key-picker').setInputFiles({
      name: 'garbage.cipherex',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(120, 0x41),
    });
    await page.locator('#field-sign-sign-password').fill(SIGN_PASSWORD);
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'not a valid CIPHEREX v1 encrypted key container',
      { timeout: 30000 }
    );

    // Oversized encrypted key selector rejects > 64 KiB before processing.
    await page.locator('#sign-key-picker').setInputFiles({
      name: 'huge-key.cipherex',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(64 * 1024 + 1, 1),
    });
    await expect(page.locator('#sign-panel-sign')).toContainText('Encrypted private key exceeds');
    await expect(page.locator('#process')).toBeDisabled();

    // Verify-mode malformed signature cases are operational errors, not INVALID verdicts.
    await page.locator('#sign-mode-verify').click();
    await page.locator('#sign-verify-file-picker').setInputFiles({
      name: 'empty.bin',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(0),
    });
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'short.sig',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(63, 1),
    });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'public.pem',
      mimeType: 'text/plain',
      buffer: keys.publicPem,
    });
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveText(nodeInfo.fingerprint);
    await expect(page.locator('#process')).toBeEnabled();
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'Signature must be exactly 64 bytes',
      { timeout: 30000 }
    );
    await expect(page.locator('#work-result')).not.toHaveAttribute('data-verdict', /.+/);
    await expect(page.locator('#work-result')).not.toContainText('INVALID');

    // Wrong-length 65-byte signature.
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'long.sig',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(65, 1),
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'Signature must be exactly 64 bytes',
      { timeout: 30000 }
    );

    // 64 bytes but scalar out of range (all zero r/s).
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'zero.sig',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(64, 0),
    });
    await page.locator('#process').click();
    await expect(page.locator('#work-result.work-result-error')).toContainText(
      'invalid ECDSA P-256 scalar values',
      { timeout: 30000 }
    );
    await expect(page.locator('#work-result')).not.toHaveAttribute('data-verdict', /.+/);

    // Oversized signature (> 1 KiB) rejected at selection.
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'huge.sig',
      mimeType: 'application/octet-stream',
      buffer: Buffer.alloc(1025, 1),
    });
    await expect(page.locator('#sign-panel-verify')).toContainText('Signature file exceeds 1 KiB');
    await expect(page.locator('#process')).toBeDisabled();

    // Invalid public key PEM fails inspection and keeps Verify disabled.
    await page.locator('#sign-sig-picker').setInputFiles({
      name: 'valid.sig',
      mimeType: 'application/octet-stream',
      buffer: emptySig.bytes,
    });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'bad.pem',
      mimeType: 'text/plain',
      buffer: Buffer.from('not a public key'),
    });
    await expect(page.locator('#sign-panel-verify')).toContainText(
      'Public key must be a PEM file with a public key block.',
      { timeout: 20000 }
    );
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveAttribute('data-state', 'empty');
    await expect(page.locator('#process')).toBeDisabled();

    // Non-SPKI certificate/EC-key headers and unsupported curves are rejected.
    const p384Pub = crypto
      .generateKeyPairSync('ec', { namedCurve: 'secp384r1' })
      .publicKey.export({ type: 'spki', format: 'pem' });
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'p384.pem',
      mimeType: 'text/plain',
      buffer: Buffer.from(p384Pub),
    });
    await expect(page.locator('#sign-panel-verify')).toContainText(
      'Unsupported EC curve. Only ECDSA P-256 (prime256v1) keys are supported.',
      { timeout: 20000 }
    );
    await expect(page.locator('#process')).toBeDisabled();

    // Oversized public key (> 16 KiB) rejected at selection.
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'huge.pem',
      mimeType: 'text/plain',
      buffer: Buffer.alloc(16 * 1024 + 1, 0x41),
    });
    await expect(page.locator('#sign-panel-verify')).toContainText(
      'Public key file exceeds the 16.0 KiB limit.'
    );
    await expect(page.locator('#process')).toBeDisabled();

    // Restoring valid key permits verification again; result is not stale.
    await page.locator('#sign-pubkey-picker').setInputFiles({
      name: 'public.pem',
      mimeType: 'text/plain',
      buffer: keys.publicPem,
    });
    await expect(page.locator('#sign-pubkey-fingerprint')).toHaveText(nodeInfo.fingerprint);
    await expect(page.locator('#process')).toBeEnabled();
    await page.locator('#process').click();
    await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
      timeout: 30000,
    });

    await waitForWorkersIdle(page);
    const stats = await page.evaluate(() => window.__cipherexWorkerStats);
    expect(stats.urls.some((url) => url.includes('sign.worker'))).toBe(true);
    expect(network.external).toEqual([]);
    expect(network.wasm).toEqual([]);
    expect(network.pdf).toEqual([]);
  });

  test('supports the exact 50 MiB signing limit, rejects above it, and handles cancellation and navigation cleanup', async ({
    page,
    browserName,
  }, testInfo) => {
    test.setTimeout(180000);
    const network = trackNetwork(page);
    await installWorkerTracker(page);

    const tempDir = await mkdtemp(
      join(tmpdir(), `cipherex-sign50m-${browserName}-${testInfo.workerIndex}-`)
    );
    const boundaryPath = join(tempDir, 'boundary-50mib.bin');
    const oversizedPath = join(tempDir, 'oversized-50mib-plus-1.bin');

    try {
      const size = 50 * 1024 * 1024;
      const payload = Buffer.alloc(size, 0x5a);
      payload[0] = 0x00;
      payload[1] = 0xff;
      payload[size - 1] = 0x7e;
      await writeFile(boundaryPath, payload);

      // Sparse disk-backed file of exactly 50 MiB + 1 byte for the reject path.
      const handle = await open(oversizedPath, 'w');
      await handle.truncate(size + 1);
      await handle.close();

      const keys = await generateKeyPairInBrowser(page);
      const nodeInfo = publicKeyInfo(keys.publicPem);

      // Sign the exact boundary file.
      await page.locator('#sign-mode-sign').click();
      await page.locator('#sign-file-picker').setInputFiles(boundaryPath);
      await expect(page.locator('#sign-panel-sign')).toContainText('50.00 MiB');
      await page.locator('#sign-key-picker').setInputFiles({
        name: 'signing-key.cipherex',
        mimeType: 'application/octet-stream',
        buffer: keys.privateContainer,
      });
      await page.locator('#field-sign-sign-password').fill(SIGN_PASSWORD);
      await page.locator('#process').click();
      const sigLink = page.locator('#work-result a[download="boundary-50mib.bin.sig"]');
      await expect(sigLink).toBeVisible({ timeout: 90000 });
      const sigDl = await downloadBytes(page, sigLink);
      expect(sigDl.bytes.length).toBe(64);
      expect(verifyWithNode(keys.publicPem, payload, sigDl.bytes)).toBe(true);
      await expect(page.locator('#work-result')).toContainText('Detached signature created');

      // Verify 50 MiB in browser -> VALID.
      await verifyInBrowser(page, {
        fileName: 'boundary-50mib.bin',
        filePath: boundaryPath,
        signatureBytes: sigDl.bytes,
        publicPem: keys.publicPem,
        expectedFp: nodeInfo.fingerprint,
      });
      await expect(page.locator('#work-result')).toHaveAttribute('data-verdict', 'valid', {
        timeout: 90000,
      });

      // 50 MiB + 1 byte is rejected by the picker and disables verification.
      await page.locator('#sign-verify-file-picker').setInputFiles(oversizedPath);
      await expect(page.locator('#sign-panel-verify')).toContainText(
        'Exceeds maximum file size of 50.00 MiB.'
      );
      await expect(page.locator('#process')).toBeDisabled();

      // Cancellation of an in-progress signing operation.
      await page.locator('#reset').click();
      await waitForWorkersIdle(page);
      await page
        .locator('#sign-panel-sign')
        .waitFor({ state: 'hidden' })
        .catch(() => {});
      await page.locator('#sign-mode-sign').click();
      await page.locator('#sign-file-picker').setInputFiles(boundaryPath);
      await page.locator('#sign-key-picker').setInputFiles({
        name: 'signing-key.cipherex',
        mimeType: 'application/octet-stream',
        buffer: keys.privateContainer,
      });
      await page.locator('#field-sign-sign-password').fill(SIGN_PASSWORD);
      await page.locator('#process').click();
      const cancelClick = page.locator('#cancel-op').click();
      await cancelClick;
      await expect(page.locator('#work-result.work-result-error')).toContainText(
        'Operation cancelled by user.',
        { timeout: 30000 }
      );
      await expect(page.locator('#work-result a[download]')).toHaveCount(0);
      await expect(page.locator('#cancel-op')).toBeHidden();
      await expect(page.locator('#field-sign-sign-password')).toHaveValue('');
      await expect(page.locator('#process')).toBeDisabled();
      await waitForWorkersIdle(page);

      // Navigation during an in-progress keygen cancels and disposes without stale results.
      await page.locator('#reset').click();
      await page.locator('#sign-mode-keygen').click();
      await page.locator('#field-sign-keygen-password').fill(KEYGEN_PASSWORD);
      await page.locator('#field-sign-keygen-confirm-password').fill(KEYGEN_PASSWORD);
      await page.locator('#process').click();
      await page.evaluate(() => {
        window.location.hash = '#tool/hash';
      });
      await expect(page.locator('#work-title')).toContainText('Hash', { timeout: 15000 });
      await expect(page.locator('#sign-controls')).toHaveCount(0);
      await expect(page.locator('#work-result')).toBeHidden();
      await waitForWorkersIdle(page);

      // Returning to Sign shows a clean workspace with no generated keys or results.
      await page.evaluate(() => {
        window.location.hash = '#tool/sign';
      });
      await expect(page.locator('#sign-controls')).toBeVisible();
      await expect(page.locator('#work-result')).toBeHidden();
      await expect(page.locator('#field-sign-keygen-password')).toHaveValue('');
      await expect(page.locator('#field-sign-keygen-confirm-password')).toHaveValue('');
      await expect(page.locator('#sign-keygen-regenerate-wrap')).toBeHidden();
      await expect(page.locator('#process')).toBeDisabled();

      await waitForWorkersIdle(page);
      expect(network.external).toEqual([]);
      expect(network.wasm).toEqual([]);
      expect(network.pdf).toEqual([]);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });
});
