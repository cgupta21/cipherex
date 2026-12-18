import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getToolById } from '../../src/core/registry.js';
import { createWorkspaceState } from '../../src/core/state.js';
import { initWorkspaceView } from '../../src/ui/workspace.js';
import { buildSignatureFilename } from '../../src/ui/signature-workspace.js';

const mockBoundary = vi.hoisted(() => ({
  calls: [],
  opImpl: null,
  inspectImpl: null,
  cancelActiveOperation: vi.fn(),
  getEngineCapability: vi.fn(() => ({ available: true, reason: 'Ready' })),
  executeSecurityOperation: vi.fn((tool, params) => {
    mockBoundary.calls.push({ tool, params });
    if (tool.id === 'sign-inspect-public-key') {
      return (
        mockBoundary.inspectImpl?.(params.publicKey) ?? {
          operationId: 'inspect-default',
          cancel: vi.fn(),
          promise: Promise.resolve({
            buffer: null,
            metadata: { fingerprint: 'a'.repeat(64), algorithm: 'ECDSA P-256 / SHA-256' },
          }),
        }
      );
    }
    return (
      mockBoundary.opImpl?.(tool, params) ?? {
        operationId: 'op-default',
        cancel: vi.fn(),
        promise: Promise.reject(new Error('Unexpected operation')),
      }
    );
  }),
}));

vi.mock('../../src/security/worker-boundary.js', () => ({
  cancelActiveOperation: (...args) => mockBoundary.cancelActiveOperation(...args),
  executeSecurityOperation: (...args) => mockBoundary.executeSecurityOperation(...args),
  getEngineCapability: (...args) => mockBoundary.getEngineCapability(...args),
}));

const SAMPLE_PUBLIC_PEM = '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n';
const FP1 = '1'.repeat(64);
const FP2 = '2'.repeat(64);
const FINGERPRINT = 'f'.repeat(64);

function createWorkspaceElements() {
  const tags = [
    ['categoryEl', 'span'],
    ['titleEl', 'h1'],
    ['descEl', 'p'],
    ['statusBadgeEl', 'span'],
    ['noticeEl', 'div'],
    ['navEl', 'nav'],
    ['formEl', 'form'],
    ['stageEl', 'p'],
    ['resultEl', 'section'],
    ['processBtn', 'button'],
    ['cancelBtn', 'button'],
    ['resetBtn', 'button'],
    ['footnoteEl', 'p'],
  ];
  return Object.fromEntries(tags.map(([key, tag]) => [key, document.createElement(tag)]));
}

function selectFiles(input, files) {
  Object.defineProperty(input, 'files', { value: files, configurable: true });
  input.dispatchEvent(new Event('change'));
}

function makeFile(bytes, name, type = 'application/octet-stream') {
  return new File([bytes], name, { type });
}

function deferred() {
  let resolve;
  let reject;
  const promise = new Promise((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

async function renderSign() {
  const elements = createWorkspaceElements();
  const state = createWorkspaceState();
  const announce = vi.fn();
  const workspaceView = initWorkspaceView({ state, elements, announce });
  workspaceView.renderWorkspace(getToolById('sign'));
  return { elements, state, announce, workspaceView };
}

function keygenSuccessResult() {
  return {
    buffer: new Uint8Array([1, 2, 3, 4]).buffer,
    metadata: {
      publicKeyPem: SAMPLE_PUBLIC_PEM,
      fingerprint: FINGERPRINT,
      algorithm: 'ECDSA P-256 / SHA-256',
      publicKeyFormat: 'SPKI PEM',
      privateKeyFormat: 'PKCS#8 encrypted inside CIPHEREX v1 (.cipherex)',
      encryptedPrivateKeyBytes: 4,
    },
  };
}

function makeImmediateHandle(result) {
  const cancel = vi.fn();
  return { operationId: 'op-test', cancel, promise: Promise.resolve(result) };
}

function readBlobText(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsText(blob);
  });
}

let blobUrlCounter = 0;
const blobByUrl = new Map();

beforeEach(() => {
  vi.clearAllMocks();
  mockBoundary.calls.length = 0;
  mockBoundary.opImpl = null;
  mockBoundary.inspectImpl = null;
  blobUrlCounter = 0;
  blobByUrl.clear();
  URL.createObjectURL = vi.fn((blob) => {
    blobUrlCounter += 1;
    const url = `blob:cipherex-test-${blobUrlCounter}`;
    blobByUrl.set(url, blob);
    return url;
  });
  URL.revokeObjectURL = vi.fn();
});

describe('Phase 09 Digital Signature filename sanitization', () => {
  it('builds safe .sig filenames while preserving Unicode and stripping dangerous characters', () => {
    expect(buildSignatureFilename('report.pdf')).toBe('report.pdf.sig');
    expect(buildSignatureFilename('résumé 文件.pdf')).toBe('résumé 文件.pdf.sig');
    expect(buildSignatureFilename('')).toBe('file.sig');
    expect(buildSignatureFilename('   ')).toBe('unnamed-file.sig');

    const dangerous = buildSignatureFilename('..\\..\\evil\u0000\u202Ename.txt');
    expect(dangerous.endsWith('.sig')).toBe(true);
    expect(
      [...dangerous].some(
        (ch) => ch === '\\' || ch === '/' || ch === '\u202E' || ch.charCodeAt(0) < 0x20
      )
    ).toBe(false);
    expect(dangerous).toContain('evil');
    expect(dangerous).toContain('.txt.sig');

    const longName = `${'a'.repeat(300)}.bin`;
    const truncated = buildSignatureFilename(longName);
    expect(truncated.length).toBeLessThanOrEqual(124);
    expect(truncated.endsWith('.sig')).toBe(true);
  });
});

describe('Phase 09 Digital Signature workspace UI', () => {
  it('validates keygen passwords, toggles visibility, renders key files and warnings, and gates regeneration', async () => {
    const { elements, announce } = await renderSign();
    const keygenPw = elements.formEl.querySelector('#field-sign-keygen-password');
    const keygenConfirm = elements.formEl.querySelector('#field-sign-keygen-confirm-password');
    expect(keygenPw).toBeTruthy();
    expect(keygenConfirm).toBeTruthy();
    expect(elements.processBtn.disabled).toBe(true);
    expect(elements.processBtn.textContent).toBe('Generate key pair');

    // Password visibility toggle from the shared active password field helper.
    const toggle = keygenPw.parentElement.querySelector('button.toggle-pw');
    expect(toggle.textContent).toBe('Show');
    toggle.click();
    expect(keygenPw.type).toBe('text');
    expect(toggle.textContent).toBe('Hide');
    expect(toggle.getAttribute('aria-pressed')).toBe('true');
    toggle.click();
    expect(keygenPw.type).toBe('password');

    await (async () => {
      keygenPw.value = 'Strong-Passphrase-9!';
      keygenPw.dispatchEvent(new Event('input'));
      keygenConfirm.value = 'different';
      keygenConfirm.dispatchEvent(new Event('input'));
    })();
    expect(elements.processBtn.disabled).toBe(true);
    const hint = keygenPw.parentElement.parentElement.querySelector('small[data-strength]');
    expect(hint.dataset.strength).toBeTruthy();
    const matchHint = keygenConfirm.parentElement.parentElement.querySelector('small[data-match]');
    expect(matchHint.dataset.match).toBe('mismatch');

    keygenConfirm.value = 'Strong-Passphrase-9!';
    keygenConfirm.dispatchEvent(new Event('input'));
    expect(matchHint.dataset.match).toBe('ok');
    expect(elements.processBtn.disabled).toBe(false);

    mockBoundary.opImpl = () => makeImmediateHandle(keygenSuccessResult());
    elements.processBtn.click();

    await vi.waitFor(() => {
      expect(elements.resultEl.hidden).toBe(false);
    });
    expect(mockBoundary.calls.at(-1).tool.id).toBe('sign-keygen');
    expect(mockBoundary.calls.at(-1).params.password).toBe('Strong-Passphrase-9!');
    expect(mockBoundary.calls.at(-1).params.file).toBeNull();

    const pubLink = elements.resultEl.querySelector(
      'a[download="cipherex-signing-public-key.pem"]'
    );
    const privLink = elements.resultEl.querySelector(
      'a[download="cipherex-signing-private-key-encrypted.cipherex"]'
    );
    expect(pubLink).toBeTruthy();
    expect(privLink).toBeTruthy();
    expect(pubLink.getAttribute('href')).toBe('blob:cipherex-test-1');
    expect(privLink.getAttribute('href')).toBe('blob:cipherex-test-2');
    expect(elements.resultEl.querySelector('#sign-keypair-fingerprint').textContent).toBe(
      FINGERPRINT
    );
    expect(elements.resultEl.textContent).toContain('Save both files now');
    expect(elements.resultEl.textContent).toContain(
      'Decrypting it with the general File Decryption tool exposes the raw PKCS#8 private key.'
    );
    expect(elements.resultEl.textContent).toContain(
      'JavaScript cannot guarantee physical RAM erasure.'
    );
    expect(keygenPw.value).toBe('');
    expect(keygenConfirm.value).toBe('');
    expect(elements.processBtn.disabled).toBe(true);

    // Regeneration requires explicit confirmation after a key pair exists.
    const regenWrap = elements.formEl.querySelector('#sign-keygen-regenerate-wrap');
    const regenBox = elements.formEl.querySelector('#sign-keygen-confirm-regenerate');
    expect(regenWrap.hidden).toBe(false);
    keygenPw.value = 'Another-Strong-Passphrase-9!';
    keygenPw.dispatchEvent(new Event('input'));
    keygenConfirm.value = 'Another-Strong-Passphrase-9!';
    keygenConfirm.dispatchEvent(new Event('input'));
    expect(elements.processBtn.disabled).toBe(true);
    regenBox.checked = true;
    regenBox.dispatchEvent(new Event('change'));
    expect(elements.processBtn.disabled).toBe(false);
    regenWrap.hidden = true;
    // Restore for any later assertions (not required, but keeps DOM consistent).
    regenWrap.hidden = false;
    announce.mockClear();

    // Reset revokes generated blob URLs and rebuilds fresh controls.
    elements.resetBtn.click();
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:cipherex-test-1');
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:cipherex-test-2');
    expect(elements.resultEl.hidden).toBe(true);
    expect(elements.formEl.querySelector('#sign-keygen-confirm-regenerate')).toBeTruthy();
    expect(elements.formEl.querySelector('#sign-keygen-regenerate-wrap').hidden).toBe(true);
    expect(elements.processBtn.disabled).toBe(true);
  });

  it('validates sign inputs, supports empty files, enforces size bounds, and downloads sanitized .sig', async () => {
    const { elements } = await renderSign();
    elements.formEl.querySelector('#sign-mode-sign').click();
    expect(elements.formEl.querySelector('#sign-panel-sign').hidden).toBe(false);
    expect(elements.formEl.querySelector('#sign-panel-keygen').hidden).toBe(true);
    expect(elements.processBtn.textContent).toBe('Sign file');

    const filePicker = elements.formEl.querySelector('#sign-file-picker');
    const keyPicker = elements.formEl.querySelector('#sign-key-picker');
    const signPw = elements.formEl.querySelector('#field-sign-sign-password');

    // Empty file is accepted (0 B supported).
    selectFiles(filePicker, [makeFile([], 'empty.bin')]);
    expect(
      elements.formEl.querySelector(
        '#sign-panel-sign .sign-upload-grid .sign-upload:first-child .file-list'
      ).textContent
    ).toContain('empty.bin');
    expect(elements.processBtn.disabled).toBe(true);

    // Oversized original file (> 50 MiB) is rejected before processing.
    selectFiles(filePicker, [
      { name: 'huge.bin', size: 50 * 1024 * 1024 + 1, type: 'application/octet-stream' },
    ]);
    expect(elements.formEl.textContent).toContain('Exceeds maximum file size of 50.00 MiB');
    expect(elements.processBtn.disabled).toBe(true);

    // Multiple original files are rejected.
    selectFiles(filePicker, [makeFile([1], 'a.bin'), makeFile([2], 'b.bin')]);
    expect(elements.formEl.textContent).toContain('Too many files selected');

    // Oversized encrypted private key (> 64 KiB) is rejected.
    selectFiles(filePicker, [makeFile([], 'empty.bin')]);
    selectFiles(keyPicker, [
      { name: 'huge.cipherex', size: 64 * 1024 + 1, type: 'application/octet-stream' },
    ]);
    expect(elements.formEl.textContent).toContain('Encrypted private key exceeds');
    signPw.value = 'unlock-passphrase';
    signPw.dispatchEvent(new Event('input'));
    expect(elements.processBtn.disabled).toBe(true);

    // Valid key file + password enables Sign File.
    const keyFile = makeFile(new Uint8Array(90), 'signing-key.cipherex');
    selectFiles(keyPicker, [keyFile]);
    expect(elements.processBtn.disabled).toBe(false);

    mockBoundary.opImpl = () =>
      makeImmediateHandle({
        buffer: new Uint8Array(64).fill(7).buffer,
        metadata: { fileBytes: 0, signatureBytes: 64 },
      });
    elements.processBtn.click();

    await vi.waitFor(() => {
      expect(elements.resultEl.hidden).toBe(false);
    });
    const call = mockBoundary.calls.at(-1);
    expect(call.tool.id).toBe('sign-sign');
    expect(call.params.password).toBe('unlock-passphrase');
    expect(call.params.file.name).toBe('empty.bin');
    expect(call.params.privateKeyContainer).toBe(keyFile);

    const link = elements.resultEl.querySelector('a[download="empty.bin.sig"]');
    expect(link).toBeTruthy();
    expect(blobByUrl.get(link.getAttribute('href')).size).toBe(64);
    expect(elements.resultEl.textContent).toContain('Detached signature created');
    expect(elements.resultEl.textContent).toContain('not modified or encrypted');
    expect(signPw.value).toBe('');
    expect(elements.processBtn.disabled).toBe(true);

    // A second signing operation with a dangerous filename uses a sanitized download name.
    mockBoundary.opImpl = () =>
      makeImmediateHandle({
        buffer: new Uint8Array(64).fill(8).buffer,
        metadata: { fileBytes: 0, signatureBytes: 64 },
      });
    const trickyName = '..\\..\\evil\u202E.txt';
    selectFiles(filePicker, [makeFile([], trickyName)]);
    selectFiles(keyPicker, [keyFile]);
    signPw.value = 'unlock-passphrase';
    signPw.dispatchEvent(new Event('input'));
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.querySelector('a[download$=".sig"]')).toBeTruthy();
    });
    const trickyLink = elements.resultEl.querySelector('a[download$=".sig"]');
    const downloadName = trickyLink.getAttribute('download');
    expect(downloadName.endsWith('.sig')).toBe(true);
    expect(downloadName).not.toMatch(/[\\/\u202E]/);

    // Wrong password surfaces an operational error rather than a signature verdict.
    mockBoundary.opImpl = () => ({
      operationId: 'op-reject',
      cancel: vi.fn(),
      promise: Promise.reject({
        code: 'AUTH_FAILED',
        userMessage: 'Incorrect password or the encrypted private key file has been modified.',
      }),
    });
    selectFiles(keyPicker, [keyFile]);
    signPw.value = 'wrong-password';
    signPw.dispatchEvent(new Event('input'));
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.textContent).toContain('Operation failed');
    });
    expect(elements.resultEl.textContent).toContain(
      'Incorrect password or the encrypted private key file has been modified.'
    );
    expect(elements.resultEl.dataset.verdict).toBeUndefined();
    expect(signPw.value).toBe('');
  });

  it('inspects public keys with stale-response protection and distinguishes VALID/INVALID from malformed errors', async () => {
    const { elements, announce } = await renderSign();
    elements.formEl.querySelector('#sign-mode-verify').click();
    expect(elements.formEl.querySelector('#sign-panel-verify').hidden).toBe(false);
    expect(elements.processBtn.textContent).toBe('Verify signature');

    const filePicker = elements.formEl.querySelector('#sign-verify-file-picker');
    const sigPicker = elements.formEl.querySelector('#sign-sig-picker');
    const pubPicker = elements.formEl.querySelector('#sign-pubkey-picker');
    const fingerprintEl = elements.formEl.querySelector('#sign-pubkey-fingerprint');

    selectFiles(filePicker, [makeFile([1, 2, 3], 'document.bin')]);
    selectFiles(sigPicker, [makeFile(new Uint8Array(64), 'document.bin.sig')]);

    // Oversized signature (> 1 KiB) is rejected at selection.
    selectFiles(sigPicker, [{ name: 'huge.sig', size: 1025, type: 'application/octet-stream' }]);
    expect(elements.formEl.textContent).toContain('Signature file exceeds 1 KiB');
    selectFiles(sigPicker, [makeFile(new Uint8Array(64), 'document.bin.sig')]);

    // Async public key inspection with stale-response protection.
    const firstInspect = deferred();
    const secondInspect = deferred();
    mockBoundary.inspectImpl = () => ({
      operationId: 'inspect',
      cancel: vi.fn(),
      promise: new Promise((resolve, reject) => {
        firstInspect.promise.then(resolve, reject);
      }),
    });
    const pubKey1 = makeFile(SAMPLE_PUBLIC_PEM, 'first.pem', 'text/plain');
    selectFiles(pubPicker, [pubKey1]);
    expect(fingerprintEl.dataset.state).toBe('inspecting');
    expect(elements.processBtn.disabled).toBe(true);

    mockBoundary.inspectImpl = () => ({
      operationId: 'inspect',
      cancel: vi.fn(),
      promise: new Promise((resolve, reject) => {
        secondInspect.promise.then(resolve, reject);
      }),
    });
    const pubKey2 = makeFile(SAMPLE_PUBLIC_PEM, 'second.pem', 'text/plain');
    selectFiles(pubPicker, [pubKey2]);
    expect(fingerprintEl.dataset.state).toBe('inspecting');

    // Resolving the stale first inspection must not alter the fingerprint or enable Verify.
    firstInspect.resolve({
      buffer: null,
      metadata: { fingerprint: FP1, algorithm: 'ECDSA P-256 / SHA-256' },
    });
    await Promise.resolve();
    await Promise.resolve();
    expect(fingerprintEl.textContent).toBe('Inspecting public key locally…');
    expect(fingerprintEl.dataset.state).toBe('inspecting');
    expect(elements.processBtn.disabled).toBe(true);

    secondInspect.resolve({
      buffer: null,
      metadata: { fingerprint: FP2, algorithm: 'ECDSA P-256 / SHA-256' },
    });
    await vi.waitFor(() => {
      expect(fingerprintEl.dataset.state).toBe('ready');
    });
    expect(fingerprintEl.textContent).toBe(FP2);
    expect(elements.processBtn.disabled).toBe(false);
    expect(announce).toHaveBeenCalledWith(expect.stringContaining(FP2));

    // Rejected inspection keeps Verify disabled and displays an error.
    const rejectedInspect = deferred();
    mockBoundary.inspectImpl = () => ({
      operationId: 'inspect',
      cancel: vi.fn(),
      promise: rejectedInspect.promise,
    });
    selectFiles(pubPicker, [makeFile('bad key', 'bad.pem', 'text/plain')]);
    rejectedInspect.reject({ userMessage: 'Invalid public key PEM.' });
    await vi.waitFor(() => {
      expect(elements.formEl.textContent).toContain('Invalid public key PEM.');
    });
    expect(fingerprintEl.dataset.state).toBe('empty');
    expect(elements.processBtn.disabled).toBe(true);

    // Re-select a valid key and verify VALID.
    mockBoundary.inspectImpl = () => ({
      operationId: 'inspect',
      cancel: vi.fn(),
      promise: Promise.resolve({
        buffer: null,
        metadata: { fingerprint: FP2, algorithm: 'ECDSA P-256 / SHA-256' },
      }),
    });
    selectFiles(pubPicker, [pubKey2]);
    await vi.waitFor(() => {
      expect(fingerprintEl.dataset.state).toBe('ready');
    });
    expect(fingerprintEl.textContent).toBe(FP2);
    expect(mockBoundary.calls.filter((c) => c.tool.id === 'sign-inspect-public-key')).toHaveLength(
      4
    );
    expect(elements.processBtn.disabled).toBe(false);

    mockBoundary.opImpl = () =>
      makeImmediateHandle({
        buffer: null,
        metadata: {
          valid: true,
          fingerprint: FP2,
          fileBytes: 3,
          signatureBytes: 64,
        },
      });
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.dataset.verdict).toBe('valid');
    });
    const verifyCall = mockBoundary.calls.at(-1);
    expect(verifyCall.tool.id).toBe('sign-verify');
    expect(verifyCall.params.file.name).toBe('document.bin');
    expect(verifyCall.params.signature.name).toBe('document.bin.sig');
    expect(verifyCall.params.publicKey.name).toBe('second.pem');
    expect(elements.resultEl.textContent).toContain('VALID');
    expect(elements.resultEl.textContent).toContain(FP2);
    expect(elements.resultEl.textContent).toContain(
      'This is not an X.509, CMS, PAdES, OpenPGP, or certificate signature'
    );
    const reportLink = elements.resultEl.querySelector(
      'a[download="document.bin-signature-verification-report.txt"]'
    );
    expect(reportLink).toBeTruthy();
    const reportText = await readBlobText(blobByUrl.get(reportLink.getAttribute('href')));
    expect(reportText).toContain('Result: VALID');
    expect(reportText).toContain('never contains private keys or passwords');
    expect(reportText).not.toContain('password:');

    // INVALID verdict is distinct from malformed input errors.
    mockBoundary.opImpl = () =>
      makeImmediateHandle({
        buffer: null,
        metadata: { valid: false, fingerprint: FP2, fileBytes: 3, signatureBytes: 64 },
      });
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.dataset.verdict).toBe('invalid');
    });
    expect(elements.resultEl.textContent).toContain('INVALID');
    expect(elements.resultEl.textContent).not.toContain('Operation failed');

    // Malformed signature error must not render an INVALID verdict.
    mockBoundary.opImpl = () => ({
      operationId: 'op-malformed',
      cancel: vi.fn(),
      promise: Promise.reject({
        code: 'MALFORMED_SIGNATURE',
        userMessage:
          'Signature must be exactly 64 bytes (raw IEEE P1363 ECDSA P-256). Selected file is 63 bytes.',
      }),
    });
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.textContent).toContain('Operation failed');
    });
    expect(elements.resultEl.dataset.verdict).toBeUndefined();
    expect(elements.resultEl.classList.contains('work-result-error')).toBe(true);
    expect(elements.resultEl.textContent).toContain('Signature must be exactly 64 bytes');
    expect(elements.resultEl.textContent).not.toContain('INVALID');
  });

  it('supports cancellation, clears passwords, and revokes URLs on navigation', async () => {
    const { elements, workspaceView } = await renderSign();
    const keygenPw = elements.formEl.querySelector('#field-sign-keygen-password');
    const keygenConfirm = elements.formEl.querySelector('#field-sign-keygen-confirm-password');

    // Cancellation path.
    const pending = deferred();
    const cancelFn = vi.fn(() => {
      pending.reject({ code: 'OPERATION_CANCELLED', userMessage: 'Operation cancelled by user.' });
    });
    mockBoundary.opImpl = () => ({
      operationId: 'op-pending',
      cancel: cancelFn,
      promise: pending.promise,
    });
    keygenPw.value = 'Cancellation-Passphrase-9!';
    keygenPw.dispatchEvent(new Event('input'));
    keygenConfirm.value = 'Cancellation-Passphrase-9!';
    keygenConfirm.dispatchEvent(new Event('input'));
    elements.processBtn.click();
    expect(elements.cancelBtn.hidden).toBe(false);
    expect(elements.processBtn.disabled).toBe(true);
    elements.cancelBtn.click();
    expect(cancelFn).toHaveBeenCalledTimes(1);
    await vi.waitFor(() => {
      expect(elements.resultEl.textContent).toContain('Operation cancelled by user.');
    });
    expect(elements.cancelBtn.hidden).toBe(true);
    expect(keygenPw.value).toBe('');
    expect(keygenConfirm.value).toBe('');
    expect(elements.resultEl.dataset.verdict).toBeUndefined();

    // Navigation cleanup: create a key pair, then navigate to another tool.
    keygenPw.value = 'Navigation-Passphrase-9!';
    keygenPw.dispatchEvent(new Event('input'));
    keygenConfirm.value = 'Navigation-Passphrase-9!';
    keygenConfirm.dispatchEvent(new Event('input'));
    mockBoundary.opImpl = () => makeImmediateHandle(keygenSuccessResult());
    const callsBefore = mockBoundary.calls.length;
    elements.processBtn.click();
    await vi.waitFor(() => {
      expect(elements.resultEl.hidden).toBe(false);
    });
    expect(mockBoundary.calls.length).toBe(callsBefore + 1);
    const pubLink = elements.resultEl.querySelector(
      'a[download="cipherex-signing-public-key.pem"]'
    );
    const privLink = elements.resultEl.querySelector(
      'a[download="cipherex-signing-private-key-encrypted.cipherex"]'
    );
    expect(URL.revokeObjectURL).not.toHaveBeenCalledWith(pubLink.getAttribute('href'));
    expect(URL.revokeObjectURL).not.toHaveBeenCalledWith(privLink.getAttribute('href'));

    workspaceView.renderWorkspace(getToolById('archive'));
    expect(URL.revokeObjectURL).toHaveBeenCalledWith(pubLink.getAttribute('href'));
    expect(URL.revokeObjectURL).toHaveBeenCalledWith(privLink.getAttribute('href'));
    expect(elements.resultEl.hidden).toBe(true);
    expect(keygenPw.value).toBe('');
    expect(elements.formEl.querySelector('#sign-controls')).toBeNull();
  });
});
