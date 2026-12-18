// @vitest-environment node
import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { extractValidatedZip } from '../../src/archive/zip-engine.js';
import {
  MAX_BATCH_FILES,
  MAX_BATCH_INPUT_BYTES,
  buildBatchOutputsZip,
  deduplicateFilename,
  validateBatchFiles,
} from '../../src/batch/batch-engine.js';
import {
  decryptFileV1,
  encryptFileV1,
  parseAndValidateContainerV1,
} from '../../src/crypto/cipherex-v1.js';
import { computeDigestHex } from '../../src/hash/hash-engine.js';

describe('Phase 07 Batch Processing Engine', () => {
  it('enforces 20-file, 100 MiB aggregate, and per-operation limits', () => {
    const twenty = Array.from({ length: MAX_BATCH_FILES }, (_, i) => ({
      name: `file-${i}.bin`,
      size: 1024,
      type: 'application/octet-stream',
    }));
    const first = validateBatchFiles([], twenty, 'encrypt');
    expect(first.accepted).toHaveLength(20);
    expect(first.errors).toHaveLength(0);

    // 21st file rejected
    const extra = validateBatchFiles(first.accepted, [{ name: 'extra.bin', size: 10 }], 'encrypt');
    expect(extra.accepted).toHaveLength(0);
    expect(extra.errors[0]).toMatch(/maximum of 20/i);

    // 100 MiB aggregate limit
    const two50M = [
      { name: 'a.bin', size: 50 * 1024 * 1024 },
      { name: 'b.bin', size: 50 * 1024 * 1024 },
      { name: 'c.bin', size: 1 },
    ];
    const agg = validateBatchFiles([], two50M, 'encrypt');
    expect(agg.accepted).toHaveLength(2);
    expect(agg.accepted[0].size + agg.accepted[1].size).toBe(MAX_BATCH_INPUT_BYTES);
    expect(agg.errors[0]).toMatch(/100 MiB/i);

    // Decrypt requires .cipherex extension
    const dec = validateBatchFiles([], [{ name: 'plain.txt', size: 100 }], 'decrypt');
    expect(dec.accepted).toHaveLength(0);
    expect(dec.errors[0]).toMatch(/\.cipherex/i);
  });

  it('deduplicates output filenames deterministically without overwriting', () => {
    const used = new Set();
    expect(deduplicateFilename('report.txt', used)).toBe('report.txt');
    expect(deduplicateFilename('Report.txt', used)).toBe('Report (1).txt');
    expect(deduplicateFilename('report.txt', used)).toBe('report (2).txt');
    expect(deduplicateFilename('archive', used)).toBe('archive');
    expect(deduplicateFilename('archive', used)).toBe('archive (1)');
  });

  it('encrypts multiple files with unique salts/IVs, decrypts them, and packages batch ZIP outputs', async () => {
    const payload = new TextEncoder().encode('IDENTICAL-BATCH-INPUT');
    const c1 = await encryptFileV1(payload, 'batch-pw', { name: 'doc1.txt', type: 'text/plain' });
    const c2 = await encryptFileV1(payload, 'batch-pw', { name: 'doc2.txt', type: 'text/plain' });

    const h1 = parseAndValidateContainerV1(c1);
    const h2 = parseAndValidateContainerV1(c2);
    expect(h1.salt).not.toEqual(h2.salt);
    expect(h1.iv).not.toEqual(h2.iv);
    expect(c1).not.toEqual(c2);

    const d1 = await decryptFileV1(c1, 'batch-pw');
    const d2 = await decryptFileV1(c2, 'batch-pw');

    const { zipBytes } = buildBatchOutputsZip([
      { outputName: d1.metadata.name, outputBuffer: d1.fileBytes.buffer },
      { outputName: d2.metadata.name, outputBuffer: d2.fileBytes.buffer },
    ]);
    const extracted = extractValidatedZip(zipBytes);
    expect(extracted.map((e) => e.name)).toEqual(['doc1.txt', 'doc2.txt']);
    expect(extracted[0].bytes).toEqual(payload);
    expect(extracted[1].bytes).toEqual(payload);

    // Verify independent hash match
    const hash = await computeDigestHex(payload, 'SHA-256');
    expect(hash).toBe(createHash('sha256').update(payload).digest('hex'));
  });

  it('enforces 80 MiB retained output cap, stops pending items on cancel, and retries failed without duplicating completed items', async () => {
    const { JSDOM } = await import('jsdom');
    const dom = new JSDOM(
      '<!doctype html><html><body><div id="res"></div><button id="cancel" hidden></button></body></html>',
      { url: 'https://localhost/' }
    );
    const prevDoc = globalThis.document;
    const prevWin = globalThis.window;
    globalThis.document = dom.window.document;
    globalThis.window = dom.window;

    try {
      const { createBatchWorkspaceControls } = await import('../../src/ui/batch-workspace.js');
      const executedNames = [];
      let callCount = 0;
      const controls = createBatchWorkspaceControls({
        createPasswordField: (field) => {
          const wrap = document.createElement('div');
          const input = document.createElement('input');
          input.id = `field-${field.id}`;
          input.value = 'batch-pw-123';
          wrap.appendChild(input);
          return { wrap, input };
        },
        executeOp: (_tool, opts) => {
          callCount += 1;
          const idx = callCount;
          executedNames.push(opts.file.name);
          if (idx === 2) {
            return {
              cancel: () => {},
              promise: Promise.reject(
                Object.assign(new Error('fail'), { userMessage: 'Simulated failure' })
              ),
            };
          }
          // Return 45 MiB output per completed item so 2nd success (90 MiB > 80 MiB) triggers retained-output limit cleanly
          const out = new ArrayBuffer(45 * 1024 * 1024);
          return {
            cancel: () => {},
            promise: Promise.resolve({ buffer: out, metadata: {} }),
          };
        },
        onValidationChange: () => {},
        clearResult: () => {},
        announce: () => {},
      });

      const dtFiles = [
        new dom.window.File([new Uint8Array(100)], 'one.bin'),
        new dom.window.File([new Uint8Array(100)], 'two.bin'),
        new dom.window.File([new Uint8Array(100)], 'three.bin'),
      ];
      const input = controls.dropZone.querySelector('input');
      Object.defineProperty(input, 'files', { value: dtFiles, configurable: true });
      input.dispatchEvent(new dom.window.Event('change'));

      const resultEl = document.getElementById('res');
      const cancelBtn = document.getElementById('cancel');
      await controls.runQueue({
        onlyRetry: false,
        resultEl,
        cancelBtn,
        onDone: () => {},
        isStillActive: () => true,
      });

      // one.bin succeeded (45 MiB), two.bin failed (simulated), three.bin failed (45+45=90 MiB > 80 MiB limit)
      expect(executedNames).toEqual(['one.bin', 'two.bin', 'three.bin']);
      expect(resultEl.textContent).toContain('1 succeeded, 2 failed');

      // Retry failed must NOT re-run one.bin
      executedNames.length = 0;
      await controls.runQueue({
        onlyRetry: true,
        resultEl,
        cancelBtn,
        onDone: () => {},
        isStillActive: () => true,
      });
      expect(executedNames).toEqual(['two.bin', 'three.bin']);
      expect(dom.window.localStorage.length).toBe(0);
      expect(dom.window.sessionStorage.length).toBe(0);
      controls.dispose();

      // Verify #batch-download-zip is rendered with exact ID for eligible outputs
      const smallControls = createBatchWorkspaceControls({
        createPasswordField: () => {
          const wrap = document.createElement('div');
          const input = document.createElement('input');
          input.value = 'pw';
          wrap.appendChild(input);
          return { wrap, input };
        },
        executeOp: () => ({
          cancel: () => {},
          promise: Promise.resolve({ buffer: new Uint8Array([1, 2, 3]).buffer, metadata: {} }),
        }),
        onValidationChange: () => {},
        clearResult: () => {},
        announce: () => {},
      });
      const smInput = smallControls.dropZone.querySelector('input');
      Object.defineProperty(smInput, 'files', {
        value: [new dom.window.File([new Uint8Array([1, 2, 3])], 'sm.bin')],
        configurable: true,
      });
      smInput.dispatchEvent(new dom.window.Event('change'));
      await smallControls.runQueue({
        onlyRetry: false,
        resultEl,
        cancelBtn,
        onDone: () => {},
        isStillActive: () => true,
      });
      expect(resultEl.querySelector('#batch-download-zip')).not.toBeNull();
      smallControls.dispose();
    } finally {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    }
  });

  it('cancels active batch item, prevents pending items from starting, and allows subsequent batch runs', async () => {
    const { JSDOM } = await import('jsdom');
    const dom = new JSDOM(
      '<!doctype html><html><body><div id="res"></div><button id="cancel-op" hidden></button></body></html>',
      { url: 'https://localhost/' }
    );
    const prevDoc = globalThis.document;
    const prevWin = globalThis.window;
    globalThis.document = dom.window.document;
    globalThis.window = dom.window;

    try {
      const { createBatchWorkspaceControls } = await import('../../src/ui/batch-workspace.js');
      const startedNames = [];
      let terminatedCount = 0;
      let shouldRejectOnCancel = true;

      const controls = createBatchWorkspaceControls({
        createPasswordField: (field) => {
          const wrap = document.createElement('div');
          const input = document.createElement('input');
          input.id = `field-${field.id}`;
          input.value = 'cancel-pw-123';
          wrap.appendChild(input);
          return { wrap, input };
        },
        executeOp: (_tool, opts) => {
          startedNames.push(opts.file.name);
          if (shouldRejectOnCancel) {
            let rejectFn;
            const promise = new Promise((_, reject) => {
              rejectFn = reject;
            });
            return {
              cancel: () => {
                terminatedCount += 1;
                rejectFn(
                  Object.assign(new Error('Cancelled'), {
                    code: 'OPERATION_CANCELLED',
                    userMessage: 'Operation cancelled by user.',
                  })
                );
              },
              promise,
            };
          }
          return {
            cancel: () => {},
            promise: Promise.resolve({
              buffer: new Uint8Array([1, 2, 3, 4]).buffer,
              metadata: {},
            }),
          };
        },
        onValidationChange: () => {},
        clearResult: () => {},
        announce: () => {},
      });

      const dtFiles = [
        new dom.window.File([new Uint8Array(64)], 'item1.bin'),
        new dom.window.File([new Uint8Array(64)], 'item2.bin'),
        new dom.window.File([new Uint8Array(64)], 'item3.bin'),
      ];
      const input = controls.dropZone.querySelector('input');
      Object.defineProperty(input, 'files', { value: dtFiles, configurable: true });
      input.dispatchEvent(new dom.window.Event('change'));

      const resultEl = document.getElementById('res');
      const cancelBtn = document.getElementById('cancel-op');
      const runPromise = controls.runQueue({
        onlyRetry: false,
        resultEl,
        cancelBtn,
        onDone: () => {},
        isStillActive: () => true,
      });

      // Cancel button is visible during active processing
      expect(cancelBtn.hidden).toBe(false);
      controls.cancelBatch();
      await runPromise;

      expect(terminatedCount).toBe(1);
      expect(startedNames).toEqual(['item1.bin']); // item2 and item3 never started
      expect(cancelBtn.hidden).toBe(true);
      expect(resultEl.textContent).toContain('3 cancelled');

      // Subsequent batch operation works cleanly after cancellation
      shouldRejectOnCancel = false;
      startedNames.length = 0;
      const pwInput = controls.settingsBox.querySelector('input[type="password"], input');
      if (pwInput) pwInput.value = 'next-pw-123';
      controls.settingsBox.querySelectorAll('input').forEach((inp) => {
        inp.value = 'next-pw-123';
      });
      await controls.runQueue({
        onlyRetry: true,
        resultEl,
        cancelBtn,
        onDone: () => {},
        isStillActive: () => true,
      });
      expect(startedNames).toEqual(['item1.bin', 'item2.bin', 'item3.bin']);
      expect(resultEl.textContent).toContain('Batch complete (3/3 succeeded)');
      controls.dispose();
    } finally {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
    }
  });
});
