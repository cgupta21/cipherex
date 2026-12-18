import { describe, expect, it, vi } from 'vitest';
import { getToolById } from '../../src/core/registry.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

function createMockWorker() {
  const listeners = new Map();
  return {
    terminated: false,
    posted: [],
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    postMessage(data) {
      this.posted.push(data);
    },
    terminate() {
      this.terminated = true;
    },
    emitMessage(data) {
      for (const fn of listeners.get('message') ?? []) {
        fn({ data });
      }
    },
    emitError() {
      for (const fn of listeners.get('error') ?? []) {
        fn(new Event('error'));
      }
    },
  };
}

describe('Worker Lifecycle Boundary', () => {
  function setupSecureWorkerEnv() {
    Object.defineProperty(window, 'isSecureContext', {
      value: true,
      configurable: true,
      writable: true,
    });
  }

  it('supports cancellation via worker termination and cleans up state', async () => {
    setupSecureWorkerEnv();
    const mockWorker = createMockWorker();
    const originalWorker = globalThis.Worker;
    globalThis.Worker = vi.fn();

    try {
      const controller = createWorkerController({ createWorker: () => mockWorker });
      const tool = getToolById('encrypt');
      const file = new File(['abc'], 'test.txt', { type: 'text/plain' });

      const handle = controller.startOperation(tool, { file, password: 'pw' });
      expect(controller.hasActiveOperation()).toBe(true);

      handle.cancel();
      expect(mockWorker.terminated).toBe(true);
      expect(controller.hasActiveOperation()).toBe(false);
      await expect(handle.promise).rejects.toThrow(/cancelled/i);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('ignores stale responses from mismatched operationIds', async () => {
    setupSecureWorkerEnv();
    const mockWorker = createMockWorker();
    const originalWorker = globalThis.Worker;
    globalThis.Worker = vi.fn();

    try {
      const controller = createWorkerController({ createWorker: () => mockWorker });
      const tool = getToolById('encrypt');
      const file = new File(['abc'], 'test.txt', { type: 'text/plain' });

      const handle = controller.startOperation(tool, { file, password: 'pw' });

      // Emit stale response with wrong operationId
      mockWorker.emitMessage({
        type: 'result',
        operationId: 'stale-id',
        buffer: new ArrayBuffer(8),
      });
      expect(controller.hasActiveOperation()).toBe(true);

      // Emit matching response
      mockWorker.emitMessage({
        type: 'result',
        operationId: handle.operationId,
        buffer: new ArrayBuffer(16),
        metadata: { size: 16 },
      });

      const res = await handle.promise;
      expect(res.buffer.byteLength).toBe(16);
      expect(mockWorker.terminated).toBe(true);
      expect(controller.hasActiveOperation()).toBe(false);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('rejects invalid requests and propagates worker errors cleanly', async () => {
    setupSecureWorkerEnv();
    const mockWorker = createMockWorker();
    const originalWorker = globalThis.Worker;
    globalThis.Worker = vi.fn();

    try {
      const controller = createWorkerController({ createWorker: () => mockWorker });
      const tool = getToolById('decrypt');

      // Invalid request (empty password)
      const invalid = controller.startOperation(tool, {
        file: new File(['x'], 'x.cipherex'),
        password: '',
      });
      await expect(invalid.promise).rejects.toThrow(/password/i);

      // Worker error propagation
      const handle = controller.startOperation(tool, {
        file: new File([new Uint8Array(80)], 'x.cipherex'),
        password: 'wrong',
      });
      mockWorker.emitMessage({
        type: 'error',
        operationId: handle.operationId,
        code: 'AUTH_FAILED',
        message: 'Incorrect password or the encrypted file has been modified.',
      });

      await expect(handle.promise).rejects.toThrow(
        'Incorrect password or the encrypted file has been modified.'
      );
      expect(mockWorker.terminated).toBe(true);
      expect(controller.hasActiveOperation()).toBe(false);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });

  it('routes and validates all four Phase 09 signing operations through the worker boundary', async () => {
    setupSecureWorkerEnv();
    let currentWorker = null;
    const originalWorker = globalThis.Worker;
    globalThis.Worker = vi.fn();
    const signTool = getToolById('sign');
    const file = new File(['abc'], 'document.bin', { type: 'application/octet-stream' });
    const keyContainer = new File([new Uint8Array(90)], 'key.cipherex', {
      type: 'application/octet-stream',
    });
    const signature = new File([new Uint8Array(64)], 'document.sig', {
      type: 'application/octet-stream',
    });
    const publicKey = new File(['-----BEGIN PUBLIC KEY-----'], 'public.pem', {
      type: 'text/plain',
    });

    try {
      const controller = createWorkerController({
        createWorker: () => {
          currentWorker = createMockWorker();
          return currentWorker;
        },
      });

      // sign-keygen: password only, no file required.
      const keygen = controller.startOperation(
        { ...signTool, id: 'sign-keygen' },
        { password: 'encryption-passphrase' }
      );
      expect(currentWorker.posted.at(-1)).toMatchObject({
        type: 'sign-keygen',
        operationId: keygen.operationId,
        password: 'encryption-passphrase',
      });
      currentWorker.emitMessage({
        type: 'result',
        operationId: keygen.operationId,
        buffer: new ArrayBuffer(8),
        metadata: { fingerprint: 'a'.repeat(64) },
      });
      await expect(keygen.promise).resolves.toMatchObject({
        metadata: { fingerprint: 'a'.repeat(64) },
      });
      expect(currentWorker.terminated).toBe(true);

      // sign-inspect-public-key: publicKey only.
      const inspect = controller.startOperation(
        { ...signTool, id: 'sign-inspect-public-key' },
        { publicKey }
      );
      expect(currentWorker.posted.at(-1)).toMatchObject({
        type: 'sign-inspect-public-key',
        operationId: inspect.operationId,
        publicKey,
      });
      currentWorker.emitMessage({
        type: 'result',
        operationId: inspect.operationId,
        buffer: null,
        metadata: { fingerprint: 'b'.repeat(64) },
      });
      await expect(inspect.promise).resolves.toMatchObject({
        metadata: { fingerprint: 'b'.repeat(64) },
      });

      // sign-sign: file + privateKeyContainer + non-empty password.
      const sign = controller.startOperation(
        { ...signTool, id: 'sign-sign' },
        { file, privateKeyContainer: keyContainer, password: 'unlock-passphrase' }
      );
      expect(currentWorker.posted.at(-1)).toMatchObject({
        type: 'sign-sign',
        operationId: sign.operationId,
        file,
        privateKeyContainer: keyContainer,
        password: 'unlock-passphrase',
      });
      currentWorker.emitMessage({
        type: 'result',
        operationId: sign.operationId,
        buffer: new ArrayBuffer(64),
        metadata: { signatureBytes: 64 },
      });
      await expect(sign.promise).resolves.toMatchObject({ metadata: { signatureBytes: 64 } });

      // sign-verify: file + signature + publicKey blobs, empty password allowed.
      const verify = controller.startOperation(
        { ...signTool, id: 'sign-verify' },
        { file, signature, publicKey }
      );
      expect(currentWorker.posted.at(-1)).toMatchObject({
        type: 'sign-verify',
        operationId: verify.operationId,
        file,
        signature,
        publicKey,
      });
      currentWorker.emitMessage({
        type: 'result',
        operationId: verify.operationId,
        buffer: null,
        metadata: { valid: true, fingerprint: 'c'.repeat(64) },
      });
      await expect(verify.promise).resolves.toMatchObject({
        metadata: { valid: true, fingerprint: 'c'.repeat(64) },
      });

      // Missing required signing inputs are rejected before worker creation.
      const invalidCases = [
        [{ ...signTool, id: 'sign-keygen' }, { password: '' }],
        [{ ...signTool, id: 'sign-inspect-public-key' }, {}],
        [{ ...signTool, id: 'sign-inspect-public-key' }, { publicKey: 'not-a-blob' }],
        [
          { ...signTool, id: 'sign-sign' },
          { file, password: 'pw' },
        ],
        [
          { ...signTool, id: 'sign-sign' },
          { file, privateKeyContainer: keyContainer },
        ],
        [
          { ...signTool, id: 'sign-sign' },
          { privateKeyContainer: keyContainer, password: 'pw' },
        ],
        [
          { ...signTool, id: 'sign-verify' },
          { file, signature },
        ],
        [
          { ...signTool, id: 'sign-verify' },
          { file, publicKey },
        ],
        [
          { ...signTool, id: 'sign-verify' },
          { signature, publicKey },
        ],
      ];
      for (const [toolVariant, params] of invalidCases) {
        const previousWorker = currentWorker;
        const result = controller.startOperation(toolVariant, params);
        expect(result.operationId).toBe('');
        await expect(result.promise).rejects.toMatchObject({ code: 'INVALID_REQUEST' });
        expect(currentWorker).toBe(previousWorker);
      }

      // Cancellation rejects with OPERATION_CANCELLED and terminates the worker.
      const pending = controller.startOperation(
        { ...signTool, id: 'sign-verify' },
        { file, signature, publicKey }
      );
      const pendingWorker = currentWorker;
      pending.cancel();
      await expect(pending.promise).rejects.toMatchObject({ code: 'OPERATION_CANCELLED' });
      expect(pendingWorker.terminated).toBe(true);
      expect(controller.hasActiveOperation()).toBe(false);

      // Stale signing responses are ignored.
      const staleHandle = controller.startOperation(
        { ...signTool, id: 'sign-sign' },
        { file, privateKeyContainer: keyContainer, password: 'pw' }
      );
      const staleWorker = currentWorker;
      staleWorker.emitMessage({
        type: 'result',
        operationId: 'stale-signing-op',
        buffer: new ArrayBuffer(64),
        metadata: { signatureBytes: 64 },
      });
      expect(controller.hasActiveOperation()).toBe(true);
      staleWorker.emitMessage({
        type: 'result',
        operationId: staleHandle.operationId,
        buffer: new ArrayBuffer(64),
        metadata: { signatureBytes: 64 },
      });
      await expect(staleHandle.promise).resolves.toMatchObject({
        metadata: { signatureBytes: 64 },
      });
      expect(staleWorker.terminated).toBe(true);
    } finally {
      globalThis.Worker = originalWorker;
    }
  });
});
