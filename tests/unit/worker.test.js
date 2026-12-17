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
});
