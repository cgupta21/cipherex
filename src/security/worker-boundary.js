import { createAppError } from '../core/errors.js';
import { checkCryptoContext } from './guards.js';

/**
 * Integration boundary for Web Workers and cryptographic/PDF/signing engines.
 * - 'encrypt', 'decrypt' -> crypto.worker.js
 * - 'pdf-protect', 'pdf-unlock' -> pdf.worker.js (lazy-loaded QPDF WASM)
 * - 'metadata-inspect', 'metadata-remove' -> metadata.worker.js
 * - 'hash', 'integrity' -> hash.worker.js
 * - 'archive-create', 'archive-open' -> archive.worker.js
 * - 'sign-keygen', 'sign-inspect-public-key', 'sign-sign', 'sign-verify' -> sign.worker.js
 */

export const ENGINE_STATUS = Object.freeze({
  UNAVAILABLE: 'unavailable',
  READY: 'ready',
});

const SUPPORTED_WORKER_OPS = new Set([
  'encrypt',
  'decrypt',
  'pdf-protect',
  'pdf-unlock',
  'metadata-inspect',
  'metadata-remove',
  'hash',
  'integrity',
  'archive-create',
  'archive-open',
  'sign-keygen',
  'sign-inspect-public-key',
  'sign-sign',
  'sign-verify',
]);
const DEFAULT_TIMEOUT_MS = 90_000;

function defaultWorkerFactory(toolId) {
  if (toolId === 'pdf-protect' || toolId === 'pdf-unlock') {
    return new Worker(new URL('../workers/pdf.worker.js', import.meta.url), {
      type: 'module',
    });
  }
  if (toolId === 'metadata-inspect' || toolId === 'metadata-remove') {
    return new Worker(new URL('../workers/metadata.worker.js', import.meta.url), {
      type: 'module',
    });
  }
  if (toolId === 'hash' || toolId === 'integrity') {
    return new Worker(new URL('../workers/hash.worker.js', import.meta.url), {
      type: 'module',
    });
  }
  if (toolId === 'archive-create' || toolId === 'archive-open') {
    return new Worker(new URL('../workers/archive.worker.js', import.meta.url), {
      type: 'module',
    });
  }
  if (
    toolId === 'sign-keygen' ||
    toolId === 'sign-inspect-public-key' ||
    toolId === 'sign-sign' ||
    toolId === 'sign-verify'
  ) {
    return new Worker(new URL('../workers/sign.worker.js', import.meta.url), {
      type: 'module',
    });
  }
  return new Worker(new URL('../workers/crypto.worker.js', import.meta.url), {
    type: 'module',
  });
}

function generateOperationId() {
  if (globalThis.crypto && typeof globalThis.crypto.randomUUID === 'function') {
    return globalThis.crypto.randomUUID();
  }
  return `op-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * Inspect whether a tool's engine can run in this environment.
 * @param {object|null} tool
 * @returns {{ available: boolean, reason: string, cryptoContext: object }}
 */
export function getEngineCapability(tool) {
  const cryptoContext = checkCryptoContext();

  if (!tool || tool.engineStatus !== ENGINE_STATUS.READY || !tool.workerReady) {
    return {
      available: false,
      reason: 'Security engine is not implemented for this tool yet.',
      cryptoContext,
    };
  }

  if (!cryptoContext.supported) {
    return {
      available: false,
      reason: 'A secure browser context (HTTPS or localhost) with Web Crypto is required.',
      cryptoContext,
    };
  }

  if (typeof Worker === 'undefined' && tool.id !== 'password' && tool.id !== 'redact') {
    return {
      available: false,
      reason: 'Web Workers are unavailable in this browser environment.',
      cryptoContext,
    };
  }

  return {
    available: true,
    reason: 'Ready',
    cryptoContext,
  };
}

/**
 * Create a worker operation controller (supports dependency injection for unit testing).
 * @param {object} [options]
 * @param {(toolId: string) => Worker} [options.createWorker]
 */
export function createWorkerController({ createWorker = defaultWorkerFactory } = {}) {
  let activeWorker = null;
  let activeOperationId = null;
  let activeReject = null;
  let activeTimeoutId = null;

  function cleanupWorker() {
    if (activeTimeoutId !== null) {
      clearTimeout(activeTimeoutId);
      activeTimeoutId = null;
    }
    if (activeWorker) {
      try {
        activeWorker.terminate();
      } catch {
        // Ignore termination errors.
      }
      activeWorker = null;
    }
    activeOperationId = null;
    activeReject = null;
  }

  function cancelCurrentOperation() {
    const rejectFn = activeReject;
    cleanupWorker();
    if (rejectFn) {
      rejectFn(createAppError('OPERATION_CANCELLED', 'Operation cancelled by user.'));
    }
  }

  /**
   * Execute an operation in a dedicated Web Worker.
   * @param {object} tool
   * @param {object} params
   * @returns {{ operationId: string, cancel: () => void, promise: Promise<{ buffer: ArrayBuffer, metadata: object }> }}
   */
  function startOperation(
    tool,
    {
      file,
      password = '',
      ownerPassword = '',
      permissions = null,
      mode = null,
      text = '',
      algorithms = null,
      algorithm = null,
      expectedChecksum = '',
      comparisonFile = null,
      files = null,
      publicKey = null,
      privateKeyContainer = null,
      signature = null,
      timeoutMs = DEFAULT_TIMEOUT_MS,
      onStage,
    } = {}
  ) {
    const capability = getEngineCapability(tool);
    if (!capability.available) {
      return {
        operationId: '',
        cancel: () => {},
        promise: Promise.reject(createAppError('ENGINE_UNAVAILABLE', capability.reason)),
      };
    }

    if (!SUPPORTED_WORKER_OPS.has(tool.id)) {
      return {
        operationId: '',
        cancel: () => {},
        promise: Promise.reject(
          createAppError('UNSUPPORTED_OPERATION', 'Unsupported worker operation.')
        ),
      };
    }

    const isSignKeygen = tool.id === 'sign-keygen';
    const isSignInspectPublicKey = tool.id === 'sign-inspect-public-key';
    const isSignSign = tool.id === 'sign-sign';
    const isSignVerify = tool.id === 'sign-verify';
    const requiresFile =
      !(tool.id === 'hash' && mode === 'text') &&
      tool.id !== 'archive-create' &&
      !isSignKeygen &&
      !isSignInspectPublicKey;
    const requiresFilesArray = tool.id === 'archive-create';
    const requiresNonEmptyPassword =
      tool.id === 'encrypt' ||
      tool.id === 'decrypt' ||
      tool.id === 'pdf-protect' ||
      tool.id === 'archive-create' ||
      tool.id === 'archive-open' ||
      isSignKeygen ||
      isSignSign;
    const hasRequiredSigningInputs =
      (!isSignInspectPublicKey || publicKey instanceof Blob) &&
      (!isSignSign || privateKeyContainer instanceof Blob) &&
      (!isSignVerify || (signature instanceof Blob && publicKey instanceof Blob));
    if (
      (requiresFile && !(file instanceof Blob)) ||
      (requiresFilesArray && (!Array.isArray(files) || files.length === 0)) ||
      typeof password !== 'string' ||
      (requiresNonEmptyPassword && password.length === 0) ||
      !hasRequiredSigningInputs
    ) {
      return {
        operationId: '',
        cancel: () => {},
        promise: Promise.reject(
          createAppError(
            'INVALID_REQUEST',
            'A valid file and required password or input must be provided.'
          )
        ),
      };
    }

    if (activeWorker) {
      cancelCurrentOperation();
    }

    const operationId = generateOperationId();
    const worker = createWorker(tool.id);
    activeWorker = worker;
    activeOperationId = operationId;

    const promise = new Promise((resolve, reject) => {
      activeReject = reject;

      if (Number.isFinite(timeoutMs) && timeoutMs > 0) {
        activeTimeoutId = setTimeout(() => {
          if (activeOperationId === operationId && activeWorker === worker) {
            cleanupWorker();
            reject(
              createAppError(
                'OPERATION_TIMEOUT',
                'Processing exceeded the time limit and was stopped.'
              )
            );
          }
        }, timeoutMs);
      }

      const handleMessage = (event) => {
        const data = event?.data;
        if (!data || data.operationId !== activeOperationId || activeWorker !== worker) {
          return;
        }

        if (data.type === 'stage') {
          onStage?.(data.stage);
          return;
        }

        if (data.type === 'result') {
          cleanupWorker();
          resolve({
            buffer: data.buffer,
            metadata: data.metadata ?? {},
          });
          return;
        }

        if (data.type === 'error') {
          cleanupWorker();
          reject(
            createAppError(
              data.code || 'WORKER_ERROR',
              data.message || 'Security operation failed.'
            )
          );
        }
      };

      const handleError = () => {
        if (activeWorker !== worker) {
          return;
        }
        cleanupWorker();
        reject(createAppError('WORKER_FAILURE', 'The security worker encountered an error.'));
      };

      worker.addEventListener('message', handleMessage);
      worker.addEventListener('error', handleError);

      try {
        worker.postMessage({
          type: tool.id,
          operationId,
          file,
          password,
          ownerPassword,
          permissions,
          mode,
          text,
          algorithms,
          algorithm,
          expectedChecksum,
          comparisonFile,
          files,
          publicKey,
          privateKeyContainer,
          signature,
        });
      } catch {
        cleanupWorker();
        reject(createAppError('WORKER_FAILURE', 'Failed to dispatch file to security worker.'));
      }
    });

    return {
      operationId,
      cancel: () => {
        if (activeOperationId === operationId) {
          cancelCurrentOperation();
        }
      },
      promise,
    };
  }

  return {
    startOperation,
    cancelCurrentOperation,
    hasActiveOperation: () => Boolean(activeWorker),
  };
}

const sharedController = createWorkerController();

export function executeSecurityOperation(tool, params) {
  return sharedController.startOperation(tool, params);
}

export function cancelActiveOperation() {
  sharedController.cancelCurrentOperation();
}
