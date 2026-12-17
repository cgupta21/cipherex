import { clearBuffer } from '../crypto/cipherex-v1.js';
import { MAX_PDF_BYTES, protectPdf, unlockPdf } from '../pdf/qpdf-engine.js';

/**
 * Dedicated Web Worker for QPDF WebAssembly PDF Protection and PDF Unlocking.
 * Lazy-loaded only when a PDF tool is executed.
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed PDF worker request.',
    });
    return;
  }

  const { type, operationId, file, password, ownerPassword, permissions } = payload;

  if ((type !== 'pdf-protect' && type !== 'pdf-unlock') || !(file instanceof Blob)) {
    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Invalid PDF operation type or missing file.',
    });
    return;
  }

  let inputBytes = null;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  try {
    postStage('reading');
    if (file.size > MAX_PDF_BYTES) {
      throw Object.assign(new Error('PDF exceeds the 25 MiB Phase 03 limit.'), {
        code: 'PDF_TOO_LARGE',
        userMessage: 'PDF exceeds the 25 MiB Phase 03 limit.',
      });
    }

    const inputBuffer = await file.arrayBuffer();
    inputBytes = new Uint8Array(inputBuffer);

    postStage('loading-engine');

    if (type === 'pdf-protect') {
      const { outputBytes, pageCount } = await protectPdf(
        inputBytes,
        {
          userPassword: password,
          ownerPassword,
          permissions,
        },
        postStage
      );
      postStage('packaging');
      const outBuffer = outputBytes.buffer;
      self.postMessage(
        {
          type: 'result',
          operationId,
          buffer: outBuffer,
          metadata: { pageCount, size: outputBytes.byteLength },
        },
        [outBuffer]
      );
      return;
    }

    const { outputBytes, pageCount, restrictionType } = await unlockPdf(
      inputBytes,
      { password },
      postStage
    );
    postStage('packaging');
    const outBuffer = outputBytes.buffer;
    self.postMessage(
      {
        type: 'result',
        operationId,
        buffer: outBuffer,
        metadata: { pageCount, restrictionType, size: outputBytes.byteLength },
      },
      [outBuffer]
    );
  } catch (error) {
    const code = error && typeof error.code === 'string' ? error.code : 'PDF_WORKER_ERROR';
    const message =
      error && typeof error.userMessage === 'string' ? error.userMessage : 'PDF processing failed.';
    self.postMessage({
      type: 'error',
      operationId,
      code,
      message,
    });
  } finally {
    clearBuffer(inputBytes);
  }
});
