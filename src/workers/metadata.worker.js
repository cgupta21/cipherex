import { clearBuffer } from '../crypto/cipherex-v1.js';
import {
  MAX_METADATA_FILE_BYTES,
  detectFileFormat,
  inspectImageMetadata,
  removeImageMetadata,
} from '../metadata/image-metadata.js';

/**
 * Dedicated Web Worker for local metadata inspection and lossless removal
 * across JPEG, PNG, WebP, and PDF (lazy-loading QPDF WASM only for PDFs).
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed metadata worker request.',
    });
    return;
  }

  const { type, operationId, file } = payload;

  if ((type !== 'metadata-inspect' && type !== 'metadata-remove') || !(file instanceof Blob)) {
    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Invalid metadata operation or missing file.',
    });
    return;
  }

  let inputBytes = null;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  try {
    postStage('reading');
    if (file.size === 0) {
      throw Object.assign(new Error('Empty (0 B) files cannot be processed.'), {
        code: 'EMPTY_FILE',
        userMessage: 'Empty (0 B) files cannot be processed.',
      });
    }
    if (file.size > MAX_METADATA_FILE_BYTES) {
      throw Object.assign(new Error('File exceeds the 25 MiB limit.'), {
        code: 'FILE_TOO_LARGE',
        userMessage: 'File exceeds the 25 MiB limit.',
      });
    }

    const inputBuffer = await file.arrayBuffer();
    inputBytes = new Uint8Array(inputBuffer);
    const format = detectFileFormat(inputBytes);

    if (format === 'unknown') {
      throw Object.assign(
        new Error('Unsupported file signature. Supported formats: JPEG, PNG, WebP, and PDF.'),
        {
          code: 'UNSUPPORTED_FORMAT',
          userMessage: 'Unsupported file signature. Supported formats: JPEG, PNG, WebP, and PDF.',
        }
      );
    }

    if (type === 'metadata-inspect') {
      postStage('inspecting');
      if (format === 'pdf') {
        postStage('loading-engine');
        const { inspectPdfMetadata } = await import('../metadata/pdf-metadata.js');
        const info = await inspectPdfMetadata(inputBytes);
        self.postMessage({
          type: 'result',
          operationId,
          buffer: null,
          metadata: {
            format: info.format,
            pageCount: info.pageCount,
            orientationValue: 1,
            orientationRetained: false,
            detected: info.detected,
            retained: info.retained,
            unsupported: info.unsupported,
            uninspected: info.uninspected,
          },
        });
        return;
      }

      const info = inspectImageMetadata(inputBytes);
      self.postMessage({
        type: 'result',
        operationId,
        buffer: null,
        metadata: {
          format: info.format,
          width: info.width,
          height: info.height,
          orientationValue: info.orientationValue,
          orientationRetained: info.orientationRetained,
          detected: info.detected,
          retained: info.retained,
          unsupported: info.unsupported,
          uninspected: info.uninspected,
        },
      });
      return;
    }

    // metadata-remove
    postStage('cleaning');
    if (format === 'pdf') {
      postStage('loading-engine');
      const { removePdfMetadata } = await import('../metadata/pdf-metadata.js');
      const res = await removePdfMetadata(inputBytes);
      postStage('packaging');
      const outBuffer = res.outputBytes.buffer;
      self.postMessage(
        {
          type: 'result',
          operationId,
          buffer: outBuffer,
          metadata: {
            format: res.format,
            pageCount: res.pageCount,
            beforeDetectedCount: res.beforeDetectedCount,
            afterDetectedCount: res.afterDetectedCount,
            detected: res.detected,
            removed: res.removed,
            retained: res.retained,
            unsupported: res.unsupported,
            uninspected: res.uninspected,
            size: res.outputBytes.byteLength,
          },
        },
        [outBuffer]
      );
      return;
    }

    const res = removeImageMetadata(inputBytes);
    postStage('packaging');
    const outBuffer = res.outputBytes.buffer;
    self.postMessage(
      {
        type: 'result',
        operationId,
        buffer: outBuffer,
        metadata: {
          format: res.format,
          width: res.width,
          height: res.height,
          orientationValue: res.orientationValue,
          orientationRetained: res.orientationRetained,
          beforeDetectedCount: res.detected.length,
          afterDetectedCount: 0,
          detected: res.detected,
          removed: res.removed,
          retained: res.retained,
          unsupported: res.unsupported,
          uninspected: res.uninspected,
          size: res.outputBytes.byteLength,
        },
      },
      [outBuffer]
    );
  } catch (error) {
    const code = error && typeof error.code === 'string' ? error.code : 'METADATA_ERROR';
    const message =
      error && typeof error.userMessage === 'string'
        ? error.userMessage
        : 'Metadata processing failed.';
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
