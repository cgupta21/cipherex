import {
  clearBuffer,
  decryptFileV1,
  encryptFileV1,
  MAX_CONTAINER_BYTES,
  MAX_PLAINTEXT_BYTES,
} from '../crypto/cipherex-v1.js';

/**
 * Dedicated Web Worker for local file reading, PBKDF2 key derivation,
 * and AES-256-GCM encryption/decryption.
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed worker request.',
    });
    return;
  }

  const { type, operationId, file, password } = payload;

  if ((type !== 'encrypt' && type !== 'decrypt') || !(file instanceof Blob)) {
    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Invalid operation type or missing file.',
    });
    return;
  }

  if (typeof password !== 'string' || password.length === 0) {
    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_PASSWORD',
      message: 'A non-empty password is required.',
    });
    return;
  }

  let inputBytes = null;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  try {
    postStage('reading');

    if (type === 'encrypt' && file.size > MAX_PLAINTEXT_BYTES) {
      throw Object.assign(new Error('File exceeds the 50 MiB Phase 02 limit.'), {
        code: 'FILE_TOO_LARGE',
        userMessage: 'File exceeds the 50 MiB Phase 02 limit.',
      });
    }
    if (type === 'decrypt' && file.size > MAX_CONTAINER_BYTES) {
      throw Object.assign(new Error('Encrypted file exceeds maximum supported container size.'), {
        code: 'CONTAINER_TOO_LARGE',
        userMessage: 'Encrypted file exceeds maximum supported container size.',
      });
    }

    const inputBuffer = await file.arrayBuffer();
    inputBytes = new Uint8Array(inputBuffer);

    if (type === 'encrypt') {
      const metadata = {
        name: typeof file.name === 'string' ? file.name : 'file',
        type: typeof file.type === 'string' && file.type ? file.type : 'application/octet-stream',
        lastModified: typeof file.lastModified === 'number' ? file.lastModified : 0,
      };

      const containerBytes = await encryptFileV1(inputBytes, password, metadata, postStage);
      postStage('packaging');

      const outBuffer = containerBytes.buffer;
      self.postMessage(
        {
          type: 'result',
          operationId,
          buffer: outBuffer,
          metadata: { size: containerBytes.byteLength },
        },
        [outBuffer]
      );
      return;
    }

    const { metadata, fileBytes } = await decryptFileV1(inputBytes, password, postStage);
    postStage('packaging');

    const outBuffer = fileBytes.buffer;
    self.postMessage(
      {
        type: 'result',
        operationId,
        buffer: outBuffer,
        metadata,
      },
      [outBuffer]
    );
  } catch (error) {
    const code = error && typeof error.code === 'string' ? error.code : 'WORKER_ERROR';
    const message =
      error && typeof error.userMessage === 'string'
        ? error.userMessage
        : 'Cryptographic operation failed.';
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
