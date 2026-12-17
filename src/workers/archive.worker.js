import { createValidatedZip, extractValidatedZip } from '../archive/zip-engine.js';
import {
  clearBuffer,
  decryptFileV1,
  encryptFileV1,
  parseAndValidateContainerV1,
} from '../crypto/cipherex-v1.js';

/**
 * Dedicated Web Worker for Secure Archive creation and opening.
 * Reuses CIPHEREX v1 AES-256-GCM encryption and fflate-backed bounded ZIP validation.
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed archive worker request.',
    });
    return;
  }

  const { type, operationId, password } = payload;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  if (typeof password !== 'string' || password.length === 0) {
    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_PASSWORD',
      message: 'A non-empty password is required.',
    });
    return;
  }

  try {
    if (type === 'archive-create') {
      const files = Array.isArray(payload.files) ? payload.files : [];
      if (files.length === 0) {
        throw Object.assign(new Error('No files selected.'), {
          code: 'EMPTY_ARCHIVE',
          userMessage: 'Select at least one file to create an archive.',
        });
      }

      postStage('reading');
      const entries = [];
      for (const item of files) {
        if (!(item?.file instanceof Blob)) {
          throw Object.assign(new Error('Invalid file entry.'), {
            code: 'INVALID_REQUEST',
            userMessage: 'Invalid file entry in archive selection.',
          });
        }
        const bytes = new Uint8Array(await item.file.arrayBuffer());
        entries.push({ name: item.name || 'file', bytes });
      }

      postStage('packaging-zip');
      const { zipBytes, totalRawBytes } = createValidatedZip(entries);
      for (const entry of entries) {
        clearBuffer(entry.bytes);
      }

      const encryptedBytes = await encryptFileV1(
        zipBytes,
        password,
        { name: 'archive.zip', type: 'application/zip' },
        postStage
      );
      clearBuffer(zipBytes);

      const outBuffer = encryptedBytes.buffer;
      self.postMessage(
        {
          type: 'result',
          operationId,
          buffer: outBuffer,
          metadata: {
            entryCount: entries.length,
            totalRawBytes,
            encryptedSize: encryptedBytes.byteLength,
          },
        },
        [outBuffer]
      );
      return;
    }

    if (type === 'archive-open') {
      const file = payload.file;
      if (!(file instanceof Blob)) {
        throw Object.assign(new Error('Missing .cipherex archive file.'), {
          code: 'INVALID_REQUEST',
          userMessage: 'Select a .cipherex archive file to open.',
        });
      }

      postStage('reading');
      const encryptedBytes = new Uint8Array(await file.arrayBuffer());
      parseAndValidateContainerV1(encryptedBytes);

      const { fileBytes, metadata } = await decryptFileV1(encryptedBytes, password, postStage);
      clearBuffer(encryptedBytes);

      postStage('extracting-zip');
      const extracted = extractValidatedZip(fileBytes);
      const zipBuffer = fileBytes.buffer;
      const transferables = [zipBuffer];
      const resultEntries = extracted.map((e) => {
        const buf = e.bytes.buffer;
        transferables.push(buf);
        return { name: e.name, size: e.size, buffer: buf };
      });

      self.postMessage(
        {
          type: 'result',
          operationId,
          buffer: zipBuffer,
          metadata: {
            archiveName: metadata?.name || 'archive.zip',
            entries: resultEntries,
          },
        },
        transferables
      );
      return;
    }

    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Unsupported archive worker operation.',
    });
  } catch (error) {
    self.postMessage({
      type: 'error',
      operationId,
      code: error && typeof error.code === 'string' ? error.code : 'ARCHIVE_FAILED',
      message:
        error && typeof error.userMessage === 'string'
          ? error.userMessage
          : 'Secure archive operation failed.',
    });
  }
});
