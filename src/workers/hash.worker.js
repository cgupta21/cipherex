import {
  MAX_HASH_FILE_BYTES,
  assertSupportedHashAlgorithm,
  computeDigestHex,
  computeMultipleDigests,
  constantTimeHexEqual,
  encodeHashTextUtf8,
  normalizeAlgorithmList,
  validateExpectedChecksum,
} from '../hash/hash-engine.js';

/**
 * Dedicated Web Worker for native Web Crypto hashing and integrity verification.
 * Never loads QPDF WASM and never persists inputs or digests.
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed hash worker request.',
    });
    return;
  }

  const { type, operationId } = payload;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  try {
    if (type === 'hash') {
      const algorithms = normalizeAlgorithmList(payload.algorithms);
      const mode = payload.mode === 'text' ? 'text' : 'file';

      if (mode === 'text') {
        postStage('hashing');
        const bytes = encodeHashTextUtf8(payload.text ?? '');
        const digests = await computeMultipleDigests(bytes, algorithms);
        self.postMessage({
          type: 'result',
          operationId,
          buffer: null,
          metadata: {
            mode: 'text',
            byteLength: bytes.byteLength,
            digests,
          },
        });
        return;
      }

      const file = payload.file;
      if (!(file instanceof Blob)) {
        throw Object.assign(new Error('Missing file to hash.'), {
          code: 'INVALID_REQUEST',
          userMessage: 'Please select a local file to hash.',
        });
      }
      if (file.size > MAX_HASH_FILE_BYTES) {
        throw Object.assign(new Error('File exceeds 50 MiB hashing limit.'), {
          code: 'FILE_TOO_LARGE',
          userMessage: 'File exceeds the 50 MiB hashing limit.',
        });
      }

      postStage('reading');
      let bytes = new Uint8Array(await file.arrayBuffer());
      postStage('hashing');
      const digests = await computeMultipleDigests(bytes, algorithms);
      const byteLength = bytes.byteLength;
      bytes = null;

      self.postMessage({
        type: 'result',
        operationId,
        buffer: null,
        metadata: {
          mode: 'file',
          byteLength,
          digests,
        },
      });
      return;
    }

    if (type === 'integrity') {
      const algorithm = assertSupportedHashAlgorithm(payload.algorithm);
      const mode = payload.mode === 'compare' ? 'compare' : 'checksum';

      if (mode === 'checksum') {
        const expected = validateExpectedChecksum(payload.expectedChecksum, algorithm);
        const file = payload.file;
        if (!(file instanceof Blob)) {
          throw Object.assign(new Error('Missing file to verify.'), {
            code: 'INVALID_REQUEST',
            userMessage: 'Please select a local file to verify.',
          });
        }
        if (file.size > MAX_HASH_FILE_BYTES) {
          throw Object.assign(new Error('File exceeds 50 MiB hashing limit.'), {
            code: 'FILE_TOO_LARGE',
            userMessage: 'File exceeds the 50 MiB hashing limit.',
          });
        }

        postStage('reading');
        let bytes = new Uint8Array(await file.arrayBuffer());
        postStage('verifying');
        const actual = await computeDigestHex(bytes, algorithm);
        const byteLength = bytes.byteLength;
        bytes = null;

        self.postMessage({
          type: 'result',
          operationId,
          buffer: null,
          metadata: {
            mode: 'checksum',
            algorithm,
            byteLength,
            expected,
            actual,
            match: constantTimeHexEqual(expected, actual),
          },
        });
        return;
      }

      // Mode B: sequential hashing of two files to bound peak memory
      const fileA = payload.file;
      const fileB = payload.comparisonFile;
      if (!(fileA instanceof Blob) || !(fileB instanceof Blob)) {
        throw Object.assign(new Error('Two files are required for comparison.'), {
          code: 'INVALID_REQUEST',
          userMessage: 'Please select both an original file and a comparison file.',
        });
      }
      if (fileA.size > MAX_HASH_FILE_BYTES || fileB.size > MAX_HASH_FILE_BYTES) {
        throw Object.assign(new Error('File exceeds 50 MiB hashing limit.'), {
          code: 'FILE_TOO_LARGE',
          userMessage: 'Each file must be 50 MiB or smaller.',
        });
      }

      postStage('reading');
      let bytesA = new Uint8Array(await fileA.arrayBuffer());
      postStage('hashing');
      const hashA = await computeDigestHex(bytesA, algorithm);
      const sizeA = bytesA.byteLength;
      bytesA = null;

      postStage('reading-second');
      let bytesB = new Uint8Array(await fileB.arrayBuffer());
      postStage('verifying');
      const hashB = await computeDigestHex(bytesB, algorithm);
      const sizeB = bytesB.byteLength;
      bytesB = null;

      self.postMessage({
        type: 'result',
        operationId,
        buffer: null,
        metadata: {
          mode: 'compare',
          algorithm,
          sizeA,
          sizeB,
          hashA,
          hashB,
          match: constantTimeHexEqual(hashA, hashB),
        },
      });
      return;
    }

    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Unsupported hash worker operation.',
    });
  } catch (error) {
    self.postMessage({
      type: 'error',
      operationId,
      code: error && typeof error.code === 'string' ? error.code : 'HASH_FAILED',
      message:
        error && typeof error.userMessage === 'string'
          ? error.userMessage
          : 'Hashing operation failed.',
    });
  }
});
