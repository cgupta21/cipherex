import { createValidatedZip } from '../archive/zip-engine.js';
import { createAppError } from '../core/errors.js';
import { sanitizeFilename } from '../security/guards.js';

export const MAX_BATCH_FILES = 20;
export const MAX_BATCH_INPUT_BYTES = 100 * 1024 * 1024; // 100 MiB combined input
export const MAX_BATCH_RETAINED_BYTES = 80 * 1024 * 1024; // 80 MiB total retained output allocation

export const BATCH_STATUS = Object.freeze({
  PENDING: 'Pending',
  PROCESSING: 'Processing',
  COMPLETED: 'Completed',
  FAILED: 'Failed',
  CANCELLED: 'Cancelled',
});

export const BATCH_OPERATIONS = Object.freeze({
  encrypt: Object.freeze({
    id: 'encrypt',
    label: 'File Encryption',
    maxFileBytes: 50 * 1024 * 1024,
  }),
  decrypt: Object.freeze({
    id: 'decrypt',
    label: 'File Decryption',
    maxFileBytes: 50 * 1024 * 1024 + 16 * 1024 + 64,
    requireCipherexExt: true,
  }),
  metadata: Object.freeze({
    id: 'metadata',
    label: 'Metadata Removal',
    maxFileBytes: 25 * 1024 * 1024,
  }),
  hash: Object.freeze({ id: 'hash', label: 'Hash Generation', maxFileBytes: 50 * 1024 * 1024 }),
});

/**
 * Generate a deterministic unique filename without overwriting existing names.
 * @param {string} rawName
 * @param {Set<string>} usedLowerSet
 * @returns {string}
 */
export function deduplicateFilename(rawName, usedLowerSet) {
  const clean = sanitizeFilename(rawName || 'output');
  let candidate = clean;
  if (!usedLowerSet.has(candidate.toLowerCase())) {
    usedLowerSet.add(candidate.toLowerCase());
    return candidate;
  }

  const dot = clean.lastIndexOf('.');
  const stem = dot > 0 ? clean.slice(0, dot) : clean;
  const ext = dot > 0 ? clean.slice(dot) : '';

  let counter = 1;
  while (true) {
    candidate = `${stem} (${counter})${ext}`;
    if (!usedLowerSet.has(candidate.toLowerCase())) {
      usedLowerSet.add(candidate.toLowerCase());
      return candidate;
    }
    counter += 1;
  }
}

/**
 * Validate files being added to a batch queue against batch & per-operation bounds.
 * @param {Array<object>} currentQueue
 * @param {FileList|File[]} rawFiles
 * @param {'encrypt'|'decrypt'|'metadata'|'hash'} opId
 */
export function validateBatchFiles(currentQueue, rawFiles, opId) {
  const opSpec = BATCH_OPERATIONS[opId];
  if (!opSpec) {
    throw createAppError('INVALID_OPERATION', 'Unsupported batch operation.');
  }

  const incoming = Array.from(rawFiles || []);
  const errors = [];
  const accepted = [];
  let runningCount = currentQueue.length;
  let runningBytes = currentQueue.reduce((acc, item) => acc + item.size, 0);

  for (const file of incoming) {
    const name = sanitizeFilename(file?.name || 'unnamed-file');
    const size = typeof file?.size === 'number' ? file.size : 0;

    if (runningCount >= MAX_BATCH_FILES) {
      errors.push(`${name}: Exceeds maximum of ${MAX_BATCH_FILES} files per batch.`);
      continue;
    }
    if ((opId === 'decrypt' || opId === 'metadata') && size === 0) {
      errors.push(`${name}: Empty (0 B) files are not valid for ${opSpec.label}.`);
      continue;
    }
    if (size > opSpec.maxFileBytes) {
      errors.push(`${name}: Exceeds per-file limit for ${opSpec.label}.`);
      continue;
    }
    if (opSpec.requireCipherexExt && !name.toLowerCase().endsWith('.cipherex')) {
      errors.push(`${name}: Expected a .cipherex encrypted file.`);
      continue;
    }
    if (runningBytes + size > MAX_BATCH_INPUT_BYTES) {
      errors.push(`${name}: Combined batch input exceeds 100 MiB limit.`);
      continue;
    }

    runningCount += 1;
    runningBytes += size;
    accepted.push({
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
      displayName: name,
      size,
      type: file.type || 'application/octet-stream',
      fileRef: file,
      status: BATCH_STATUS.PENDING,
      stage: '',
      error: '',
      outputName: '',
      outputBuffer: null,
      outputUrl: null,
      digests: null,
    });
  }

  return { accepted, errors };
}

/**
 * Package completed batch binary outputs into a validated ZIP archive (max 20 entries, 40 MiB raw).
 * @param {Array<object>} completedItems
 * @returns {{ zipBytes: Uint8Array, totalRawBytes: number }}
 */
export function buildBatchOutputsZip(completedItems) {
  const used = new Set();
  const entries = [];
  for (const item of completedItems) {
    if (!item?.outputBuffer) continue;
    const name = deduplicateFilename(item.outputName || item.displayName, used);
    entries.push({
      name,
      bytes: new Uint8Array(item.outputBuffer),
    });
  }
  return createValidatedZip(entries);
}
