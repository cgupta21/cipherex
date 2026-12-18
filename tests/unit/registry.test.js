import { describe, expect, it } from 'vitest';
import {
  CATEGORIES,
  SIGNING_FILE_LIMITS,
  TOOLS,
  filterTools,
  getToolById,
} from '../../src/core/registry.js';

describe('Tool Registry', () => {
  it('registers all 12 approved workspaces with all 12 active in Phase 09', () => {
    expect(TOOLS).toHaveLength(12);

    const expectedIds = [
      'encrypt',
      'decrypt',
      'pdf-protect',
      'pdf-unlock',
      'metadata',
      'hash',
      'integrity',
      'password',
      'archive',
      'sign',
      'redact',
      'batch',
    ];

    expect(TOOLS.map((t) => t.id)).toEqual(expectedIds);

    for (const tool of TOOLS) {
      expect(tool.engineStatus).toBe('ready');
      expect(tool.workerReady).toBe(true);
    }

    const sign = getToolById('sign');
    expect(sign.engineStatus).toBe('ready');
    expect(sign.workerReady).toBe(true);
    expect(sign.actionLabel).toBe('Generate key pair');
    expect(sign.fileLimits).toBe(SIGNING_FILE_LIMITS);
    expect(sign.fileLimits).toEqual({
      maxFiles: 1,
      minFileSizeBytes: 0,
      maxFileSizeBytes: 50 * 1024 * 1024,
      maxTotalBytes: 50 * 1024 * 1024,
      acceptExtensions: null,
      acceptMimeTypes: null,
    });
  });

  it('retrieves tools by id and returns null for unknown ids', () => {
    expect(getToolById('encrypt')?.title).toBe('File Encryption');
    expect(getToolById('decrypt')?.title).toBe('File Decryption');
    expect(getToolById('pdf-protect')?.title).toBe('PDF Protection');
    expect(getToolById('pdf-unlock')?.title).toBe('PDF Unlocking');
    expect(getToolById('redact')?.title).toBe('Permanent Redaction');
    expect(getToolById('non-existent')).toBeNull();
  });

  it('filters tools by category and search query', () => {
    expect(CATEGORIES).toEqual(['All', 'Protect', 'Privacy', 'Verify', 'Utilities']);
    expect(filterTools('All', '')).toHaveLength(12);
    expect(filterTools('Protect', '')).toHaveLength(5);
    expect(filterTools('Privacy', '')).toHaveLength(3);
    expect(filterTools('Verify', '')).toHaveLength(3);
    expect(filterTools('Utilities', '')).toHaveLength(1);

    const pdfMatches = filterTools('All', 'pdf');
    expect(pdfMatches.map((t) => t.id)).toEqual([
      'pdf-protect',
      'pdf-unlock',
      'metadata',
      'redact',
    ]);

    expect(filterTools('Verify', 'password')).toHaveLength(0);
  });
});
