import { describe, expect, it } from 'vitest';
import { CATEGORIES, TOOLS, filterTools, getToolById } from '../../src/core/registry.js';

const ACTIVE_PHASE_08_IDS = new Set([
  'encrypt',
  'decrypt',
  'pdf-protect',
  'pdf-unlock',
  'metadata',
  'hash',
  'integrity',
  'password',
  'archive',
  'batch',
  'redact',
]);

describe('Tool Registry', () => {
  it('registers all 12 approved workspaces with 11 active in Phase 08 and 1 unavailable', () => {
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
      if (ACTIVE_PHASE_08_IDS.has(tool.id)) {
        expect(tool.engineStatus).toBe('ready');
        expect(tool.workerReady).toBe(true);
      } else {
        expect(tool.engineStatus).toBe('unavailable');
        expect(tool.workerReady).toBe(false);
      }
    }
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
