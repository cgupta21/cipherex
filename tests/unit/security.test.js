import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_FILE_LIMITS,
  MULTI_FILE_LIMITS,
  PDF_FILE_LIMITS,
  getToolById,
} from '../../src/core/registry.js';
import {
  checkCryptoContext,
  formatByteSize,
  releaseFileReferences,
  sanitizeFilename,
  validateSelectedFiles,
} from '../../src/security/guards.js';
import {
  executeSecurityOperation,
  getEngineCapability,
} from '../../src/security/worker-boundary.js';

describe('Security Guards & Worker Boundary', () => {
  it('sanitizes untrusted filenames by stripping control chars, BiDi overrides, and paths', () => {
    expect(sanitizeFilename('../../etc/passwd')).toBe('.._.._etc_passwd');
    expect(sanitizeFilename('doc\u0000\u202Eevil.pdf')).toBe('docevil.pdf');
    expect(sanitizeFilename('   ')).toBe('unnamed-file');

    const longName = `${'a'.repeat(180)}.pdf`;
    const sanitized = sanitizeFilename(longName, 40);
    expect(sanitized.length).toBeLessThanOrEqual(40);
    expect(sanitized.endsWith('.pdf')).toBe(true);
  });

  it('formats byte sizes accurately', () => {
    expect(formatByteSize(512)).toBe('512 B');
    expect(formatByteSize(2048)).toBe('2.0 KiB');
    expect(formatByteSize(5 * 1024 * 1024)).toBe('5.00 MiB');
  });

  it('validates file count, empty files, size limits, and PDF extensions', () => {
    const emptyFile = { name: 'empty.txt', size: 0, type: 'text/plain' };
    const validText = { name: 'notes.txt', size: 1024, type: 'text/plain' };
    const oversized = {
      name: 'huge.bin',
      size: DEFAULT_FILE_LIMITS.maxFileSizeBytes + 1,
      type: 'application/octet-stream',
    };

    const res1 = validateSelectedFiles([emptyFile], DEFAULT_FILE_LIMITS);
    expect(res1.validFiles).toHaveLength(0);
    expect(res1.errors[0]).toContain('Empty (0 B)');

    const res2 = validateSelectedFiles([validText, oversized], MULTI_FILE_LIMITS);
    expect(res2.validFiles).toHaveLength(1);
    expect(res2.errors).toHaveLength(1);

    const resPdf = validateSelectedFiles([validText], PDF_FILE_LIMITS);
    expect(resPdf.validFiles).toHaveLength(0);
    expect(resPdf.errors[0]).toContain('Unsupported file type');

    const validPdf = { name: 'contract.pdf', size: 4096, type: 'application/pdf' };
    const resPdfOk = validateSelectedFiles([validPdf], PDF_FILE_LIMITS);
    expect(resPdfOk.validFiles).toHaveLength(1);
    expect(resPdfOk.errors).toHaveLength(0);
  });

  it('releases file references and revokes blob object URLs', () => {
    const originalRevoke = URL.revokeObjectURL;
    const revokeSpy = vi.fn();
    URL.revokeObjectURL = revokeSpy;
    try {
      const entries = [{ fileRef: { name: 'a.txt' }, objectUrl: 'blob:http://localhost/123' }];
      releaseFileReferences(entries);

      expect(revokeSpy).toHaveBeenCalledWith('blob:http://localhost/123');
      expect(entries[0].objectUrl).toBeNull();
      expect(entries[0].fileRef).toBeNull();
    } finally {
      URL.revokeObjectURL = originalRevoke;
    }
  });

  it('checks crypto context and rejects unavailable engine execution', async () => {
    const ctx = checkCryptoContext();
    expect(typeof ctx.secureContext).toBe('boolean');

    // All 12 tools are active in Phase 09; construct an unavailable tool to verify the guard.
    const unavailableTool = {
      ...getToolById('sign'),
      engineStatus: 'unavailable',
      workerReady: false,
    };
    const capability = getEngineCapability(unavailableTool);
    expect(capability.available).toBe(false);

    await expect(executeSecurityOperation(unavailableTool).promise).rejects.toThrow(
      /not implemented/i
    );
  });
});
