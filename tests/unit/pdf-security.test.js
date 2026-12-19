// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
  MAX_PDF_BYTES,
  MAX_PDF_PASSWORD_BYTES,
  assertValidPdfHeader,
  generateSecureOwnerPassword,
  inspectPdf,
  protectPdf,
  runQpdfCommand,
  unlockPdf,
  validatePdfPassword,
} from '../../src/pdf/qpdf-engine.js';

function buildMinimalPdf({
  pageCount = 1,
  includeBookmarks = false,
  includeSignature = false,
} = {}) {
  const objects = [];
  const pageIds = [];
  const firstPageId = 3;

  for (let i = 0; i < pageCount; i++) {
    pageIds.push(`${firstPageId + i} 0 R`);
  }

  let catalogExtra = '';
  const outlineId = firstPageId + pageCount;
  if (includeBookmarks) {
    catalogExtra += `/Outlines ${outlineId} 0 R`;
  }
  if (includeSignature) {
    catalogExtra += `/AcroForm<</SigFlags 3/Fields[${outlineId + (includeBookmarks ? 1 : 0)} 0 R]>>`;
  }

  objects.push(`1 0 obj\n<</Type/Catalog/Pages 2 0 R${catalogExtra}>>\nendobj\n`);
  objects.push(`2 0 obj\n<</Type/Pages/Count ${pageCount}/Kids[${pageIds.join(' ')}]>>\nendobj\n`);

  for (let i = 0; i < pageCount; i++) {
    const rot = i === 0 ? '/Rotate 90' : '';
    objects.push(
      `${firstPageId + i} 0 obj\n<</Type/Page/MediaBox[0 0 612 792]${rot}/Parent 2 0 R>>\nendobj\n`
    );
  }

  if (includeBookmarks) {
    objects.push(`${outlineId} 0 obj\n<</Type/Outlines/Count 0>>\nendobj\n`);
  }
  if (includeSignature) {
    const sigId = outlineId + (includeBookmarks ? 1 : 0);
    objects.push(`${sigId} 0 obj\n<</FT/Sig/T(Signature1)>>\nendobj\n`);
  }

  const header = '%PDF-1.4\n';
  let body = '';
  const offsets = [0];
  let cursor = header.length;

  for (const obj of objects) {
    offsets.push(cursor);
    body += obj;
    cursor += obj.length;
  }

  const xrefOffset = header.length + body.length;
  let xref = `xref\n0 ${offsets.length}\n0000000000 65535 f \n`;
  for (let i = 1; i < offsets.length; i++) {
    xref += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  const trailer = `trailer\n<</Size ${offsets.length}/Root 1 0 R>>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return new TextEncoder().encode(header + body + xref + trailer);
}

describe('Phase 03 QPDF WASM PDF Security Engine', () => {
  it('protects a PDF with AES-256 Revision 6, verifies output, and unlocks it preserving pages', async () => {
    const samplePdf = buildMinimalPdf({ pageCount: 2, includeBookmarks: true });
    const stages = [];

    const protectedResult = await protectPdf(
      samplePdf,
      {
        userPassword: 'open-pdf-password',
        permissions: { print: false, extract: false, modify: false, annotate: false },
      },
      (s) => stages.push(s)
    );

    expect(stages).toContain('inspecting');
    expect(stages).toContain('protecting');
    expect(stages).toContain('verifying');
    expect(protectedResult.pageCount).toBe(2);

    // Inspect protected PDF with correct password
    const info = await inspectPdf(protectedResult.outputBytes, 'open-pdf-password');
    expect(info.encrypted).toBe(true);
    expect(info.revision).toBe(6);
    expect(info.bits).toBe(256);
    expect(info.streamMethod).toBe('AESv3');
    expect(info.pageCount).toBe(2);

    // Wrong password must fail
    await expect(inspectPdf(protectedResult.outputBytes, 'wrong-pw')).rejects.toThrow(/password/i);

    // Missing password must fail
    await expect(inspectPdf(protectedResult.outputBytes, '')).rejects.toThrow(/password/i);

    // Unlock protected PDF
    const unlocked = await unlockPdf(protectedResult.outputBytes, {
      password: 'open-pdf-password',
    });
    expect(unlocked.pageCount).toBe(2);
    const postInfo = await inspectPdf(unlocked.outputBytes, '');
    expect(postInfo.encrypted).toBe(false);
    expect(postInfo.pageCount).toBe(2);
  });

  it('supports separate owner password and unlocks owner-restriction-only PDFs', async () => {
    const samplePdf = buildMinimalPdf({ pageCount: 1 });

    // Create an owner-restriction-only PDF directly with QPDF (empty user password, non-empty owner password)
    const ownerOnlyRes = await runQpdfCommand({
      args: ['/in.pdf', '--encrypt', '', 'owner-secret', '256', '--print=none', '--', '/out.pdf'],
      inputBytes: samplePdf,
      outputPath: '/out.pdf',
    });
    expect(ownerOnlyRes.exitCode).toBe(0);
    expect(ownerOnlyRes.outputBytes).not.toBeNull();

    const unlocked = await unlockPdf(ownerOnlyRes.outputBytes, { password: '' });
    expect(unlocked.restrictionType).toBe('owner-restrictions');
    expect(unlocked.pageCount).toBe(1);
    const postInfo = await inspectPdf(unlocked.outputBytes, '');
    expect(postInfo.encrypted).toBe(false);
  });

  it('rejects unencrypted PDFs in unlockPdf instead of claiming success', async () => {
    const samplePdf = buildMinimalPdf({ pageCount: 1 });
    await expect(unlockPdf(samplePdf, { password: 'anything' })).rejects.toThrow(
      /not password-protected/i
    );
  });

  it('rejects signed PDFs in both protectPdf and unlockPdf', async () => {
    const signedPdf = buildMinimalPdf({ pageCount: 1, includeSignature: true });
    await expect(protectPdf(signedPdf, { userPassword: 'pw' })).rejects.toThrow(
      /digital signature/i
    );
    await expect(unlockPdf(signedPdf, { password: '' })).rejects.toThrow(/digital signature/i);
  });

  it('rejects empty, malformed, truncated, oversized PDFs, and >127-byte passwords', async () => {
    expect(() => assertValidPdfHeader(new Uint8Array(0))).toThrow(/empty/i);
    expect(() => assertValidPdfHeader(new TextEncoder().encode('not a pdf'))).toThrow(/valid PDF/i);
    expect(() => assertValidPdfHeader(new Uint8Array(MAX_PDF_BYTES + 1))).toThrow(/25 MiB/i);

    const tooLongPw = 'a'.repeat(MAX_PDF_PASSWORD_BYTES + 1);
    expect(() => validatePdfPassword(tooLongPw, 'Password')).toThrow(/127-byte/i);

    const truncatedPdf = new TextEncoder().encode('%PDF-1.4\n1 0 obj\n<<');
    await expect(inspectPdf(truncatedPdf)).rejects.toThrow(/damaged|not a valid PDF/i);
  });

  it('cleans up the Emscripten virtual filesystem after every QPDF command', async () => {
    const samplePdf = buildMinimalPdf({ pageCount: 1 });
    const res = await runQpdfCommand({
      args: ['/in.pdf', '--encrypt', 'u1', 'o1', '256', '--', '/out.pdf'],
      inputBytes: samplePdf,
      outputPath: '/out.pdf',
    });
    expect(res.exitCode).toBe(0);
    // Running another command verifies clean /in.pdf & /out.pdf lifecycle without collision
    const res2 = await runQpdfCommand({
      args: ['/in.pdf', '--decrypt', '--password=u1', '/out.pdf'],
      inputBytes: res.outputBytes,
      outputPath: '/out.pdf',
    });
    expect(res2.exitCode).toBe(0);
  });

  it('supports user and owner passwords starting with a hyphen (-)', async () => {
    const samplePdf = buildMinimalPdf({ pageCount: 1 });
    const protectedRes = await protectPdf(samplePdf, {
      userPassword: '-user-leading-dash',
      ownerPassword: '-owner-leading-dash',
    });
    const info = await inspectPdf(protectedRes.outputBytes, '-user-leading-dash');
    expect(info.encrypted).toBe(true);
    expect(info.pageCount).toBe(1);

    const unlocked = await unlockPdf(protectedRes.outputBytes, {
      password: '-user-leading-dash',
    });
    expect(unlocked.pageCount).toBe(1);
  });

  it('generates a 32-character URL-safe owner password from the CSPRNG', () => {
    const first = generateSecureOwnerPassword();
    const second = generateSecureOwnerPassword();
    expect(first).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(second).toMatch(/^[A-Za-z0-9_-]{32}$/);
    expect(first).not.toBe(second);
  });

  it('protects and unlocks PDFs with exact 127-byte ASCII and UTF-8 passwords', async () => {
    const pdf = buildMinimalPdf();
    for (const password of ['a'.repeat(127), `${'é'.repeat(63)}a`]) {
      const protectedPdf = await protectPdf(pdf, { userPassword: password });
      await expect(inspectPdf(protectedPdf.outputBytes, 'wrong')).rejects.toThrow(/password/i);
      const unlocked = await unlockPdf(protectedPdf.outputBytes, { password });
      expect(unlocked.pageCount).toBe(1);
    }
    const ownerPassword = `${'é'.repeat(63)}b`;
    const ownerProtected = await protectPdf(pdf, {
      userPassword: 'opening-password',
      ownerPassword,
    });
    expect((await inspectPdf(ownerProtected.outputBytes, ownerPassword)).ownerPasswordMatched).toBe(
      true
    );
    expect(
      (await unlockPdf(ownerProtected.outputBytes, { password: ownerPassword })).pageCount
    ).toBe(1);
    expect(() => validatePdfPassword('prefix\u0000suffix')).toThrow(/null character/i);
  });
});
