// @vitest-environment node
import { describe, expect, it, vi } from 'vitest';
import { getToolById } from '../../src/core/registry.js';
import {
  MAX_PDF_BYTES,
  getEmbeddedQpdfVersion,
  inspectPdf,
  protectPdf,
  runQpdfCommand,
  unlockPdf,
} from '../../src/pdf/qpdf-engine.js';
import { createWorkerController } from '../../src/security/worker-boundary.js';

function buildRichPdf({ paddingBytes = 0 } = {}) {
  const objects = [];
  // 1: Catalog with Outlines, AcroForm, Names->EmbeddedFiles
  objects.push(
    `1 0 obj\n<</Type/Catalog/Pages 2 0 R/Outlines 4 0 R/AcroForm<</Fields[6 0 R]>>/Names<</EmbeddedFiles<</Names[(note.txt) 7 0 R]>>>>>>\nendobj\n`
  );
  // 2: Pages
  objects.push(`2 0 obj\n<</Type/Pages/Count 1/Kids[3 0 R]>>\nendobj\n`);
  // 3: Page with Rotate 90, Link annotation, and Widget annotation
  objects.push(
    `3 0 obj\n<</Type/Page/MediaBox[0 0 612 792]/Rotate 90/Parent 2 0 R/Annots[5 0 R 6 0 R]>>\nendobj\n`
  );
  // 4: Outlines
  objects.push(`4 0 obj\n<</Type/Outlines/First 8 0 R/Last 8 0 R/Count 1>>\nendobj\n`);
  // 5: Link annotation
  objects.push(
    `5 0 obj\n<</Type/Annot/Subtype/Link/Rect[10 10 100 30]/A<</S/URI/URI(https://example.invalid)>>>>\nendobj\n`
  );
  // 6: AcroForm text field widget
  objects.push(
    `6 0 obj\n<</Type/Annot/Subtype/Widget/FT/Tx/T(Field1)/V(Value1)/Rect[10 40 100 60]>>\nendobj\n`
  );
  // 7: Embedded file spec + stream
  objects.push(`7 0 obj\n<</Type/Filespec/F(note.txt)/EF<</F 9 0 R>>>>\nendobj\n`);
  // 8: Outline item
  objects.push(`8 0 obj\n<</Title(Bookmark1)/Parent 4 0 R/Dest[3 0 R/Fit]>>\nendobj\n`);
  // 9: Embedded file stream
  const streamData = 'attached-note-content';
  objects.push(
    `9 0 obj\n<</Type/EmbeddedFile/Length ${streamData.length}>>\nstream\n${streamData}\nendstream\nendobj\n`
  );

  const header = '%PDF-1.4\n';
  let body = '';
  const offsets = [0];
  let cursor = header.length;
  for (let i = 0; i < objects.length; i++) {
    let obj = objects[i];
    if (i === 2 && paddingBytes > 0) {
      const line = `%${'A'.repeat(1000)}\n`;
      const needed = paddingBytes;
      const fullLines = Math.floor(needed / line.length);
      const rem = needed - fullLines * line.length;
      const remStr = rem > 2 ? `%${'A'.repeat(rem - 2)}\n` : '';
      obj = obj.replace('endobj\n', `\n${line.repeat(fullLines)}${remStr}endobj\n`);
    }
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

describe('Phase 03A QPDF 12.4.3 Security Remediation & Hardening', () => {
  it('embeds patched upstream QPDF >= 12.4.3 (verified 12.4.3)', async () => {
    const version = await getEmbeddedQpdfVersion();
    expect(version).toBe('12.4.3');
  });

  it('preserves bookmarks, annotations, forms, page rotation, and attachments across protect and unlock', async () => {
    const richPdf = buildRichPdf();
    const prot = await protectPdf(richPdf, { userPassword: 'rich-pdf-password' });
    const unlocked = await unlockPdf(prot.outputBytes, { password: 'rich-pdf-password' });

    const jsonRes = await runQpdfCommand({
      args: ['--json', '/in.pdf'],
      inputBytes: unlocked.outputBytes,
    });
    expect(jsonRes.exitCode === 0 || jsonRes.exitCode === 3).toBe(true);
    const parsed = JSON.parse(jsonRes.stdout);

    expect(parsed.pages).toHaveLength(1);
    expect(parsed.acroform?.hasacroform).toBe(true);
    expect(parsed.acroform?.fields?.length).toBeGreaterThan(0);

    const unlockedText = new TextDecoder('latin1').decode(unlocked.outputBytes);
    expect(unlockedText).toContain('/Rotate 90');
    expect(unlockedText).toContain('Bookmark1');
    expect(unlockedText).toContain('/Subtype /Link');
    expect(unlockedText).toContain('note.txt');
    expect(unlockedText).toContain('/Type /EmbeddedFile');

    // Verify embedded attachment stream decompresses to exact original content
    const uncompRes = await runQpdfCommand({
      args: ['--stream-data=uncompress', '/in.pdf', '/out.pdf'],
      inputBytes: unlocked.outputBytes,
      outputPath: '/out.pdf',
    });
    expect(new TextDecoder('latin1').decode(uncompRes.outputBytes)).toContain(
      'attached-note-content'
    );
  });

  it('handles the exact 25 MiB PDF boundary and rejects 25 MiB + 1', async () => {
    const base = buildRichPdf();
    const delta = MAX_PDF_BYTES - base.byteLength;
    const candidate = buildRichPdf({ paddingBytes: Math.max(0, delta - 32) });
    const exactMaxPdf = new Uint8Array(MAX_PDF_BYTES);
    exactMaxPdf.set(candidate, 0);
    // Pad trailing whitespace after %%EOF to hit exact MAX_PDF_BYTES
    exactMaxPdf.fill(0x20, candidate.byteLength);
    expect(exactMaxPdf.byteLength).toBe(MAX_PDF_BYTES);

    const prot = await protectPdf(exactMaxPdf, { userPassword: 'max-boundary-pw' });
    const unl = await unlockPdf(prot.outputBytes, { password: 'max-boundary-pw' });
    expect(unl.pageCount).toBe(1);

    const overMax = new Uint8Array(MAX_PDF_BYTES + 1);
    overMax.set(base.subarray(0, 10), 0);
    await expect(protectPdf(overMax, { userPassword: 'pw' })).rejects.toThrow(/25 MiB/i);
  }, 30000);

  it('safely rejects malformed cross-reference streams without hanging', async () => {
    const malformed = new TextEncoder().encode(
      '%PDF-1.5\n1 0 obj<</Type/XRef/Size 2/W[1 1 1]>>stream\n\x02\x01\x00\nendstream\nendobj\nstartxref\n9\n%%EOF\n'
    );
    await expect(inspectPdf(malformed)).rejects.toThrow(/damaged|not a valid PDF|parse/i);
  });

  it('recovers worker controller cleanly after a worker error and runs subsequent operations', async () => {
    const origWindow = globalThis.window;
    const origWorker = globalThis.Worker;
    globalThis.window = { isSecureContext: true, crypto: globalThis.crypto };
    globalThis.Worker = vi.fn();

    try {
      let attempt = 0;
      const controller = createWorkerController({
        createWorker: () => {
          attempt += 1;
          const currentAttempt = attempt;
          const listeners = new Map();
          return {
            addEventListener(type, fn) {
              if (!listeners.has(type)) listeners.set(type, []);
              listeners.get(type).push(fn);
            },
            postMessage(msg) {
              setTimeout(() => {
                if (currentAttempt === 1) {
                  for (const fn of listeners.get('error') ?? []) fn(new Event('error'));
                } else {
                  for (const fn of listeners.get('message') ?? []) {
                    fn({
                      data: {
                        type: 'result',
                        operationId: msg.operationId,
                        buffer: new ArrayBuffer(12),
                        metadata: { pageCount: 1 },
                      },
                    });
                  }
                }
              }, 0);
            },
            terminate: vi.fn(),
          };
        },
      });

      const tool = getToolById('pdf-protect');
      const file = new File(['%PDF-1.4'], 'test.pdf', { type: 'application/pdf' });

      const first = controller.startOperation(tool, { file, password: 'pw' });
      await expect(first.promise).rejects.toThrow(/worker encountered an error/i);
      expect(controller.hasActiveOperation()).toBe(false);

      const second = controller.startOperation(tool, { file, password: 'pw' });
      const res = await second.promise;
      expect(res.buffer.byteLength).toBe(12);
      expect(controller.hasActiveOperation()).toBe(false);
    } finally {
      globalThis.window = origWindow;
      globalThis.Worker = origWorker;
    }
  });
});
