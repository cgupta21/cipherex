import { createAppError } from '../core/errors.js';
import { detectFileFormat, inspectImageMetadata } from '../metadata/image-metadata.js';
import { inspectPdf } from '../pdf/qpdf-engine.js';
import {
  DEFAULT_REDACTION_DPI,
  MAX_REDACTION_EXPORT_BYTES,
  MAX_REDACTION_INPUT_BYTES,
  MAX_REDACTION_PDF_PAGES,
  MAX_REDACTION_RECTS,
  applyOpaqueBlackRedactions,
  assertRasterBounds,
  computePdfRenderScale,
  normalizeRedactionRect,
} from './redaction-coords.js';

let pdfjsPromise = null;

/**
 * Lazy-load PDF.js with strict CSP-safe settings (isEvalSupported: false, self-hosted worker).
 */
export async function loadPdfJs() {
  if (!pdfjsPromise) {
    pdfjsPromise = (async () => {
      const [pdfjsLib, workerUrlMod] = await Promise.all([
        import('pdfjs-dist'),
        import('pdfjs-dist/build/pdf.worker.min.mjs?url'),
      ]);
      if (pdfjsLib.GlobalWorkerOptions) {
        pdfjsLib.GlobalWorkerOptions.workerSrc = workerUrlMod.default;
      }
      return pdfjsLib;
    })();
  }
  return pdfjsPromise;
}

/**
 * Load a PDF document for local rendering with scripts, XFA, and external fetching disabled.
 * @param {Uint8Array} pdfBytes
 */
export async function openPdfJsDocument(pdfBytes) {
  const pdfjsLib = await loadPdfJs();
  const assetUrl = (path) => new URL(path, document.baseURI).href;
  const loadingTask = pdfjsLib.getDocument({
    data: pdfBytes.slice(),
    isEvalSupported: false,
    disableAutoFetch: true,
    disableStream: true,
    enableXfa: false,
    useSystemFonts: false,
    cMapUrl: assetUrl('pdfjs/cmaps/'),
    cMapPacked: true,
    standardFontDataUrl: assetUrl('pdfjs/standard_fonts/'),
    wasmUrl: assetUrl('pdfjs/wasm/'),
    iccUrl: assetUrl('pdfjs/iccs/'),
  });
  try {
    return await loadingTask.promise;
  } catch (err) {
    try {
      await loadingTask.destroy();
    } catch {
      // Best-effort cleanup after a failed load.
    }
    throw err;
  }
}

/**
 * Best-effort teardown for a PDF.js document across pdfjs-dist API versions.
 * pdfjs-dist v6 exposes destroy() on loadingTask rather than PDFDocumentProxy.
 * Cleanup failures must never mask a completed redaction result or expose internals.
 * @param {object|null} pdfDoc
 */
export async function destroyPdfJsDocument(pdfDoc) {
  if (!pdfDoc) {
    return;
  }
  try {
    if (typeof pdfDoc.destroy === 'function') {
      await pdfDoc.destroy();
      return;
    }
    if (typeof pdfDoc.loadingTask?.destroy === 'function') {
      await pdfDoc.loadingTask.destroy();
    }
  } catch {
    // Best-effort resource cleanup.
  }
}

function createCanvas(width, height) {
  const canvas = document.createElement('canvas');
  canvas.width = width;
  canvas.height = height;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) {
    throw createAppError('CANVAS_UNAVAILABLE', '2D canvas context is unavailable.');
  }
  return { canvas, ctx };
}

/**
 * Remove pdf-lib's default /Info fields (Producer, timestamps) from a freshly
 * reconstructed PDF so redacted output carries no document metadata at all.
 * @param {object} pdfDoc pdf-lib PDFDocument
 * @param {object} PDFName pdf-lib PDFName constructor
 */
export function clearPdfDocumentMetadata(pdfDoc, PDFName) {
  const infoDict = pdfDoc.getInfoDict();
  for (const key of [
    'Producer',
    'CreationDate',
    'ModDate',
    'Creator',
    'Title',
    'Author',
    'Subject',
    'Keywords',
  ]) {
    infoDict.delete(PDFName.of(key));
  }
  if (pdfDoc.context?.trailerInfo) {
    pdfDoc.context.trailerInfo.Info = undefined;
  }
}

function canvasToPngBytes(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(async (blob) => {
      if (!blob) {
        reject(createAppError('ENCODE_FAILED', 'Failed to encode sanitized PNG image.'));
        return;
      }
      try {
        resolve(new Uint8Array(await blob.arrayBuffer()));
      } catch {
        reject(createAppError('ENCODE_FAILED', 'Failed to read encoded PNG bytes.'));
      }
    }, 'image/png');
  });
}

/**
 * Validate input bytes and inspect whether the file is an image or PDF eligible for redaction.
 * Rejects encrypted, signed, >25 MiB, >20-page PDFs, and animated/malformed images.
 * @param {Uint8Array} bytes
 */
export async function inspectRedactionInput(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throw createAppError('EMPTY_FILE', 'Empty (0 B) files cannot be redacted.');
  }
  if (bytes.byteLength > MAX_REDACTION_INPUT_BYTES) {
    throw createAppError('FILE_TOO_LARGE', 'File exceeds the 25 MiB redaction limit.');
  }

  const format = detectFileFormat(bytes);
  if (format === 'unknown') {
    throw createAppError(
      'UNSUPPORTED_FORMAT',
      'Unsupported file signature. Supported formats: PDF, JPEG/JPG, PNG, and static WebP.'
    );
  }

  if (format === 'pdf') {
    let info;
    try {
      info = await inspectPdf(bytes);
    } catch (err) {
      if (
        err?.code === 'INVALID_PDF_PASSWORD' ||
        err?.code === 'INCORRECT_PASSWORD' ||
        err?.code === 'PASSWORD_REQUIRED'
      ) {
        throw createAppError(
          'ENCRYPTED_PDF',
          'Encrypted PDFs must be unlocked before permanent redaction.'
        );
      }
      throw err;
    }
    if (info.encrypted) {
      throw createAppError(
        'ENCRYPTED_PDF',
        'Encrypted PDFs must be unlocked before permanent redaction.'
      );
    }
    if (info.signed) {
      throw createAppError(
        'SIGNED_PDF_REJECTED',
        'Digitally signed PDFs are rejected because permanent pixel redaction invalidates signatures.'
      );
    }
    if (info.pageCount <= 0 || info.pageCount > MAX_REDACTION_PDF_PAGES) {
      throw createAppError(
        'TOO_MANY_PAGES',
        `PDF page count (${info.pageCount}) must be between 1 and ${MAX_REDACTION_PDF_PAGES}.`
      );
    }
    return { format: 'pdf', pageCount: info.pageCount };
  }

  const imgInfo = inspectImageMetadata(bytes);
  assertRasterBounds(imgInfo.width, imgInfo.height, 0);
  return {
    format: imgInfo.format,
    width: imgInfo.width,
    height: imgInfo.height,
    orientationValue: imgInfo.orientationValue,
  };
}

/**
 * Destructively redact an image (JPEG/PNG/WebP) and encode a brand-new lossless PNG
 * with zero original metadata, EXIF, XMP, or hidden RGB values under alpha.
 *
 * @param {Uint8Array} bytes
 * @param {Array<object>} rects
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<{ outputBytes: Uint8Array, width: number, height: number }>}
 */
export async function redactImageToPng(bytes, rects, options = {}) {
  if (!Array.isArray(rects) || rects.length === 0) {
    throw createAppError('NO_REDACTIONS', 'Draw at least one redaction region before exporting.');
  }
  if (rects.length > MAX_REDACTION_RECTS) {
    throw createAppError(
      'TOO_MANY_RECTS',
      `Maximum ${MAX_REDACTION_RECTS} redaction rectangles allowed.`
    );
  }
  const normalizedRects = rects.map(normalizeRedactionRect);
  const info = await inspectRedactionInput(bytes);
  if (info.format === 'pdf') {
    throw createAppError('INVALID_FORMAT', 'Expected an image file.');
  }
  if (options.signal?.aborted) {
    throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
  }

  const mimeMap = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
  const blob = new Blob([bytes], { type: mimeMap[info.format] || 'application/octet-stream' });
  let bitmap = null;
  let canvas = null;
  let stage = 'decode';

  try {
    bitmap = await createImageBitmap(blob, { imageOrientation: 'from-image' });
    if (options.signal?.aborted) {
      throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
    }
    assertRasterBounds(bitmap.width, bitmap.height, 0);

    stage = 'canvas-replace';
    const created = createCanvas(bitmap.width, bitmap.height);
    canvas = created.canvas;
    const ctx = created.ctx;
    ctx.drawImage(bitmap, 0, 0);
    const imgData = ctx.getImageData(0, 0, bitmap.width, bitmap.height);
    applyOpaqueBlackRedactions(imgData.data, bitmap.width, bitmap.height, normalizedRects);
    ctx.putImageData(imgData, 0, 0);

    stage = 'encode-png';
    const outputBytes = await canvasToPngBytes(canvas);
    if (outputBytes.byteLength > MAX_REDACTION_EXPORT_BYTES) {
      throw createAppError('EXPORT_TOO_LARGE', 'Exported PNG exceeds the 50 MiB limit.');
    }

    stage = 'verify-output';
    // Independent verification: newly encoded PNG must have 0 detected metadata entries
    const verified = inspectImageMetadata(outputBytes);
    if (verified.format !== 'png' || verified.detected.length > 0) {
      throw createAppError(
        'OUTPUT_VERIFICATION_FAILED',
        'Sanitized image failed independent metadata/structure verification.'
      );
    }

    return { outputBytes, width: verified.width, height: verified.height };
  } catch (err) {
    if (err && typeof err.code === 'string' && err.userMessage) {
      throw err;
    }
    throw createAppError(
      'REDACTION_STAGE_FAILED',
      `Image redaction failed at stage "${stage}" (${err?.name || 'Error'}).`
    );
  } finally {
    if (bitmap && typeof bitmap.close === 'function') bitmap.close();
    if (canvas) {
      canvas.width = 0;
      canvas.height = 0;
    }
  }
}

/**
 * Destructively redact a PDF by rasterizing every page (150 DPI), replacing selected pixels
 * with opaque black, encoding fresh PNGs, and assembling a brand-new image-only PDF via pdf-lib.
 * Independently verified via QPDF 12.4.3.
 *
 * @param {Uint8Array} pdfBytes
 * @param {Array<object>} rects
 * @param {{ dpi?: number, onStage?: (s: string) => void, signal?: AbortSignal }} [options]
 * @returns {Promise<{ outputBytes: Uint8Array, pageCount: number }>}
 */
export async function redactPdfToImagePdf(pdfBytes, rects, options = {}) {
  if (!Array.isArray(rects) || rects.length === 0) {
    throw createAppError('NO_REDACTIONS', 'Draw at least one redaction region before exporting.');
  }
  if (rects.length > MAX_REDACTION_RECTS) {
    throw createAppError(
      'TOO_MANY_RECTS',
      `Maximum ${MAX_REDACTION_RECTS} redaction rectangles allowed.`
    );
  }
  const normalizedRects = rects.map(normalizeRedactionRect);
  const dpi = options.dpi ?? DEFAULT_REDACTION_DPI;
  const info = await inspectRedactionInput(pdfBytes);
  if (info.format !== 'pdf') {
    throw createAppError('INVALID_FORMAT', 'Expected a PDF document.');
  }
  if (options.signal?.aborted) {
    throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
  }

  options.onStage?.('loading-engine');
  let pdfDoc = null;
  let outPdf = null;
  try {
    const { PDFDocument, PDFName } = await import('pdf-lib');
    outPdf = await PDFDocument.create();
    clearPdfDocumentMetadata(outPdf, PDFName);
    pdfDoc = await openPdfJsDocument(pdfBytes);
  } catch (err) {
    await destroyPdfJsDocument(pdfDoc);
    if (err && typeof err.code === 'string' && err.userMessage) {
      throw err;
    }
    throw createAppError(
      'REDACTION_STAGE_FAILED',
      `PDF redaction failed at stage "loading-engine" (${err?.name || 'Error'}).`
    );
  }

  let aggregatePixels = 0;
  let stage = 'init';

  try {
    const pageCount = pdfDoc.numPages;
    if (pageCount !== info.pageCount || pageCount > MAX_REDACTION_PDF_PAGES) {
      throw createAppError('TOO_MANY_PAGES', 'PDF page count exceeds supported limits.');
    }

    for (let pageNum = 1; pageNum <= pageCount; pageNum += 1) {
      if (options.signal?.aborted) {
        throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
      }
      stage = `render-page-${pageNum}`;
      options.onStage?.(`redacting-page-${pageNum}-${pageCount}`);

      const page = await pdfDoc.getPage(pageNum);
      const baseViewport = page.getViewport({ scale: 1 });
      const { scale, pxW, pxH } = computePdfRenderScale(
        baseViewport.width,
        baseViewport.height,
        dpi
      );
      aggregatePixels = assertRasterBounds(pxW, pxH, aggregatePixels);

      const renderViewport = page.getViewport({ scale });
      const { canvas, ctx } = createCanvas(pxW, pxH);
      try {
        ctx.fillStyle = '#ffffff';
        ctx.fillRect(0, 0, pxW, pxH);

        const renderTask = page.render({
          canvasContext: ctx,
          viewport: renderViewport,
          annotationMode: 0, // Disable interactive annotations
        });
        const onAbort = () => renderTask.cancel();
        options.signal?.addEventListener('abort', onAbort, { once: true });
        try {
          await renderTask.promise;
        } catch (err) {
          if (options.signal?.aborted) {
            throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
          }
          throw err;
        } finally {
          options.signal?.removeEventListener('abort', onAbort);
        }

        if (options.signal?.aborted) {
          throw createAppError('OPERATION_CANCELLED', 'Redaction cancelled by user.');
        }

        stage = `replace-pixels-page-${pageNum}`;
        const pageRects = normalizedRects.filter((r) => r.pageIndex === pageNum - 1);
        if (pageRects.length > 0) {
          const imgData = ctx.getImageData(0, 0, pxW, pxH);
          applyOpaqueBlackRedactions(imgData.data, pxW, pxH, pageRects);
          ctx.putImageData(imgData, 0, 0);
        }

        stage = `encode-page-${pageNum}`;
        const pngBytes = await canvasToPngBytes(canvas);
        const embeddedPng = await outPdf.embedPng(pngBytes);
        const newPage = outPdf.addPage([baseViewport.width, baseViewport.height]);
        newPage.drawImage(embeddedPng, {
          x: 0,
          y: 0,
          width: baseViewport.width,
          height: baseViewport.height,
        });
      } finally {
        canvas.width = 0;
        canvas.height = 0;
        page.cleanup();
      }
    }

    stage = 'packaging';
    options.onStage?.('packaging');
    const outputBytes = new Uint8Array(await outPdf.save({ useObjectStreams: false }));
    if (outputBytes.byteLength > MAX_REDACTION_EXPORT_BYTES) {
      throw createAppError('EXPORT_TOO_LARGE', 'Exported PDF exceeds the 50 MiB limit.');
    }

    stage = 'verifying';
    options.onStage?.('verifying');
    const verified = await inspectPdf(outputBytes);
    if (verified.encrypted || verified.signed || verified.pageCount !== info.pageCount) {
      throw createAppError(
        'OUTPUT_VERIFICATION_FAILED',
        'Sanitized PDF failed independent QPDF structural verification.'
      );
    }

    return { outputBytes, pageCount: verified.pageCount };
  } catch (err) {
    if (err && typeof err.code === 'string' && err.userMessage) {
      throw err;
    }
    throw createAppError(
      'REDACTION_STAGE_FAILED',
      `PDF redaction failed at stage "${stage}" (${err?.name || 'Error'}).`
    );
  } finally {
    await destroyPdfJsDocument(pdfDoc);
  }
}
