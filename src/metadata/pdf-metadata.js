import { createAppError } from '../core/errors.js';
import { assertValidPdfHeader, inspectPdf, runQpdfCommand } from '../pdf/qpdf-engine.js';

/**
 * PDF Document Metadata Inspection & Removal using QPDF 12.4.3 WASM.
 * Removes document-level /Info properties (Title, Author, Subject, Keywords,
 * Creator, Producer, CreationDate, ModDate) and Catalog /Metadata (XMP),
 * and independently verifies that ModDate and all /Info + /Metadata fields are absent.
 */

const PDF_INFO_KEYS = [
  'Title',
  'Author',
  'Subject',
  'Keywords',
  'Creator',
  'Producer',
  'CreationDate',
  'ModDate',
];

function decodePdfTextValue(val) {
  if (typeof val !== 'string') return String(val ?? '');
  if (val.startsWith('u:')) return val.slice(2);
  return val;
}

function extractPdfPropertiesFromQpdfJson(jsonObj) {
  const doc = jsonObj?.qpdf?.[1] ?? {};
  const trailerVal = doc.trailer?.value ?? {};
  const rootRef = trailerVal['/Root'];
  const infoRef = trailerVal['/Info'];
  const rootVal = rootRef ? (doc[`obj:${rootRef}`]?.value ?? {}) : {};
  const infoVal = infoRef ? (doc[`obj:${infoRef}`]?.value ?? {}) : {};
  const hasXmp = Boolean(rootVal['/Metadata']);

  const detected = [];
  for (const [rawKey, rawVal] of Object.entries(infoVal)) {
    const cleanKey = rawKey.startsWith('/') ? rawKey.slice(1) : rawKey;
    detected.push({
      category: 'PDF Info',
      key: cleanKey,
      value: decodePdfTextValue(rawVal).slice(0, 160),
    });
  }
  if (hasXmp) {
    detected.push({
      category: 'PDF XMP',
      key: 'Catalog /Metadata',
      value: `Present (${rootVal['/Metadata']})`,
    });
  }

  return {
    rootRef,
    infoRef,
    trailerVal,
    rootVal,
    infoVal,
    hasXmp,
    detected,
  };
}

/**
 * Inspect PDF document properties and XMP metadata.
 * Rejects encrypted and digitally signed PDFs.
 * @param {Uint8Array} pdfBytes
 */
export async function inspectPdfMetadata(pdfBytes) {
  assertValidPdfHeader(pdfBytes);

  let info;
  try {
    info = await inspectPdf(pdfBytes);
  } catch (err) {
    if (err?.code === 'INVALID_PDF_PASSWORD') {
      throw createAppError(
        'ENCRYPTED_PDF_REJECTED',
        'Encrypted PDFs must be unlocked before removing metadata.'
      );
    }
    throw err;
  }
  if (info.encrypted) {
    throw createAppError(
      'ENCRYPTED_PDF_REJECTED',
      'Encrypted PDFs must be unlocked before removing metadata.'
    );
  }
  if (info.signed) {
    throw createAppError(
      'SIGNED_PDF_REJECTED',
      'Digitally signed PDFs are rejected because modifying metadata invalidates existing signatures.'
    );
  }

  const jsonRes = await runQpdfCommand({
    args: ['--json', '--json-key=qpdf', '/in.pdf'],
    inputBytes: pdfBytes,
  });
  if ((jsonRes.exitCode !== 0 && jsonRes.exitCode !== 3) || !jsonRes.stdout) {
    throw createAppError('MALFORMED_PDF', 'Unable to inspect PDF metadata.');
  }

  const parsed = JSON.parse(jsonRes.stdout);
  const props = extractPdfPropertiesFromQpdfJson(parsed);

  return {
    format: 'pdf',
    pageCount: info.pageCount,
    orientationValue: 1,
    orientationRetained: false,
    detected: props.detected,
    removed: [],
    retained: [
      `PDF document content (${info.pageCount} ${info.pageCount === 1 ? 'page' : 'pages'})`,
      'Page dimensions, rotation, bookmarks, annotations, links, forms, and attachments',
    ],
    unsupported: ['Encrypted PDFs', 'Digitally signed PDFs'],
    uninspected: [
      'Sensitive page text/graphics, attachment metadata, embedded-image metadata, and hidden object streams',
    ],
    _qpdfHeader: parsed.qpdf[0],
    _props: props,
  };
}

/**
 * Remove document-level /Info (including ModDate) and Catalog /Metadata (XMP) from a PDF,
 * and verify output structure and metadata removal.
 * @param {Uint8Array} pdfBytes
 */
export async function removePdfMetadata(pdfBytes) {
  const before = await inspectPdfMetadata(pdfBytes);
  const { rootRef, trailerVal, rootVal } = before._props;

  if (!rootRef) {
    throw createAppError('MALFORMED_PDF', 'PDF is missing /Root catalog.');
  }

  const newTrailer = { ...trailerVal };
  delete newTrailer['/Info'];

  const newRoot = { ...rootVal };
  delete newRoot['/Metadata'];

  const patch = {
    qpdf: [
      before._qpdfHeader,
      {
        trailer: { value: newTrailer },
        [`obj:${rootRef}`]: { value: newRoot },
      },
    ],
  };

  const outRes = await runQpdfCommand({
    args: ['--update-from-json=/patch.json', '/in.pdf', '/out.pdf'],
    inputBytes: pdfBytes,
    outputPath: '/out.pdf',
    extraFiles: [{ path: '/patch.json', data: new TextEncoder().encode(JSON.stringify(patch)) }],
  });

  if ((outRes.exitCode !== 0 && outRes.exitCode !== 3) || !outRes.outputBytes) {
    throw createAppError('METADATA_REMOVAL_FAILED', 'Failed to remove PDF metadata.');
  }

  // Mandatory output verification: check structure, page count, and verify /Info & /Metadata are gone
  const checkRes = await runQpdfCommand({
    args: ['--check', '/in.pdf'],
    inputBytes: outRes.outputBytes,
  });
  if (checkRes.exitCode !== 0 && checkRes.exitCode !== 3) {
    throw createAppError('OUTPUT_VERIFICATION_FAILED', 'Cleaned PDF failed structural validation.');
  }

  const afterInfo = await inspectPdf(outRes.outputBytes);
  if (afterInfo.pageCount !== before.pageCount) {
    throw createAppError('OUTPUT_VERIFICATION_FAILED', 'Cleaned PDF page count mismatch.');
  }

  const afterJsonRes = await runQpdfCommand({
    args: ['--json', '--json-key=qpdf', '/in.pdf'],
    inputBytes: outRes.outputBytes,
  });
  const afterParsed = JSON.parse(afterJsonRes.stdout);
  const afterProps = extractPdfPropertiesFromQpdfJson(afterParsed);

  const remainingStandardKeys = PDF_INFO_KEYS.filter(
    (k) => `/${k}` in afterProps.infoVal || k in afterProps.infoVal
  );
  if (afterProps.infoRef || remainingStandardKeys.length > 0 || afterProps.hasXmp) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Cleaned PDF still retains /Info or /Metadata fields.'
    );
  }

  const removedList = [];
  if (Object.keys(before._props.infoVal).length > 0) {
    removedList.push(
      `PDF /Info properties (${Object.keys(before._props.infoVal)
        .map((k) => k.replace(/^\//, ''))
        .join(', ')})`
    );
  }
  if (before._props.hasXmp) {
    removedList.push('PDF document-level XMP (/Metadata)');
  }

  return {
    format: 'pdf',
    pageCount: afterInfo.pageCount,
    beforeDetectedCount: before.detected.length,
    afterDetectedCount: afterProps.detected.length,
    detected: before.detected,
    removed: removedList,
    retained: before.retained,
    unsupported: before.unsupported,
    uninspected: before.uninspected,
    outputBytes: outRes.outputBytes,
  };
}
