import { TOOLS } from '../core/registry.js';
import {
  createSafeElement,
  evaluatePasswordStrength,
  formatByteSize,
  sanitizeFilename,
  validateSelectedFiles,
} from '../security/guards.js';
import {
  cancelActiveOperation,
  executeSecurityOperation,
  getEngineCapability,
} from '../security/worker-boundary.js';
import { createToolIcon } from './icons.js';
import {
  buildTextReportFilename,
  createCopyButton,
  createHashGeneratorControls,
  createIntegrityControls,
  formatChecksumsText,
  formatIntegrityReportText,
} from './hash-workspace.js';
import { generatePasswords } from '../password/password-engine.js';
import { createPasswordGeneratorControls } from './password-workspace.js';
import { createArchiveWorkspaceControls } from './archive-workspace.js';
import { createBatchWorkspaceControls } from './batch-workspace.js';
import { createRedactionWorkspaceControls } from './redaction-workspace.js';
import { buildSignatureFilename, createSignatureWorkspaceControls } from './signature-workspace.js';
import {
  ENCRYPTED_PRIVATE_KEY_FILENAME,
  PUBLIC_KEY_FILENAME,
} from '../signature/signature-constants.js';
import { formatSignatureVerificationReport } from '../signature/signature-report.js';

const MAX_PDF_PASSWORD_BYTES = 127;
const textEncoder = new TextEncoder();

function setOperationActive(active) {
  window.dispatchEvent(new CustomEvent('cipherex:operation', { detail: { active } }));
}

const STAGE_LABELS = Object.freeze({
  reading: 'Reading local file…',
  'loading-engine': 'Loading local QPDF WebAssembly engine…',
  inspecting: 'Inspecting PDF structure and encryption status…',
  'deriving-key': 'Deriving key (PBKDF2-HMAC-SHA-256, 600,000 iterations)…',
  encrypting: 'Encrypting with AES-256-GCM…',
  decrypting: 'Decrypting and verifying authentication tag…',
  protecting: 'Encrypting PDF with AES-256 Revision 6…',
  unlocking: 'Decrypting PDF document…',
  cleaning: 'Removing metadata losslessly…',
  hashing: 'Computing cryptographic digest…',
  'reading-second': 'Reading comparison file…',
  'packaging-zip': 'Packaging validated ZIP archive…',
  'extracting-zip': 'Validating and extracting ZIP entries…',
  verifying: 'Verifying output structure and integrity…',
  packaging: 'Preparing local download…',
  'generating-key': 'Generating ECDSA P-256 key pair locally…',
  'exporting-key': 'Exporting key material locally…',
  'reading-key': 'Reading key file locally…',
  'decrypting-key':
    'Decrypting private key and deriving key (PBKDF2-HMAC-SHA-256, 600,000 iterations)…',
  signing: 'Signing exact original file bytes (ECDSA P-256 / SHA-256)…',
  'importing-key': 'Validating and importing ECDSA P-256 public key…',
  'inspecting-key': 'Inspecting public key and computing SHA-256 fingerprint…',
  'reading-signature': 'Reading detached signature…',
  'verifying-signature': 'Verifying detached ECDSA signature (P-256 / SHA-256)…',
});

const ACTIVE_TOOL_IDS = new Set([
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
  'batch',
  'redact',
]);

function buildPdfOutputName(originalName, suffix) {
  const clean = sanitizeFilename(originalName || 'document.pdf');
  const stem = clean.toLowerCase().endsWith('.pdf') ? clean.slice(0, -4) : clean;
  return `${stem || 'document'}-${suffix}.pdf`;
}

function buildCleanedFilename(originalName, format) {
  const clean = sanitizeFilename(originalName || 'file');
  const extMap = { jpeg: '.jpg', png: '.png', webp: '.webp', pdf: '.pdf' };
  const dot = clean.lastIndexOf('.');
  const stem = dot > 0 ? clean.slice(0, dot) : clean;
  const ext = dot > 0 ? clean.slice(dot) : (extMap[format] ?? '');
  return `${stem || 'file'}-cleaned${ext}`;
}

/**
 * Render and manage the active tool workspace, file selection, drag-and-drop,
 * validation feedback, Phase 02/03 workflows, and reset.
 */
export function initWorkspaceView({ state, elements, announce }) {
  const {
    categoryEl,
    titleEl,
    descEl,
    statusBadgeEl,
    noticeEl,
    navEl,
    formEl,
    stageEl,
    resultEl,
    processBtn,
    cancelBtn,
    resetBtn,
    footnoteEl,
  } = elements;

  let activeDownloadUrl = null;
  const trackedDownloadUrls = [];
  let activeOperationHandle = null;
  let activeDisposeFn = null;
  let isProcessing = false;
  let workspaceRenderToken = 0;

  function createTrackedObjectUrl(blob) {
    const url = URL.createObjectURL(blob);
    trackedDownloadUrls.push(url);
    return url;
  }

  function revokeActiveDownloadUrl() {
    if (activeDownloadUrl) {
      try {
        URL.revokeObjectURL(activeDownloadUrl);
      } catch {
        // Ignore revocation errors.
      }
      activeDownloadUrl = null;
    }
    while (trackedDownloadUrls.length > 0) {
      const url = trackedDownloadUrls.pop();
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revocation errors.
      }
    }
  }

  function clearResultAndStage() {
    revokeActiveDownloadUrl();
    if (stageEl) {
      stageEl.textContent = '';
      stageEl.hidden = true;
    }
    if (resultEl) {
      resultEl.replaceChildren();
      resultEl.className = 'work-result';
      resultEl.removeAttribute('role');
      resultEl.removeAttribute('data-verdict');
      resultEl.hidden = true;
    }
  }

  function createDisabledField(field) {
    const wrap = createSafeElement('label', {
      className: 'field',
      attrs: { for: `field-${field.id}` },
    });
    wrap.appendChild(createSafeElement('span', { text: field.label }));

    if (field.type === 'select') {
      const select = createSafeElement('select', {
        attrs: { id: `field-${field.id}`, disabled: '' },
      });
      for (const optionText of field.options ?? []) {
        select.appendChild(createSafeElement('option', { text: optionText }));
      }
      wrap.appendChild(select);
    } else {
      const input = createSafeElement('input', {
        attrs: {
          id: `field-${field.id}`,
          type: field.type,
          placeholder: 'Available when engine is implemented',
          autocomplete: 'off',
          disabled: '',
        },
      });
      wrap.appendChild(input);
    }

    return wrap;
  }

  function createActivePasswordField(field, autocompleteMode, placeholderText) {
    const wrap = createSafeElement('div', { className: 'field' });
    const label = createSafeElement('label', {
      text: field.label,
      attrs: { for: `field-${field.id}` },
    });

    const inputRow = createSafeElement('div', { className: 'password-row' });
    const input = createSafeElement('input', {
      attrs: {
        id: `field-${field.id}`,
        type: 'password',
        autocomplete: autocompleteMode,
        placeholder: placeholderText || 'Enter password or passphrase',
      },
    });

    const toggleBtn = createSafeElement('button', {
      className: 'secondary toggle-pw',
      text: 'Show',
      attrs: {
        type: 'button',
        'aria-pressed': 'false',
        'aria-label': `Show ${field.label.toLowerCase()}`,
      },
    });

    toggleBtn.addEventListener('click', () => {
      const reveal = input.type === 'password';
      input.type = reveal ? 'text' : 'password';
      toggleBtn.textContent = reveal ? 'Hide' : 'Show';
      toggleBtn.setAttribute('aria-pressed', String(reveal));
      toggleBtn.setAttribute(
        'aria-label',
        `${reveal ? 'Hide' : 'Show'} ${field.label.toLowerCase()}`
      );
    });

    inputRow.append(input, toggleBtn);
    wrap.append(label, inputRow);
    return { wrap, input };
  }

  function createPdfPermissionsFieldset() {
    const fieldset = createSafeElement('fieldset', { className: 'perm-fieldset' });
    fieldset.appendChild(
      createSafeElement('legend', { text: 'Optional PDF permission restrictions' })
    );

    const grid = createSafeElement('div', { className: 'perm-grid' });
    const items = [
      ['perm-print', 'Allow printing'],
      ['perm-extract', 'Allow copying content'],
      ['perm-modify', 'Allow document modification'],
      ['perm-annotate', 'Allow annotations'],
    ];

    const checkboxes = {};
    for (const [id, labelText] of items) {
      const row = createSafeElement('label', { className: 'check-row', attrs: { for: id } });
      const box = createSafeElement('input', {
        attrs: { id, type: 'checkbox', checked: '' },
      });
      box.checked = true;
      row.append(box, createSafeElement('span', { text: labelText }));
      grid.appendChild(row);
      checkboxes[id] = box;
    }

    const note = createSafeElement('p', {
      className: 'perm-note',
      text: 'PDF permission restrictions depend on viewer enforcement and are not a substitute for document encryption.',
    });

    fieldset.append(grid, note);
    return { fieldset, checkboxes };
  }

  function renderFileFeedback(fileListEl, errorListEl) {
    const { selectedFiles, validationErrors } = state.getState();

    errorListEl.replaceChildren();
    errorListEl.hidden = validationErrors.length === 0;
    for (const msg of validationErrors) {
      errorListEl.appendChild(createSafeElement('li', { text: msg }));
    }

    fileListEl.replaceChildren();
    for (const entry of selectedFiles) {
      fileListEl.appendChild(
        createSafeElement('li', {
          text: `${entry.displayName} — ${entry.formattedSize} (${entry.type})`,
        })
      );
    }
  }

  function renderNotice(tool, capability) {
    if (!noticeEl) {
      return;
    }
    noticeEl.replaceChildren();
    noticeEl.hidden = false;

    if (!capability.available && tool.engineStatus === 'ready') {
      noticeEl.append(
        createSafeElement('strong', { text: 'Secure browser context required.' }),
        document.createTextNode(` ${capability.reason}`)
      );
      return;
    }

    if (tool.id === 'encrypt') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side AES-256-GCM encryption (PBKDF2-HMAC-SHA-256, 600,000 iterations).',
        }),
        document.createTextNode(
          ' Files are encrypted locally in a Web Worker. Forgotten passwords cannot be recovered—store your passphrase safely.'
        )
      );
      return;
    }

    if (tool.id === 'decrypt') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side .cipherex v1 authenticated decryption.',
        }),
        document.createTextNode(
          ' Files are verified and decrypted locally in a Web Worker. Restored files download as binary data and are never executed.'
        )
      );
      return;
    }

    if (tool.id === 'pdf-protect') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side PDF AES-256 Revision 6 encryption (QPDF WebAssembly).',
        }),
        document.createTextNode(
          ' Metadata is encrypted and signed PDFs are rejected to avoid invalidating signatures. PDF encryption differs from CIPHEREX authenticated AES-GCM containers.'
        )
      );
      return;
    }

    if (tool.id === 'pdf-unlock') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side PDF decryption (QPDF WebAssembly).',
        }),
        document.createTextNode(
          ' Removes document-opening passwords or owner permission restrictions when authorized. Password guessing or cracking is not performed.'
        )
      );
      return;
    }

    if (tool.id === 'metadata') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side lossless metadata inspection & removal (JPEG, PNG, WebP, PDF).',
        }),
        document.createTextNode(
          ' Does not remove sensitive page content, attachment metadata, embedded-image metadata, or all hidden document information.'
        )
      );
      return;
    }

    if (tool.id === 'hash') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'One-way cryptographic fingerprints via native Web Crypto (SHA-256, SHA-384, SHA-512).',
        }),
        document.createTextNode(
          ' Hashing is not encryption, provides no confidentiality, and general-purpose SHA digests are not suitable for password storage.'
        )
      );
      return;
    }

    if (tool.id === 'integrity') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side content integrity verification.',
        }),
        document.createTextNode(
          ' Matching checksums provide extremely strong evidence of matching content, not absolute proof of identical bytes, authorship, ownership, or malware safety. A checksum from an untrusted source does not prove authenticity; digital signature verification is a future feature.'
        )
      );
      return;
    }

    if (tool.id === 'password') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side unbiased CSPRNG password generation (crypto.getRandomValues).',
        }),
        document.createTextNode(
          ' Generated passwords remain in transient memory only and are never saved or logged. JavaScript cannot guarantee physical RAM erasure, and the system clipboard may retain copied passwords.'
        )
      );
      return;
    }

    if (tool.id === 'archive') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side Secure Archives (validated ZIP inside CIPHEREX v1 AES-256-GCM).',
        }),
        document.createTextNode(
          ' Protected archives are .cipherex v1 containers (not standard AES-encrypted ZIPs). Max 20 flat files, 40 MiB raw data, no nested extraction or legacy ZipCrypto.'
        )
      );
      return;
    }

    if (tool.id === 'batch') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side sequential Batch Processing (max 20 files, 100 MiB combined).',
        }),
        document.createTextNode(
          ' Files are processed sequentially using local workers. Encryption uses fresh independent salts and IVs per file; QPDF WASM is only loaded for PDF metadata.'
        )
      );
      return;
    }

    if (tool.id === 'redact') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side destructive pixel-based Permanent Redaction (PDF, JPEG, PNG, static WebP).',
        }),
        document.createTextNode(
          ' Selected regions are replaced with opaque black pixels in a brand-new file (150 DPI image-only PDF or lossless PNG). Original files remain unchanged.'
        )
      );
      return;
    }

    if (tool.id === 'sign') {
      noticeEl.append(
        createSafeElement('strong', {
          text: 'Client-side digital signatures via native Web Crypto (ECDSA P-256 / SHA-256, detached IEEE P1363).',
        }),
        document.createTextNode(
          ' Key generation, signing, and verification run locally in a dedicated signing worker. Signatures prove integrity and possession of a private key—not identity, timestamps, certificates, or encryption; trust public keys only after confirming their fingerprints through an independent channel.'
        )
      );
      return;
    }

    noticeEl.append(
      createSafeElement('strong', { text: 'Security engine unavailable.' }),
      document.createTextNode(' This workspace is a UI foundation and does not process files yet.')
    );
  }

  function showErrorResult(message) {
    if (!resultEl) {
      return;
    }
    revokeActiveDownloadUrl();
    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-error';
    resultEl.removeAttribute('data-verdict');
    resultEl.setAttribute('role', 'alert');
    resultEl.append(
      createSafeElement('strong', { text: 'Operation failed' }),
      createSafeElement('p', { text: message })
    );
    resultEl.hidden = false;
  }

  function showDownloadResult({ title, detail, filename, buffer }) {
    if (!resultEl) {
      return;
    }
    revokeActiveDownloadUrl();
    const blob = new Blob([buffer], { type: 'application/octet-stream' });
    activeDownloadUrl = URL.createObjectURL(blob);

    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-success';
    resultEl.setAttribute('role', 'status');

    const downloadLink = createSafeElement('a', {
      className: 'primary',
      text: `Download ${filename}`,
      attrs: {
        href: activeDownloadUrl,
        download: filename,
      },
    });

    resultEl.append(
      createSafeElement('strong', { text: title }),
      createSafeElement('p', { text: detail }),
      downloadLink
    );
    resultEl.hidden = false;
  }

  function showHashResult({ sourceLabel, byteLength, digests, downloadName }) {
    if (!resultEl) return;
    revokeActiveDownloadUrl();
    const reportText = formatChecksumsText({ sourceLabel, byteLength, digests });
    const blob = new Blob([reportText], { type: 'text/plain;charset=utf-8' });
    activeDownloadUrl = URL.createObjectURL(blob);

    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-success';
    resultEl.setAttribute('role', 'status');
    resultEl.append(
      createSafeElement('strong', { text: 'Cryptographic digest generated' }),
      createSafeElement('p', {
        text: `${sourceLabel} · ${byteLength} bytes (${formatByteSize(byteLength)})`,
      })
    );

    const list = createSafeElement('ul', { className: 'digest-list' });
    for (const d of digests) {
      const row = createSafeElement('li', { className: 'digest-row' });
      row.append(
        createSafeElement('span', { className: 'digest-alg', text: d.algorithm }),
        createSafeElement('code', { className: 'digest-hex', text: d.hex }),
        createCopyButton(`Copy ${d.algorithm}`, d.hex, announce)
      );
      list.appendChild(row);
    }
    resultEl.appendChild(list);

    const actions = createSafeElement('div', { className: 'result-actions' });
    actions.append(
      createSafeElement('a', {
        className: 'primary',
        text: `Download ${downloadName}`,
        attrs: { href: activeDownloadUrl, download: downloadName },
      })
    );
    resultEl.appendChild(actions);
    resultEl.hidden = false;
  }

  function showIntegrityResult(params) {
    if (!resultEl) return;
    revokeActiveDownloadUrl();
    const reportText = formatIntegrityReportText(params);
    const blob = new Blob([reportText], { type: 'text/plain;charset=utf-8' });
    activeDownloadUrl = URL.createObjectURL(blob);
    const downloadName = buildTextReportFilename(
      params.mode === 'compare' ? params.fileAName : params.fileName,
      'integrity-report'
    );

    resultEl.replaceChildren();
    resultEl.className = `work-result ${params.match ? 'work-result-success' : 'work-result-error'}`;
    resultEl.setAttribute('role', 'status');
    resultEl.dataset.verdict = params.match ? 'match' : 'mismatch';

    const verdictText = params.match ? 'MATCH' : 'MISMATCH';
    resultEl.append(
      createSafeElement('strong', {
        className: 'verdict-heading',
        text: `${verdictText} — ${params.algorithm}`,
      })
    );

    const list = createSafeElement('ul', { className: 'digest-list' });
    if (params.mode === 'compare') {
      resultEl.append(
        createSafeElement('p', {
          text: params.match
            ? 'Both files produced matching cryptographic digests (extremely strong evidence of matching content).'
            : 'File contents differ: cryptographic digests do not match.',
        })
      );
      const rowA = createSafeElement('li', { className: 'digest-row' });
      rowA.append(
        createSafeElement('span', {
          className: 'digest-alg',
          text: `Original (${params.fileAName} · ${formatByteSize(params.sizeA)})`,
        }),
        createSafeElement('code', { className: 'digest-hex', text: params.hashA })
      );
      const rowB = createSafeElement('li', { className: 'digest-row' });
      rowB.append(
        createSafeElement('span', {
          className: 'digest-alg',
          text: `Comparison (${params.fileBName} · ${formatByteSize(params.sizeB)})`,
        }),
        createSafeElement('code', { className: 'digest-hex', text: params.hashB })
      );
      list.append(rowA, rowB);
    } else {
      resultEl.append(
        createSafeElement('p', {
          text: params.match
            ? `${params.fileName} (${formatByteSize(params.byteLength)}) matches the expected ${params.algorithm} checksum.`
            : `${params.fileName} (${formatByteSize(params.byteLength)}) does NOT match the expected ${params.algorithm} checksum.`,
        })
      );
      const rowExp = createSafeElement('li', { className: 'digest-row' });
      rowExp.append(
        createSafeElement('span', { className: 'digest-alg', text: 'Expected' }),
        createSafeElement('code', { className: 'digest-hex', text: params.expected })
      );
      const rowAct = createSafeElement('li', { className: 'digest-row' });
      rowAct.append(
        createSafeElement('span', { className: 'digest-alg', text: 'Actual' }),
        createSafeElement('code', { className: 'digest-hex', text: params.actual })
      );
      list.append(rowExp, rowAct);
    }
    resultEl.appendChild(list);

    const actions = createSafeElement('div', { className: 'result-actions' });
    actions.append(
      createCopyButton('Copy result', reportText, announce),
      createSafeElement('a', {
        className: 'primary',
        text: `Download ${downloadName}`,
        attrs: { href: activeDownloadUrl, download: downloadName },
      })
    );
    resultEl.appendChild(actions);
    resultEl.hidden = false;
  }

  function showSignKeygenResult(result) {
    if (!resultEl) return;
    revokeActiveDownloadUrl();
    const metadata = result.metadata ?? {};
    const publicKeyPem = metadata.publicKeyPem || '';
    const fingerprint = metadata.fingerprint || '';
    const publicUrl = createTrackedObjectUrl(
      new Blob([publicKeyPem], { type: 'text/plain;charset=utf-8' })
    );
    const privateUrl = createTrackedObjectUrl(
      new Blob([new Uint8Array(result.buffer)], { type: 'application/octet-stream' })
    );

    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-success';
    resultEl.setAttribute('role', 'status');
    resultEl.dataset.verdict = 'keypair-generated';
    resultEl.append(
      createSafeElement('strong', {
        className: 'verdict-heading',
        text: 'Signing key pair generated locally',
      }),
      createSafeElement('p', {
        text: `${metadata.algorithm || 'ECDSA P-256 / SHA-256'} · ${
          metadata.publicKeyFormat || 'SPKI PEM'
        } public key · ${
          metadata.privateKeyFormat || 'PKCS#8 encrypted inside CIPHEREX v1'
        }. Encrypted private key container: ${formatByteSize(result.buffer.byteLength)}.`,
      })
    );

    const fingerprintRow = createSafeElement('li', { className: 'digest-row' });
    fingerprintRow.append(
      createSafeElement('span', {
        className: 'digest-alg',
        text: 'Public key SHA-256 fingerprint (SPKI DER)',
      }),
      createSafeElement('code', {
        className: 'digest-hex',
        attrs: { id: 'sign-keypair-fingerprint' },
        text: fingerprint,
      }),
      createCopyButton('Copy fingerprint', fingerprint, announce)
    );
    const list = createSafeElement('ul', { className: 'digest-list' });
    list.appendChild(fingerprintRow);

    const actions = createSafeElement('div', { className: 'result-actions' });
    actions.append(
      createSafeElement('a', {
        className: 'primary',
        text: `Download public key (${PUBLIC_KEY_FILENAME})`,
        attrs: {
          id: 'sign-download-public-key',
          href: publicUrl,
          download: PUBLIC_KEY_FILENAME,
        },
      }),
      createSafeElement('a', {
        className: 'secondary',
        text: `Download encrypted private key (${ENCRYPTED_PRIVATE_KEY_FILENAME})`,
        attrs: {
          id: 'sign-download-private-key',
          href: privateUrl,
          download: ENCRYPTED_PRIVATE_KEY_FILENAME,
        },
      })
    );

    const warnings = createSafeElement('div', { className: 'sign-result-warnings' });
    warnings.append(
      createSafeElement('p', {
        text: 'Save both files now. If the encrypted private key or its password is lost, signing cannot be recovered—CIPHEREX cannot recover keys or passwords; regenerate a key pair instead.',
      }),
      createSafeElement('p', {
        text: 'The encrypted private key is a password-protected CIPHEREX v1 container. Decrypting it with the general File Decryption tool exposes the raw PKCS#8 private key. Private keys are never copied automatically, and JavaScript cannot guarantee physical RAM erasure.',
      }),
      createSafeElement('p', {
        text: 'The public key is not identity proof: verifiers must obtain it and confirm its fingerprint through an independent trusted channel.',
      })
    );

    resultEl.append(list, actions, warnings);
    resultEl.hidden = false;
  }

  function showSignatureVerifyResult({
    valid,
    fileName,
    fileSize,
    signatureBytes,
    fingerprint,
    downloadName,
  }) {
    if (!resultEl) return;
    revokeActiveDownloadUrl();
    const reportText = formatSignatureVerificationReport({
      valid,
      fileName,
      fileSize,
      fingerprint,
      signatureBytes,
    });
    const reportUrl = createTrackedObjectUrl(
      new Blob([reportText], { type: 'text/plain;charset=utf-8' })
    );

    resultEl.replaceChildren();
    resultEl.className = `work-result ${valid ? 'work-result-success' : 'work-result-error'}`;
    resultEl.setAttribute('role', 'status');
    resultEl.dataset.verdict = valid ? 'valid' : 'invalid';
    resultEl.append(
      createSafeElement('strong', {
        className: 'verdict-heading',
        text: valid
          ? 'VALID — Detached ECDSA signature verified'
          : 'INVALID — Detached signature does not match',
      }),
      createSafeElement('p', {
        text: valid
          ? 'The detached signature matches the exact original file bytes and the selected public key. This proves possession of the corresponding private key and integrity of the file bytes; it does not prove signer identity, ownership, or signing time.'
          : 'The signature is structurally valid but does NOT match the exact original file bytes and selected public key. The file, signature, or public key may differ or have been modified.',
      })
    );

    const list = createSafeElement('ul', { className: 'digest-list' });
    const addRow = (label, value, isCode = false) => {
      const row = createSafeElement('li', { className: 'digest-row' });
      row.appendChild(createSafeElement('span', { className: 'digest-alg', text: label }));
      row.appendChild(
        createSafeElement(isCode ? 'code' : 'span', {
          ...(isCode ? { className: 'digest-hex' } : {}),
          text: value,
        })
      );
      list.appendChild(row);
    };
    addRow(
      'Algorithm & format',
      'ECDSA P-256 / SHA-256 · Detached IEEE P1363 signature (64 bytes, raw r||s)'
    );
    addRow('Original file', `${fileName} · ${fileSize} bytes (${formatByteSize(fileSize)})`);
    addRow('Signature size', `${signatureBytes} bytes`);
    addRow('Public key SHA-256 fingerprint (SPKI DER)', fingerprint, true);

    const limitations = createSafeElement('p', {
      text: 'Limitations: VALID does not prove identity, ownership, key trustworthiness, or signing time. Trust the public key fingerprint only after verifying it through an independent trusted channel—never trust a key bundled with the file or signature as identity proof. Filenames, timestamps, and metadata are not authenticated unless included in the signed file bytes. Detached signatures do not encrypt or modify the original file. This is not an X.509, CMS, PAdES, OpenPGP, or certificate signature, and no certificate, trusted timestamp, identity verification, or legal guarantee is provided. This report contains no private key or password.',
    });

    const actions = createSafeElement('div', { className: 'result-actions' });
    actions.append(
      createCopyButton('Copy report', reportText, announce),
      createSafeElement('a', {
        className: 'primary',
        text: `Download ${downloadName}`,
        attrs: { id: 'sign-download-report', href: reportUrl, download: downloadName },
      })
    );

    resultEl.append(list, limitations, actions);
    resultEl.hidden = false;
  }

  function renderWorkspace(tool) {
    workspaceRenderToken += 1;
    cancelActiveOperation();
    activeDisposeFn?.();
    activeDisposeFn = null;
    activeOperationHandle = null;
    isProcessing = false;
    clearResultAndStage();
    state.setActiveTool(tool);

    const capability = getEngineCapability(tool);
    const isActiveTool = ACTIVE_TOOL_IDS.has(tool.id);
    const isPdfTool = tool.id === 'pdf-protect' || tool.id === 'pdf-unlock';
    const isMetadataTool = tool.id === 'metadata';
    const isSignTool = tool.id === 'sign';

    categoryEl.textContent = isActiveTool
      ? `${tool.category.toUpperCase()} / ${
          isMetadataTool
            ? 'LOCAL METADATA ENGINE'
            : isPdfTool
              ? 'CLIENT-SIDE QPDF WASM'
              : isSignTool
                ? 'CLIENT-SIDE ECDSA WEB CRYPTO'
                : 'CLIENT-SIDE WEB CRYPTO'
        }`
      : `${tool.category.toUpperCase()} / ENGINE UNAVAILABLE`;
    titleEl.textContent = tool.title;
    descEl.textContent = tool.description;
    statusBadgeEl.textContent = isActiveTool ? 'ACTIVE' : 'UNAVAILABLE';
    statusBadgeEl.className = `status${isActiveTool ? ' status-active' : ''}`;

    processBtn.textContent = tool.actionLabel;
    processBtn.disabled = true;
    processBtn.setAttribute('aria-disabled', 'true');
    if (cancelBtn) {
      cancelBtn.hidden = true;
      cancelBtn.disabled = false;
    }

    if (footnoteEl) {
      footnoteEl.textContent = isActiveTool
        ? 'Your original file is preserved locally. Passwords and file contents are never stored or transmitted.'
        : 'Only local file metadata (name, size, MIME type) is displayed. File contents are never read or transmitted.';
    }

    renderNotice(tool, capability);

    navEl.replaceChildren();
    for (const item of TOOLS) {
      const link = createSafeElement('a', {
        attrs: {
          href: `#tool/${item.id}`,
          'aria-current': item.id === tool.id ? 'page' : null,
        },
      });
      link.append(createToolIcon(item.icon), createSafeElement('span', { text: item.title }));
      navEl.appendChild(link);
    }

    formEl.replaceChildren();

    let fileListEl = null;
    let errorListEl = null;
    let dropZoneEl = null;

    if (
      tool.requiresFile &&
      tool.fileLimits &&
      tool.id !== 'archive' &&
      tool.id !== 'batch' &&
      tool.id !== 'sign'
    ) {
      const isMultiple = tool.fileLimits.maxFiles > 1;
      const acceptAttr = Array.isArray(tool.fileLimits.acceptExtensions)
        ? [...tool.fileLimits.acceptExtensions, ...(tool.fileLimits.acceptMimeTypes ?? [])].join(
            ','
          )
        : null;

      const dropZone = createSafeElement('label', {
        className: 'drop',
        attrs: { for: 'file-picker' },
      });
      dropZoneEl = dropZone;

      const fileInput = createSafeElement('input', {
        attrs: {
          id: 'file-picker',
          type: 'file',
          'aria-label': `Choose ${isMultiple ? 'files' : 'a file'} for ${tool.title}`,
          multiple: isMultiple ? '' : null,
          accept: acceptAttr,
        },
      });

      const limitSummary = `Max ${tool.fileLimits.maxFiles} ${
        isMultiple ? 'files' : 'file'
      } · up to ${formatByteSize(tool.fileLimits.maxFileSizeBytes)} each`;

      dropZone.append(
        createToolIcon(tool.icon),
        createSafeElement('strong', {
          text: `Drop ${isMultiple ? 'files' : 'a file'} here or choose locally`,
        }),
        fileInput,
        createSafeElement('small', { text: limitSummary })
      );

      errorListEl = createSafeElement('ul', {
        className: 'error-list',
        attrs: { role: 'alert', 'aria-live': 'assertive', hidden: '' },
      });

      fileListEl = createSafeElement('ul', {
        className: 'file-list',
        attrs: { 'aria-live': 'polite' },
      });

      const handleFiles = async (rawFiles) => {
        clearResultAndStage();
        const { validFiles, errors } = validateSelectedFiles(rawFiles, tool.fileLimits);
        state.setFiles(validFiles, errors);
        renderFileFeedback(fileListEl, errorListEl);

        if (isMetadataTool) {
          inspectedMetadata = null;
          if (metadataPanelEl) {
            metadataPanelEl.replaceChildren();
            metadataPanelEl.hidden = true;
          }
        }

        updateActionAvailability();

        if (errors.length > 0 && validFiles.length === 0) {
          announce(errors[0]);
          return;
        }

        if (validFiles.length > 0) {
          announce(`Selected ${validFiles.length} ${validFiles.length === 1 ? 'file' : 'files'}.`);
        }

        if (isMetadataTool && capability.available && validFiles.length === 1) {
          await runMetadataInspection(validFiles[0]);
        }

        if (tool.id === 'redact' && redactionControls && capability.available) {
          redactionControls.dispose();
          if (validFiles.length === 1) {
            try {
              setOperationActive(true);
              const info = await redactionControls.loadFile(validFiles[0].fileRef);
              announce(
                info.format === 'pdf'
                  ? `Loaded ${info.pageCount}-page PDF for permanent redaction.`
                  : `Loaded ${info.width}Ã—${info.height} image for permanent redaction.`
              );
            } catch (err) {
              const msg = err?.userMessage || 'Failed to load file for redaction.';
              showErrorResult(msg);
              announce(msg);
            } finally {
              updateActionAvailability();
              setOperationActive(false);
            }
          }
        }
      };

      fileInput.addEventListener('change', () => {
        handleFiles(fileInput.files);
      });

      dropZone.addEventListener('dragover', (event) => {
        event.preventDefault();
        dropZone.classList.add('is-dragover');
      });

      dropZone.addEventListener('dragleave', () => {
        dropZone.classList.remove('is-dragover');
      });

      dropZone.addEventListener('drop', (event) => {
        event.preventDefault();
        dropZone.classList.remove('is-dragover');
        if (event.dataTransfer?.files) {
          handleFiles(event.dataTransfer.files);
        }
      });

      formEl.append(dropZone, errorListEl, fileListEl);
      renderFileFeedback(fileListEl, errorListEl);
    }

    const fieldGrid = createSafeElement('div', { className: 'field-grid' });
    let passwordInput = null;
    let confirmInput = null;
    let ownerPasswordInput = null;
    let strengthEl = null;
    let matchEl = null;
    let ownerHintEl = null;
    let authCheckbox = null;
    let permissionBoxes = null;
    let metadataPanelEl = null;
    let inspectedMetadata = null;
    let hashControls = null;
    let integrityControls = null;
    let passwordControls = null;
    let archiveControls = null;
    let batchControls = null;
    let redactionControls = null;
    let signatureControls = null;

    if (isMetadataTool) {
      metadataPanelEl = createSafeElement('section', {
        className: 'metadata-panel',
        attrs: { id: 'metadata-panel', 'aria-live': 'polite', hidden: '' },
      });
      formEl.appendChild(metadataPanelEl);
    }

    function renderMetadataPanel(meta) {
      if (!metadataPanelEl) return;
      metadataPanelEl.replaceChildren();

      const dimOrPages =
        meta.format === 'pdf'
          ? `${meta.pageCount} ${meta.pageCount === 1 ? 'page' : 'pages'}`
          : `${meta.width} × ${meta.height}`;
      metadataPanelEl.appendChild(
        createSafeElement('h3', {
          text: `Detected Metadata (${String(meta.format).toUpperCase()} · ${dimOrPages})`,
        })
      );

      if (Array.isArray(meta.detected) && meta.detected.length > 0) {
        const list = createSafeElement('ul', { className: 'metadata-list' });
        for (const item of meta.detected) {
          list.appendChild(
            createSafeElement('li', {
              text: `[${item.category}] ${item.key}: ${item.value}`,
            })
          );
        }
        metadataPanelEl.appendChild(list);
      } else {
        metadataPanelEl.appendChild(
          createSafeElement('p', {
            className: 'metadata-disclosure',
            text: 'No supported metadata fields detected.',
          })
        );
      }

      if (Array.isArray(meta.retained) && meta.retained.length > 0) {
        metadataPanelEl.appendChild(
          createSafeElement('p', {
            className: 'metadata-disclosure',
            text: `Retained: ${meta.retained.join('; ')}.`,
          })
        );
      }
      if (Array.isArray(meta.unsupported) && meta.unsupported.length > 0) {
        metadataPanelEl.appendChild(
          createSafeElement('p', {
            className: 'metadata-disclosure',
            text: `Unsupported: ${meta.unsupported.join('; ')}.`,
          })
        );
      }
      if (Array.isArray(meta.uninspected) && meta.uninspected.length > 0) {
        metadataPanelEl.appendChild(
          createSafeElement('p', {
            className: 'metadata-disclosure',
            text: `Not inspected/removed: ${meta.uninspected.join('; ')}.`,
          })
        );
      }

      if (meta.orientationRetained) {
        metadataPanelEl.appendChild(
          createSafeElement('p', {
            className: 'metadata-disclosure',
            text: `EXIF Orientation=${meta.orientationValue} detected. A minimal orientation-only EXIF tag (no camera, GPS, or dates) will be retained to preserve visual appearance without re-encoding pixels.`,
          })
        );
      }

      metadataPanelEl.hidden = false;
    }

    async function runMetadataInspection(fileEntry) {
      const renderToken = workspaceRenderToken;
      isProcessing = true;
      setOperationActive(true);
      updateActionAvailability();
      if (cancelBtn) cancelBtn.hidden = false;
      if (stageEl) {
        stageEl.textContent = STAGE_LABELS.inspecting;
        stageEl.hidden = false;
      }

      const handle = executeSecurityOperation(
        { ...tool, id: 'metadata-inspect' },
        {
          file: fileEntry.fileRef,
          onStage: (stage) => {
            if (renderToken !== workspaceRenderToken) return;
            if (stageEl) {
              stageEl.textContent = STAGE_LABELS[stage] || 'Inspecting metadata…';
              stageEl.hidden = false;
            }
          },
        }
      );
      activeOperationHandle = handle;

      try {
        const res = await handle.promise;
        if (renderToken !== workspaceRenderToken) return;
        inspectedMetadata = res.metadata;
        renderMetadataPanel(res.metadata);
        announce(`Detected ${res.metadata?.detected?.length ?? 0} metadata entries.`);
      } catch (error) {
        if (renderToken !== workspaceRenderToken) return;
        inspectedMetadata = null;
        const msg =
          error && typeof error.userMessage === 'string'
            ? error.userMessage
            : 'Metadata inspection failed.';
        showErrorResult(msg);
        announce(msg);
      } finally {
        if (renderToken === workspaceRenderToken) {
          isProcessing = false;
          activeOperationHandle = null;
          if (cancelBtn) cancelBtn.hidden = true;
          if (stageEl) stageEl.hidden = true;
          updateActionAvailability();
        }
        setOperationActive(false);
      }
    }

    function updateActionAvailability() {
      if (!isActiveTool || !capability.available || isProcessing) {
        processBtn.disabled = true;
        processBtn.setAttribute('aria-disabled', 'true');
        return;
      }

      const { selectedFiles } = state.getState();
      const hasFile = selectedFiles.length === 1 && Boolean(selectedFiles[0]?.fileRef);

      if (isMetadataTool) {
        const canRun = hasFile && Boolean(inspectedMetadata);
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'hash' && hashControls) {
        const hasAlgs = hashControls.getSelectedAlgorithms().length > 0;
        const inputOk =
          hashControls.getMode() === 'text' ? hashControls.isTextWithinLimit() : hasFile;
        const canRun = hasAlgs && inputOk;
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'integrity' && integrityControls) {
        const modeOk =
          integrityControls.getMode() === 'compare'
            ? Boolean(integrityControls.getComparisonFile()?.fileRef)
            : integrityControls.isChecksumValid();
        const canRun = hasFile && modeOk;
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'password' && passwordControls) {
        const canRun = passwordControls.isValid();
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'archive' && archiveControls) {
        const canRun = archiveControls.isValid();
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'batch' && batchControls) {
        const canRun = batchControls.isValid();
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'redact' && redactionControls) {
        const canRun = hasFile && redactionControls.isValid();
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      if (tool.id === 'sign' && signatureControls) {
        const canRun = signatureControls.isValid();
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }
      const pw = passwordInput?.value ?? '';

      if (tool.id === 'pdf-unlock') {
        const pwByteLen = textEncoder.encode(pw).byteLength;
        const canRun =
          hasFile && Boolean(authCheckbox?.checked) && pwByteLen <= MAX_PDF_PASSWORD_BYTES;
        processBtn.disabled = !canRun;
        processBtn.setAttribute('aria-disabled', String(!canRun));
        return;
      }

      const hasPassword = pw.length > 0;
      const matches = tool.id === 'decrypt' || pw === (confirmInput?.value ?? '');
      let withinPdfLimit = true;
      if (tool.id === 'pdf-protect') {
        const ownerPw = ownerPasswordInput?.value ?? '';
        withinPdfLimit =
          textEncoder.encode(pw).byteLength <= MAX_PDF_PASSWORD_BYTES &&
          textEncoder.encode(ownerPw).byteLength <= MAX_PDF_PASSWORD_BYTES;
      }

      const canRun = hasFile && hasPassword && matches && withinPdfLimit;
      processBtn.disabled = !canRun;
      processBtn.setAttribute('aria-disabled', String(!canRun));
    }

    if (tool.id === 'hash' && capability.available) {
      hashControls = createHashGeneratorControls({
        dropZone: dropZoneEl,
        fileListEl,
        errorListEl,
        onChange: () => {
          clearResultAndStage();
          updateActionAvailability();
        },
      });
      formEl.prepend(hashControls.modeBar);
      formEl.append(hashControls.textWrap, hashControls.algFieldset);
    } else if (tool.id === 'integrity' && capability.available) {
      integrityControls = createIntegrityControls({
        validateFiles: validateSelectedFiles,
        fileLimits: tool.fileLimits,
        onChange: updateActionAvailability,
        announce,
        clearResult: clearResultAndStage,
      });
      formEl.prepend(integrityControls.modeBar);
      formEl.append(
        integrityControls.algWrap,
        integrityControls.checksumWrap,
        integrityControls.compareWrap
      );
    } else if (tool.id === 'password' && capability.available) {
      const runPasswordGeneration = () => {
        clearResultAndStage();
        try {
          const generated = generatePasswords(passwordControls.getConfig());
          passwordControls.renderPasswordResults(resultEl, generated);
          announce(
            `Generated ${generated.passwords.length} ${generated.passwords.length === 1 ? 'password' : 'passwords'}.`
          );
        } catch (err) {
          const msg = err?.userMessage || 'Password generation failed.';
          showErrorResult(msg);
          announce(msg);
        }
      };
      passwordControls = createPasswordGeneratorControls({
        onChange: updateActionAvailability,
        onRegenerate: runPasswordGeneration,
        onClear: () => {
          clearResultAndStage();
          announce('Generated passwords cleared.');
        },
        announce,
      });
      formEl.appendChild(passwordControls.wrap);
    } else if (tool.id === 'archive' && capability.available) {
      archiveControls = createArchiveWorkspaceControls({
        createPasswordField: createActivePasswordField,
        onModeChange: (nextMode) => {
          processBtn.textContent = nextMode === 'create' ? 'Create archive' : 'Open archive';
        },
        onFilesChange: () => {},
        onValidationChange: updateActionAvailability,
        clearResult: clearResultAndStage,
        announce,
      });
      activeDisposeFn = archiveControls.dispose;
      formEl.append(
        archiveControls.modeBar,
        archiveControls.dropZone,
        archiveControls.errorListEl,
        archiveControls.fileListEl,
        archiveControls.sizeSummaryEl,
        archiveControls.fieldGrid
      );
    } else if (tool.id === 'batch' && capability.available) {
      batchControls = createBatchWorkspaceControls({
        createPasswordField: createActivePasswordField,
        executeOp: executeSecurityOperation,
        onValidationChange: updateActionAvailability,
        clearResult: clearResultAndStage,
        announce,
      });
      activeDisposeFn = batchControls.dispose;
      const renderToken = workspaceRenderToken;
      batchControls.retryBtn.addEventListener('click', () => {
        batchControls.runQueue({
          onlyRetry: true,
          resultEl,
          cancelBtn,
          onDone: updateActionAvailability,
          isStillActive: () => renderToken === workspaceRenderToken,
        });
      });
      formEl.append(
        batchControls.opWrap,
        batchControls.settingsBox,
        batchControls.dropZone,
        batchControls.errorListEl,
        batchControls.progressEl,
        batchControls.queueListEl,
        batchControls.batchActions
      );
    } else if (tool.id === 'redact' && capability.available) {
      redactionControls = createRedactionWorkspaceControls({
        onValidationChange: updateActionAvailability,
        clearResult: clearResultAndStage,
        announce,
      });
      activeDisposeFn = redactionControls.dispose;
      formEl.appendChild(redactionControls.editorWrap);
    } else if (tool.id === 'sign' && capability.available) {
      signatureControls = createSignatureWorkspaceControls({
        createPasswordField: createActivePasswordField,
        fileLimits: tool.fileLimits,
        inspectPublicKey: async (publicKeyFile) => {
          const handle = executeSecurityOperation(
            { ...tool, id: 'sign-inspect-public-key' },
            { publicKey: publicKeyFile }
          );
          const result = await handle.promise;
          return result.metadata ?? {};
        },
        onModeChange: (nextMode) => {
          processBtn.textContent = signatureControls.getModeLabel(nextMode);
        },
        onChange: updateActionAvailability,
        clearResult: clearResultAndStage,
        announce,
      });
      activeDisposeFn = signatureControls.dispose;
      formEl.appendChild(signatureControls.wrap);
    } else {
      for (const field of tool.fields) {
        if (isActiveTool && capability.available && field.type === 'password') {
          const isCreation = tool.id === 'encrypt' || tool.id === 'pdf-protect';
          const autocompleteMode = isCreation ? 'new-password' : 'current-password';
          const placeholder =
            field.id === 'owner-password'
              ? 'Leave blank for secure random owner password'
              : tool.id === 'pdf-unlock'
                ? 'Leave blank if only owner restrictions exist'
                : 'Enter password or passphrase';

          const { wrap, input } = createActivePasswordField(field, autocompleteMode, placeholder);

          if (field.id === 'password') {
            passwordInput = input;
            if (isCreation) {
              strengthEl = createSafeElement('small', {
                className: 'field-hint',
                text: 'Enter a non-empty password or passphrase.',
              });
              wrap.appendChild(strengthEl);
            }
          } else if (field.id === 'confirm-password') {
            confirmInput = input;
            matchEl = createSafeElement('small', { className: 'field-hint', text: '' });
            wrap.appendChild(matchEl);
          } else if (field.id === 'owner-password') {
            ownerPasswordInput = input;
            ownerHintEl = createSafeElement('small', {
              className: 'field-hint',
              text: 'Optional. If blank, a random 32-character owner password is generated.',
            });
            wrap.appendChild(ownerHintEl);
          }

          input.addEventListener('input', () => {
            if (isCreation && strengthEl && passwordInput) {
              const pwBytes = textEncoder.encode(passwordInput.value).byteLength;
              if (tool.id === 'pdf-protect' && pwBytes > MAX_PDF_PASSWORD_BYTES) {
                strengthEl.textContent = `Exceeds ${MAX_PDF_PASSWORD_BYTES}-byte PDF R=6 limit (${pwBytes} bytes).`;
                strengthEl.dataset.strength = 'weak';
              } else {
                const strength = evaluatePasswordStrength(passwordInput.value);
                strengthEl.textContent = strength.label;
                strengthEl.dataset.strength = strength.level;
              }
            }
            if (isCreation && matchEl && passwordInput && confirmInput) {
              if (!confirmInput.value) {
                matchEl.textContent = '';
                matchEl.dataset.match = '';
              } else if (passwordInput.value === confirmInput.value) {
                matchEl.textContent = 'Passwords match.';
                matchEl.dataset.match = 'ok';
              } else {
                matchEl.textContent = 'Passwords do not match.';
                matchEl.dataset.match = 'mismatch';
              }
            }
            if (tool.id === 'pdf-protect' && ownerHintEl && ownerPasswordInput) {
              const ownerBytes = textEncoder.encode(ownerPasswordInput.value).byteLength;
              if (ownerBytes > MAX_PDF_PASSWORD_BYTES) {
                ownerHintEl.textContent = `Owner password exceeds ${MAX_PDF_PASSWORD_BYTES}-byte limit (${ownerBytes} bytes).`;
                ownerHintEl.dataset.strength = 'weak';
              } else {
                ownerHintEl.textContent =
                  'Optional. If blank, a random 32-character owner password is generated.';
                ownerHintEl.dataset.strength = '';
              }
            }
            updateActionAvailability();
          });

          fieldGrid.appendChild(wrap);
        } else {
          fieldGrid.appendChild(createDisabledField(field));
        }
      }

      formEl.appendChild(fieldGrid);
    }

    if (tool.id === 'pdf-protect' && capability.available) {
      const perms = createPdfPermissionsFieldset();
      permissionBoxes = perms.checkboxes;
      formEl.appendChild(perms.fieldset);
    }

    if (tool.id === 'pdf-unlock' && capability.available) {
      const authWrap = createSafeElement('label', {
        className: 'check-row auth-confirm',
        attrs: { for: 'field-auth-confirm' },
      });
      authCheckbox = createSafeElement('input', {
        attrs: { id: 'field-auth-confirm', type: 'checkbox' },
      });
      authCheckbox.addEventListener('change', updateActionAvailability);
      authWrap.append(
        authCheckbox,
        createSafeElement('span', {
          text: 'I confirm that I own this document or am authorized to remove its protection.',
        })
      );
      formEl.appendChild(authWrap);
    }

    const handleProcessClick = async () => {
      if (!isActiveTool || !capability.available || isProcessing) {
        return;
      }

      if (tool.id === 'password' && passwordControls) {
        clearResultAndStage();
        try {
          const generated = generatePasswords(passwordControls.getConfig());
          passwordControls.renderPasswordResults(resultEl, generated);
          announce(
            `Generated ${generated.passwords.length} ${generated.passwords.length === 1 ? 'password' : 'passwords'}.`
          );
        } catch (err) {
          const msg = err?.userMessage || 'Password generation failed.';
          showErrorResult(msg);
          announce(msg);
        }
        return;
      }

      if (tool.id === 'batch' && batchControls) {
        const renderToken = workspaceRenderToken;
        await batchControls.runQueue({
          onlyRetry: false,
          resultEl,
          cancelBtn,
          onDone: updateActionAvailability,
          isStillActive: () => renderToken === workspaceRenderToken,
        });
        return;
      }

      if (tool.id === 'archive' && archiveControls) {
        const mode = archiveControls.getMode();
        const pw = archiveControls.getPassword();
        if (!archiveControls.isValid()) return;
        clearResultAndStage();
        isProcessing = true;
        updateActionAvailability();
        if (cancelBtn) cancelBtn.hidden = false;
        if (stageEl) {
          stageEl.textContent = STAGE_LABELS.reading;
          stageEl.hidden = false;
        }
        const renderToken = workspaceRenderToken;
        const opTool = {
          ...tool,
          id: mode === 'create' ? 'archive-create' : 'archive-open',
        };
        const handle = executeSecurityOperation(opTool, {
          file: mode === 'open' ? archiveControls.getOpenFile()?.fileRef : null,
          files:
            mode === 'create'
              ? archiveControls.getCreateEntries().map((e) => ({ name: e.name, file: e.fileRef }))
              : null,
          password: pw,
          onStage: (stage) => {
            if (renderToken !== workspaceRenderToken) return;
            if (stageEl) {
              stageEl.textContent = STAGE_LABELS[stage] || 'Processing locally…';
              stageEl.hidden = false;
            }
          },
        });
        activeOperationHandle = handle;
        try {
          const result = await handle.promise;
          if (renderToken !== workspaceRenderToken) return;
          if (mode === 'create') {
            showDownloadResult({
              title: 'Secure archive created',
              detail: `Encrypted ${result.metadata?.entryCount ?? 0} files (${formatByteSize(result.metadata?.totalRawBytes ?? 0)}) into archive.cipherex (${formatByteSize(result.buffer.byteLength)}).`,
              filename: 'archive.cipherex',
              buffer: result.buffer,
            });
            announce('Secure archive ready for download as archive.cipherex.');
          } else {
            archiveControls.renderExtractedEntries(resultEl, {
              zipBuffer: result.buffer,
              entries: result.metadata?.entries ?? [],
            });
            announce(`Extracted ${result.metadata?.entries?.length ?? 0} files from archive.`);
          }
        } catch (err) {
          if (renderToken !== workspaceRenderToken) return;
          const msg = err?.userMessage || 'Secure archive operation failed.';
          showErrorResult(msg);
          announce(msg);
        } finally {
          archiveControls.clearPasswords();
          if (renderToken === workspaceRenderToken) {
            isProcessing = false;
            activeOperationHandle = null;
            if (cancelBtn) cancelBtn.hidden = true;
            if (stageEl) stageEl.hidden = true;
            updateActionAvailability();
          }
        }
        return;
      }

      if (tool.id === 'redact' && redactionControls) {
        if (!redactionControls.isValid()) return;
        clearResultAndStage();
        isProcessing = true;
        updateActionAvailability();
        if (cancelBtn) cancelBtn.hidden = false;
        if (stageEl) {
          stageEl.textContent = 'Applying permanent pixel redaction…';
          stageEl.hidden = false;
        }
        const renderToken = workspaceRenderToken;
        try {
          const res = await redactionControls.exportRedacted((st) => {
            if (renderToken !== workspaceRenderToken) return;
            if (stageEl) {
              stageEl.textContent = STAGE_LABELS[st] || `Processing (${st})…`;
              stageEl.hidden = false;
            }
          });
          if (renderToken !== workspaceRenderToken) return;
          const selectedEntry = state.getState().selectedFiles[0];
          const clean = sanitizeFilename(selectedEntry?.displayName || 'document');
          const dot = clean.lastIndexOf('.');
          const stem = dot > 0 ? clean.slice(0, dot) : clean;
          const outName = `${stem || 'document'}-redacted.${res.format === 'pdf' ? 'pdf' : 'png'}`;
          showDownloadResult({
            title: 'Permanent redaction complete',
            detail:
              res.format === 'pdf'
                ? `Reconstructed ${res.pageCount}-page image-only PDF (${formatByteSize(res.outputBytes.byteLength)}) with ${redactionControls.getRectCount()} redacted regions.`
                : `Encoded new sanitized PNG (${res.width}×${res.height}, ${formatByteSize(res.outputBytes.byteLength)}) with ${redactionControls.getRectCount()} redacted regions.`,
            filename: outName,
            buffer: res.outputBytes.buffer,
          });
          announce(`Sanitized file ready for download as ${outName}.`);
        } catch (err) {
          if (renderToken !== workspaceRenderToken) return;
          const msg = err?.userMessage || 'Permanent redaction failed.';
          showErrorResult(msg);
          announce(msg);
        } finally {
          if (renderToken === workspaceRenderToken) {
            isProcessing = false;
            if (cancelBtn) cancelBtn.hidden = true;
            if (stageEl) stageEl.hidden = true;
            updateActionAvailability();
          }
        }
        return;
      }

      if (tool.id === 'sign' && signatureControls) {
        if (!signatureControls.isValid()) return;
        const signMode = signatureControls.getMode();
        const keygenPassword = signatureControls.getKeygenPassword();
        const signRequest = signMode === 'sign' ? signatureControls.getSignRequest() : null;
        const verifyRequest = signMode === 'verify' ? signatureControls.getVerifyRequest() : null;

        clearResultAndStage();
        isProcessing = true;
        updateActionAvailability();
        if (cancelBtn) cancelBtn.hidden = false;
        if (stageEl) {
          stageEl.textContent =
            signMode === 'keygen'
              ? STAGE_LABELS['generating-key']
              : signMode === 'sign'
                ? STAGE_LABELS['reading-key']
                : STAGE_LABELS['reading-key'];
          stageEl.hidden = false;
        }

        const renderToken = workspaceRenderToken;
        const opTool = {
          ...tool,
          id:
            signMode === 'keygen'
              ? 'sign-keygen'
              : signMode === 'sign'
                ? 'sign-sign'
                : 'sign-verify',
        };
        const handle = executeSecurityOperation(opTool, {
          file:
            signMode === 'sign'
              ? signRequest.file
              : signMode === 'verify'
                ? verifyRequest.file
                : null,
          password:
            signMode === 'keygen'
              ? keygenPassword
              : signMode === 'sign'
                ? signRequest.password
                : '',
          privateKeyContainer: signMode === 'sign' ? signRequest.privateKeyContainer : null,
          signature: signMode === 'verify' ? verifyRequest.signature : null,
          publicKey: signMode === 'verify' ? verifyRequest.publicKey : null,
          onStage: (stage) => {
            if (renderToken !== workspaceRenderToken) return;
            if (stageEl) {
              stageEl.textContent = STAGE_LABELS[stage] || 'Processing locally…';
              stageEl.hidden = false;
            }
          },
        });
        activeOperationHandle = handle;

        try {
          const result = await handle.promise;
          if (renderToken !== workspaceRenderToken || signatureControls.getMode() !== signMode) {
            return;
          }
          if (signMode === 'keygen') {
            signatureControls.markKeyPairGenerated();
            showSignKeygenResult(result);
            announce(
              'Signing key pair generated locally. Download both key files and store them safely.'
            );
          } else if (signMode === 'sign') {
            const outputName = buildSignatureFilename(signRequest.fileName);
            const signedBytes = result.metadata?.fileBytes ?? signRequest.fileSize;
            showDownloadResult({
              title: 'Detached signature created',
              detail: `ECDSA P-256 / SHA-256 signature over the exact original file bytes (${formatByteSize(signedBytes)}). 64-byte IEEE P1363 .sig. The original file was not modified or encrypted; keep the .sig with the original file and share your public key separately.`,
              filename: outputName,
              buffer: result.buffer,
            });
            announce(`Detached signature ready for download as ${outputName}.`);
          } else {
            const metadata = result.metadata ?? {};
            const reportName = buildTextReportFilename(
              verifyRequest.fileName,
              'signature-verification-report'
            );
            showSignatureVerifyResult({
              valid: Boolean(metadata.valid),
              fileName: verifyRequest.fileName,
              fileSize: metadata.fileBytes ?? verifyRequest.fileSize,
              signatureBytes: metadata.signatureBytes ?? verifyRequest.signatureSize,
              fingerprint: metadata.fingerprint ?? verifyRequest.publicKeyFingerprint,
              downloadName: reportName,
            });
            announce(
              metadata.valid
                ? 'Signature verification result: VALID.'
                : 'Signature verification result: INVALID.'
            );
          }
        } catch (error) {
          if (renderToken !== workspaceRenderToken || signatureControls.getMode() !== signMode) {
            return;
          }
          const message =
            error && typeof error.userMessage === 'string'
              ? error.userMessage
              : 'Digital signature operation failed.';
          showErrorResult(message);
          announce(message);
        } finally {
          signatureControls.clearPasswords();
          if (renderToken === workspaceRenderToken) {
            isProcessing = false;
            activeOperationHandle = null;
            if (cancelBtn) cancelBtn.hidden = true;
            if (stageEl) stageEl.hidden = true;
            updateActionAvailability();
          }
        }
        return;
      }

      const { selectedFiles } = state.getState();
      const fileEntry = selectedFiles[0];
      const pw = passwordInput?.value ?? '';
      const ownerPw = ownerPasswordInput?.value ?? '';

      const isHashInputText = tool.id === 'hash' && hashControls?.getMode() === 'text';
      if (!isHashInputText && !fileEntry?.fileRef) {
        return;
      }
      if (
        tool.id !== 'pdf-unlock' &&
        tool.id !== 'metadata' &&
        tool.id !== 'hash' &&
        tool.id !== 'integrity' &&
        pw.length === 0
      ) {
        return;
      }
      if (
        (tool.id === 'encrypt' || tool.id === 'pdf-protect') &&
        pw !== (confirmInput?.value ?? '')
      ) {
        showErrorResult('Passwords do not match.');
        return;
      }

      clearResultAndStage();
      isProcessing = true;
      updateActionAvailability();
      if (cancelBtn) {
        cancelBtn.hidden = false;
      }
      if (stageEl) {
        stageEl.textContent = STAGE_LABELS.reading;
        stageEl.hidden = false;
      }

      const permissions =
        tool.id === 'pdf-protect' && permissionBoxes
          ? {
              print: permissionBoxes['perm-print'].checked,
              extract: permissionBoxes['perm-extract'].checked,
              modify: permissionBoxes['perm-modify'].checked,
              annotate: permissionBoxes['perm-annotate'].checked,
            }
          : null;

      const renderToken = workspaceRenderToken;
      const opTool = tool.id === 'metadata' ? { ...tool, id: 'metadata-remove' } : tool;
      const opOptions = {
        file: isHashInputText ? null : fileEntry?.fileRef,
        password: pw,
        ownerPassword: ownerPw,
        permissions,
        onStage: (stage) => {
          if (renderToken !== workspaceRenderToken) {
            return;
          }
          if (stageEl) {
            stageEl.textContent = STAGE_LABELS[stage] || 'Processing locally…';
            stageEl.hidden = false;
          }
        },
      };
      if (tool.id === 'hash' && hashControls) {
        opOptions.mode = hashControls.getMode();
        opOptions.text = hashControls.getText();
        opOptions.algorithms = hashControls.getSelectedAlgorithms();
      } else if (tool.id === 'integrity' && integrityControls) {
        opOptions.mode = integrityControls.getMode();
        opOptions.algorithm = integrityControls.getAlgorithm();
        opOptions.expectedChecksum = integrityControls.getExpectedChecksum();
        opOptions.comparisonFile = integrityControls.getComparisonFile()?.fileRef ?? null;
      }
      const handle = executeSecurityOperation(opTool, opOptions);
      activeOperationHandle = handle;

      try {
        const result = await handle.promise;
        if (renderToken !== workspaceRenderToken) {
          return;
        }
        if (tool.id === 'encrypt') {
          showDownloadResult({
            title: 'Encryption complete',
            detail: `Encrypted container size: ${formatByteSize(result.buffer.byteLength)}. Original filename is stored inside the encrypted payload.`,
            filename: 'encrypted-file.cipherex',
            buffer: result.buffer,
          });
          announce('File encrypted and ready for download.');
        } else if (tool.id === 'decrypt') {
          const safeName = sanitizeFilename(result.metadata?.name || 'restored-file');
          showDownloadResult({
            title: 'Decryption & verification complete',
            detail: `Restored file: ${safeName} (${formatByteSize(result.buffer.byteLength)}).`,
            filename: safeName,
            buffer: result.buffer,
          });
          announce(`File decrypted as ${safeName}.`);
        } else if (tool.id === 'pdf-protect') {
          const outName = buildPdfOutputName(fileEntry.displayName, 'protected');
          showDownloadResult({
            title: 'PDF protection & verification complete',
            detail: `Protected PDF (${result.metadata?.pageCount ?? '?'} pages, AES-256 Revision 6): ${outName} (${formatByteSize(result.buffer.byteLength)}).`,
            filename: outName,
            buffer: result.buffer,
          });
          announce(`Protected PDF ready for download as ${outName}.`);
        } else if (tool.id === 'pdf-unlock') {
          const outName = buildPdfOutputName(fileEntry.displayName, 'unlocked');
          showDownloadResult({
            title: 'PDF unlocked & verified',
            detail: `Unlocked PDF (${result.metadata?.pageCount ?? '?'} pages): ${outName} (${formatByteSize(result.buffer.byteLength)}).`,
            filename: outName,
            buffer: result.buffer,
          });
          announce(`Unlocked PDF ready for download as ${outName}.`);
        } else if (tool.id === 'metadata') {
          const outName = buildCleanedFilename(fileEntry.displayName, result.metadata?.format);
          const beforeSize = formatByteSize(fileEntry.size);
          const afterSize = formatByteSize(result.buffer.byteLength);
          const removedText =
            Array.isArray(result.metadata?.removed) && result.metadata.removed.length > 0
              ? result.metadata.removed.join(', ')
              : 'None';
          const retainedText =
            Array.isArray(result.metadata?.retained) && result.metadata.retained.length > 0
              ? result.metadata.retained.join(', ')
              : 'Image/document data';
          showDownloadResult({
            title: 'Metadata removal complete',
            detail: `Before: ${beforeSize} (${result.metadata?.beforeDetectedCount ?? 0} metadata entries) → After: ${afterSize} (${result.metadata?.afterDetectedCount ?? 0} remaining). Removed: ${removedText}. Retained: ${retainedText}.`,
            filename: outName,
            buffer: result.buffer,
          });
          announce(`Cleaned file ready for download as ${outName}.`);
        } else if (tool.id === 'hash') {
          const isText = result.metadata?.mode === 'text';
          const sourceLabel = isText ? 'UTF-8 Text Input' : fileEntry.displayName;
          const downloadName = buildTextReportFilename(
            isText ? 'text-input' : fileEntry.displayName,
            'checksums'
          );
          showHashResult({
            sourceLabel,
            byteLength: result.metadata?.byteLength ?? 0,
            digests: result.metadata?.digests ?? [],
            downloadName,
          });
          announce(`Generated ${result.metadata?.digests?.length ?? 0} cryptographic digests.`);
        } else if (tool.id === 'integrity') {
          const m = result.metadata;
          if (m?.mode === 'compare') {
            showIntegrityResult({
              mode: 'compare',
              match: Boolean(m.match),
              algorithm: m.algorithm,
              fileAName: fileEntry.displayName,
              fileBName: integrityControls?.getComparisonFile()?.displayName || 'comparison-file',
              sizeA: m.sizeA,
              sizeB: m.sizeB,
              hashA: m.hashA,
              hashB: m.hashB,
            });
          } else {
            showIntegrityResult({
              mode: 'checksum',
              match: Boolean(m?.match),
              algorithm: m?.algorithm,
              fileName: fileEntry.displayName,
              byteLength: m?.byteLength ?? fileEntry.size,
              expected: m?.expected,
              actual: m?.actual,
            });
          }
          announce(
            m?.match
              ? 'Integrity verification passed: checksums match.'
              : 'Integrity verification mismatch: checksums do not match.'
          );
        }
      } catch (error) {
        if (renderToken !== workspaceRenderToken) {
          return;
        }
        const message =
          error && typeof error.userMessage === 'string'
            ? error.userMessage
            : 'Security operation failed.';
        showErrorResult(message);
        announce(message);
      } finally {
        if (passwordInput) passwordInput.value = '';
        if (confirmInput) confirmInput.value = '';
        if (ownerPasswordInput) ownerPasswordInput.value = '';
        if (renderToken === workspaceRenderToken) {
          if (strengthEl) {
            strengthEl.textContent = 'Enter a non-empty password or passphrase.';
            strengthEl.dataset.strength = 'empty';
          }
          if (matchEl) {
            matchEl.textContent = '';
            matchEl.dataset.match = '';
          }
          isProcessing = false;
          activeOperationHandle = null;
          if (cancelBtn) {
            cancelBtn.hidden = true;
          }
          if (stageEl) {
            stageEl.hidden = true;
          }
          updateActionAvailability();
        }
      }
    };

    processBtn.onclick = async () => {
      setOperationActive(true);
      try {
        await handleProcessClick();
      } finally {
        setOperationActive(false);
      }
    };

    if (cancelBtn) {
      cancelBtn.onclick = () => {
        if (redactionControls) {
          redactionControls.cancelExport();
        }
        if (batchControls?.isRunning()) {
          batchControls.cancelBatch();
          setOperationActive(false);
          return;
        }
        if (activeOperationHandle) {
          activeOperationHandle.cancel();
        }
        setOperationActive(false);
      };
    }

    updateActionAvailability();
  }

  resetBtn.addEventListener('click', () => {
    const { activeTool } = state.getState();
    if (!activeTool) {
      return;
    }
    cancelActiveOperation();
    state.resetWorkspace();
    renderWorkspace(activeTool);
    announce(`${activeTool.title} workspace reset.`);
  });

  return { renderWorkspace };
}
