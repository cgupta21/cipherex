import {
  ALLOWED_HASH_ALGORITHMS,
  HASH_ALGORITHMS,
  MAX_HASH_TEXT_BYTES,
  validateExpectedChecksum,
} from '../hash/hash-engine.js';
import { createSafeElement, formatByteSize, sanitizeFilename } from '../security/guards.js';

const textEncoder = new TextEncoder();

/**
 * Format digest list into a standard checksums text file.
 * @param {object} params
 * @param {string} params.sourceLabel
 * @param {number} params.byteLength
 * @param {Array<{ algorithm: string, hex: string }>} params.digests
 * @returns {string}
 */
export function formatChecksumsText({ sourceLabel, byteLength, digests }) {
  const lines = [
    'CIPHEREX Cryptographic Digest Report',
    `Source: ${sourceLabel}`,
    `Size: ${byteLength} bytes (${formatByteSize(byteLength)})`,
    '',
  ];
  for (const d of digests) {
    lines.push(`${d.algorithm}: ${d.hex}`);
  }
  lines.push('');
  return lines.join('\n');
}

/**
 * Format an integrity verification report as plain text.
 * @param {object} params
 * @returns {string}
 */
export function formatIntegrityReportText(params) {
  const verdict = params.match ? 'MATCH' : 'MISMATCH';
  if (params.mode === 'compare') {
    return [
      'CIPHEREX File Integrity Comparison Report',
      `Result: ${verdict}`,
      `Algorithm: ${params.algorithm}`,
      `Original File: ${params.fileAName} (${params.sizeA} bytes)`,
      `${params.algorithm} (Original):   ${params.hashA}`,
      `Comparison File: ${params.fileBName} (${params.sizeB} bytes)`,
      `${params.algorithm} (Comparison): ${params.hashB}`,
      '',
    ].join('\n');
  }
  return [
    'CIPHEREX Checksum Verification Report',
    `Result: ${verdict}`,
    `Algorithm: ${params.algorithm}`,
    `File: ${params.fileName} (${params.byteLength} bytes)`,
    `Expected: ${params.expected}`,
    `Actual:   ${params.actual}`,
    '',
  ].join('\n');
}

/**
 * Build a copy-to-clipboard button with accessible live feedback.
 * @param {string} label
 * @param {string} textToCopy
 * @param {(msg: string) => void} announce
 * @returns {HTMLButtonElement}
 */
export function createCopyButton(label, textToCopy, announce) {
  const btn = createSafeElement('button', {
    className: 'secondary copy-btn',
    text: label,
    attrs: { type: 'button' },
  });
  btn.addEventListener('click', async () => {
    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(textToCopy);
        btn.textContent = 'Copied';
        announce(`${label} copied to clipboard.`);
        setTimeout(() => {
          btn.textContent = label;
        }, 1800);
      } else {
        announce('Clipboard API unavailable in this context.');
      }
    } catch {
      announce('Failed to copy to clipboard.');
    }
  });
  return btn;
}

/**
 * Build the Hash Generator controls (mode tabs, text input, and algorithm checkboxes).
 */
export function createHashGeneratorControls({ dropZone, fileListEl, errorListEl, onChange }) {
  let mode = 'file';

  const modeBar = createSafeElement('div', {
    className: 'mode-toggle',
    attrs: { role: 'group', 'aria-label': 'Hash input mode' },
  });
  const fileModeBtn = createSafeElement('button', {
    className: 'mode-btn is-active',
    text: 'File mode',
    attrs: { type: 'button', id: 'hash-mode-file', 'aria-pressed': 'true' },
  });
  const textModeBtn = createSafeElement('button', {
    className: 'mode-btn',
    text: 'Text mode',
    attrs: { type: 'button', id: 'hash-mode-text', 'aria-pressed': 'false' },
  });
  modeBar.append(fileModeBtn, textModeBtn);

  const textWrap = createSafeElement('div', {
    className: 'field hash-text-wrap',
    attrs: { hidden: '' },
  });
  const textLabel = createSafeElement('label', {
    text: 'Input text (exact UTF-8, no trimming or normalization)',
    attrs: { for: 'field-hash-text' },
  });
  const textArea = createSafeElement('textarea', {
    attrs: {
      id: 'field-hash-text',
      rows: '5',
      placeholder: 'Enter text to hash (empty input is supported)…',
    },
  });
  const textHint = createSafeElement('small', {
    className: 'field-hint',
    text: '0 bytes UTF-8 (max 5.00 MiB)',
  });
  textWrap.append(textLabel, textArea, textHint);

  const algFieldset = createSafeElement('fieldset', { className: 'perm-fieldset' });
  algFieldset.appendChild(
    createSafeElement('legend', { text: 'Hash algorithms (select one or more)' })
  );
  const algGrid = createSafeElement('div', { className: 'perm-grid' });
  const algBoxes = {};
  for (const alg of ALLOWED_HASH_ALGORITHMS) {
    const id = `hash-alg-${alg}`;
    const row = createSafeElement('label', { className: 'check-row', attrs: { for: id } });
    const box = createSafeElement('input', {
      attrs: { id, type: 'checkbox', ...(alg === 'SHA-256' ? { checked: '' } : {}) },
    });
    box.checked = alg === 'SHA-256';
    box.addEventListener('change', onChange);
    row.append(
      box,
      createSafeElement('span', { text: `${alg} (${HASH_ALGORITHMS[alg].bits}-bit)` })
    );
    algGrid.appendChild(row);
    algBoxes[alg] = box;
  }
  algFieldset.appendChild(algGrid);

  function setMode(nextMode) {
    mode = nextMode;
    const isFile = mode === 'file';
    fileModeBtn.classList.toggle('is-active', isFile);
    fileModeBtn.setAttribute('aria-pressed', String(isFile));
    textModeBtn.classList.toggle('is-active', !isFile);
    textModeBtn.setAttribute('aria-pressed', String(!isFile));
    if (dropZone) dropZone.hidden = !isFile;
    if (fileListEl) fileListEl.hidden = !isFile;
    if (errorListEl && !isFile) errorListEl.hidden = true;
    textWrap.hidden = isFile;
    onChange();
  }

  fileModeBtn.addEventListener('click', () => setMode('file'));
  textModeBtn.addEventListener('click', () => setMode('text'));
  textArea.addEventListener('input', () => {
    const bytes = textEncoder.encode(textArea.value).byteLength;
    textHint.textContent =
      bytes > MAX_HASH_TEXT_BYTES
        ? `Exceeds 5.00 MiB UTF-8 limit (${formatByteSize(bytes)}).`
        : `${bytes} bytes UTF-8 (max 5.00 MiB)`;
    textHint.dataset.strength = bytes > MAX_HASH_TEXT_BYTES ? 'weak' : '';
    onChange();
  });

  return {
    modeBar,
    textWrap,
    algFieldset,
    getMode: () => mode,
    getText: () => textArea.value,
    isTextWithinLimit: () => textEncoder.encode(textArea.value).byteLength <= MAX_HASH_TEXT_BYTES,
    getSelectedAlgorithms: () => ALLOWED_HASH_ALGORITHMS.filter((alg) => algBoxes[alg]?.checked),
    clearText: () => {
      textArea.value = '';
      textHint.textContent = '0 bytes UTF-8 (max 5.00 MiB)';
    },
  };
}

/**
 * Build Integrity Verification controls (Mode A expected checksum vs Mode B compare two files).
 */
export function createIntegrityControls({
  validateFiles,
  fileLimits,
  onChange,
  announce,
  clearResult,
}) {
  let mode = 'checksum';
  let comparisonEntry = null;

  const modeBar = createSafeElement('div', {
    className: 'mode-toggle',
    attrs: { role: 'group', 'aria-label': 'Integrity verification mode' },
  });
  const checksumModeBtn = createSafeElement('button', {
    className: 'mode-btn is-active',
    text: 'Mode A: Expected checksum',
    attrs: { type: 'button', id: 'integrity-mode-checksum', 'aria-pressed': 'true' },
  });
  const compareModeBtn = createSafeElement('button', {
    className: 'mode-btn',
    text: 'Mode B: Compare two files',
    attrs: { type: 'button', id: 'integrity-mode-compare', 'aria-pressed': 'false' },
  });
  modeBar.append(checksumModeBtn, compareModeBtn);

  const algWrap = createSafeElement('div', { className: 'field' });
  algWrap.appendChild(
    createSafeElement('label', {
      text: 'Hash algorithm',
      attrs: { for: 'field-hash-algorithm' },
    })
  );
  const algSelect = createSafeElement('select', {
    attrs: { id: 'field-hash-algorithm' },
  });
  for (const alg of ALLOWED_HASH_ALGORITHMS) {
    algSelect.appendChild(createSafeElement('option', { text: alg, attrs: { value: alg } }));
  }
  algWrap.appendChild(algSelect);

  const checksumWrap = createSafeElement('div', { className: 'field' });
  checksumWrap.appendChild(
    createSafeElement('label', {
      text: 'Expected hexadecimal checksum',
      attrs: { for: 'field-expected-checksum' },
    })
  );
  const checksumInput = createSafeElement('input', {
    attrs: {
      id: 'field-expected-checksum',
      type: 'text',
      placeholder: 'Paste 64-character SHA-256 hex checksum',
      autocomplete: 'off',
      spellcheck: 'false',
    },
  });
  const checksumHint = createSafeElement('small', {
    className: 'field-hint',
    text: 'Enter a 64-character hexadecimal SHA-256 checksum (uppercase or lowercase).',
  });
  checksumWrap.append(checksumInput, checksumHint);

  const compareWrap = createSafeElement('div', {
    className: 'compare-wrap',
    attrs: { hidden: '' },
  });
  const compareDrop = createSafeElement('label', {
    className: 'drop drop-compact',
    attrs: { for: 'file-picker-compare' },
  });
  const compareInput = createSafeElement('input', {
    attrs: {
      id: 'file-picker-compare',
      type: 'file',
      'aria-label': 'Choose comparison file for Integrity Verification',
    },
  });
  compareDrop.append(
    createSafeElement('strong', { text: 'Drop comparison file here or choose locally' }),
    compareInput,
    createSafeElement('small', { text: 'Comparison file · up to 50.00 MiB' })
  );
  const compareErrorList = createSafeElement('ul', {
    className: 'error-list',
    attrs: { role: 'alert', 'aria-live': 'assertive', hidden: '' },
  });
  const compareFileList = createSafeElement('ul', {
    className: 'file-list',
    attrs: { id: 'compare-file-list', 'aria-live': 'polite' },
  });
  compareWrap.append(compareDrop, compareErrorList, compareFileList);

  function updateChecksumValidationHint() {
    const alg = algSelect.value;
    const expectedLen = HASH_ALGORITHMS[alg].hexLength;
    checksumInput.placeholder = `Paste ${expectedLen}-character ${alg} hex checksum`;
    const raw = checksumInput.value;
    if (!raw.trim()) {
      checksumHint.textContent = `Enter a ${expectedLen}-character hexadecimal ${alg} checksum (uppercase or lowercase).`;
      checksumHint.dataset.match = '';
      return false;
    }
    try {
      validateExpectedChecksum(raw, alg);
      checksumHint.textContent = `Valid ${alg} hexadecimal checksum (${expectedLen} chars).`;
      checksumHint.dataset.match = 'ok';
      return true;
    } catch (err) {
      checksumHint.textContent = err.userMessage;
      checksumHint.dataset.match = 'mismatch';
      return false;
    }
  }

  function handleComparisonFiles(rawFiles) {
    clearResult();
    const { validFiles, errors } = validateFiles(rawFiles, fileLimits);
    compareErrorList.replaceChildren();
    compareErrorList.hidden = errors.length === 0;
    for (const err of errors) {
      compareErrorList.appendChild(createSafeElement('li', { text: err }));
    }
    compareFileList.replaceChildren();
    comparisonEntry = validFiles.length === 1 ? validFiles[0] : null;
    if (comparisonEntry) {
      compareFileList.appendChild(
        createSafeElement('li', {
          text: `Comparison: ${comparisonEntry.displayName} — ${comparisonEntry.formattedSize} (${comparisonEntry.type})`,
        })
      );
      announce(`Selected comparison file ${comparisonEntry.displayName}.`);
    } else if (errors.length > 0) {
      announce(errors[0]);
    }
    onChange();
  }

  compareInput.addEventListener('change', () => handleComparisonFiles(compareInput.files));
  compareDrop.addEventListener('dragover', (e) => {
    e.preventDefault();
    compareDrop.classList.add('is-dragover');
  });
  compareDrop.addEventListener('dragleave', () => compareDrop.classList.remove('is-dragover'));
  compareDrop.addEventListener('drop', (e) => {
    e.preventDefault();
    compareDrop.classList.remove('is-dragover');
    if (e.dataTransfer?.files) handleComparisonFiles(e.dataTransfer.files);
  });

  function setMode(nextMode) {
    mode = nextMode;
    const isChecksum = mode === 'checksum';
    checksumModeBtn.classList.toggle('is-active', isChecksum);
    checksumModeBtn.setAttribute('aria-pressed', String(isChecksum));
    compareModeBtn.classList.toggle('is-active', !isChecksum);
    compareModeBtn.setAttribute('aria-pressed', String(!isChecksum));
    checksumWrap.hidden = !isChecksum;
    compareWrap.hidden = isChecksum;
    clearResult();
    onChange();
  }

  checksumModeBtn.addEventListener('click', () => setMode('checksum'));
  compareModeBtn.addEventListener('click', () => setMode('compare'));
  algSelect.addEventListener('change', () => {
    updateChecksumValidationHint();
    onChange();
  });
  checksumInput.addEventListener('input', () => {
    updateChecksumValidationHint();
    onChange();
  });

  return {
    modeBar,
    algWrap,
    checksumWrap,
    compareWrap,
    getMode: () => mode,
    getAlgorithm: () => algSelect.value,
    getExpectedChecksum: () => checksumInput.value,
    isChecksumValid: () => updateChecksumValidationHint(),
    getComparisonFile: () => comparisonEntry,
    clearComparisonFile: () => {
      comparisonEntry = null;
    },
  };
}

/**
 * Build a safe default download filename for checksum/verification text reports.
 * @param {string} baseName
 * @param {string} suffix
 * @returns {string}
 */
export function buildTextReportFilename(baseName, suffix) {
  const clean = sanitizeFilename(baseName || 'cipherex');
  return `${clean}-${suffix}.txt`;
}
