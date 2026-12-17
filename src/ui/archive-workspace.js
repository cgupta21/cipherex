import {
  MAX_ARCHIVE_ENTRIES,
  MAX_ARCHIVE_RAW_BYTES,
  validateFlatArchiveFilename,
} from '../archive/zip-engine.js';
import {
  createSafeElement,
  evaluatePasswordStrength,
  formatByteSize,
  sanitizeFilename,
} from '../security/guards.js';

/**
 * Create the Secure Archives workspace controls (Create Secure Archive / Open Secure Archive).
 */
export function createArchiveWorkspaceControls({
  createPasswordField,
  onModeChange,
  onFilesChange,
  onValidationChange,
  clearResult,
  announce,
}) {
  let mode = 'create';
  let createEntries = []; // [{ id, name, size, fileRef }]
  let openFileEntry = null; // { displayName, size, fileRef }
  const extraDownloadUrls = [];

  function revokeExtraUrls() {
    while (extraDownloadUrls.length > 0) {
      const url = extraDownloadUrls.pop();
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore revocation errors.
      }
    }
  }

  const modeBar = createSafeElement('div', {
    className: 'mode-toggle',
    attrs: { role: 'group', 'aria-label': 'Secure archive mode' },
  });
  const createBtn = createSafeElement('button', {
    className: 'mode-btn is-active',
    text: 'Create secure archive',
    attrs: { type: 'button', id: 'archive-mode-create', 'aria-pressed': 'true' },
  });
  const openBtn = createSafeElement('button', {
    className: 'mode-btn',
    text: 'Open secure archive',
    attrs: { type: 'button', id: 'archive-mode-open', 'aria-pressed': 'false' },
  });
  modeBar.append(createBtn, openBtn);

  // Dropzone for create (multi) and open (single .cipherex)
  const dropZone = createSafeElement('label', {
    className: 'drop',
    attrs: { for: 'file-picker' },
  });
  const fileInput = createSafeElement('input', {
    attrs: {
      id: 'file-picker',
      type: 'file',
      multiple: '',
      'aria-label': 'Choose files for Secure Archives',
    },
  });
  const dropTitle = createSafeElement('strong', {
    text: 'Drop files here or choose locally',
  });
  const dropSub = createSafeElement('small', {
    text: `Max ${MAX_ARCHIVE_ENTRIES} files · up to 40.00 MiB combined · flat filenames`,
  });
  dropZone.append(dropTitle, fileInput, dropSub);

  const errorListEl = createSafeElement('ul', {
    className: 'error-list',
    attrs: { role: 'alert', 'aria-live': 'assertive', hidden: '' },
  });
  const fileListEl = createSafeElement('ul', {
    className: 'file-list',
    attrs: { id: 'archive-file-list', 'aria-live': 'polite' },
  });
  const sizeSummaryEl = createSafeElement('p', {
    className: 'field-hint',
    attrs: { id: 'archive-size-summary' },
    text: '0 files · 0 B / 40.00 MiB combined',
  });

  // Password fields
  const fieldGrid = createSafeElement('div', { className: 'field-grid' });
  const pwField = createPasswordField(
    { id: 'password', label: 'Archive password' },
    'new-password',
    'Enter archive password'
  );
  const strengthEl = createSafeElement('small', {
    className: 'field-hint',
    text: 'Enter a non-empty password or passphrase.',
  });
  pwField.wrap.appendChild(strengthEl);

  const confirmField = createPasswordField(
    { id: 'confirm-password', label: 'Confirm password' },
    'new-password',
    'Confirm archive password'
  );
  const matchEl = createSafeElement('small', { className: 'field-hint', text: '' });
  confirmField.wrap.appendChild(matchEl);
  fieldGrid.append(pwField.wrap, confirmField.wrap);

  function renderFileList() {
    fileListEl.replaceChildren();
    if (mode === 'create') {
      let total = 0;
      for (const entry of createEntries) {
        total += entry.size;
        const li = createSafeElement('li', { className: 'archive-file-item' });
        li.append(
          createSafeElement('span', {
            text: `${entry.name} — ${formatByteSize(entry.size)}`,
          })
        );
        const rmBtn = createSafeElement('button', {
          className: 'secondary queue-remove-btn',
          text: 'Remove',
          attrs: { type: 'button', 'aria-label': `Remove ${entry.name}` },
        });
        rmBtn.addEventListener('click', () => {
          createEntries = createEntries.filter((e) => e.id !== entry.id);
          renderFileList();
          clearResult();
          onFilesChange();
          onValidationChange();
        });
        li.appendChild(rmBtn);
        fileListEl.appendChild(li);
      }
      sizeSummaryEl.textContent = `${createEntries.length} ${createEntries.length === 1 ? 'file' : 'files'} · ${formatByteSize(total)} / 40.00 MiB combined`;
      sizeSummaryEl.hidden = false;
    } else {
      sizeSummaryEl.hidden = true;
      if (openFileEntry) {
        fileListEl.appendChild(
          createSafeElement('li', {
            text: `${openFileEntry.displayName} — ${formatByteSize(openFileEntry.size)}`,
          })
        );
      }
    }
  }

  function handleIncomingFiles(rawList) {
    clearResult();
    const errors = [];
    const files = Array.from(rawList || []);

    if (mode === 'open') {
      openFileEntry = null;
      if (files.length > 0) {
        const f = files[0];
        const clean = sanitizeFilename(f.name || 'archive.cipherex');
        if (!clean.toLowerCase().endsWith('.cipherex')) {
          errors.push(`${clean}: Expected a .cipherex encrypted archive.`);
        } else if (f.size < 66 || f.size > 50 * 1024 * 1024 + 16 * 1024 + 64) {
          errors.push(`${clean}: File size is outside valid .cipherex v1 archive bounds.`);
        } else {
          openFileEntry = { displayName: clean, size: f.size, fileRef: f };
        }
      }
    } else {
      const seenLower = new Set(createEntries.map((e) => e.name.toLowerCase()));
      let runningBytes = createEntries.reduce((acc, e) => acc + e.size, 0);

      for (const f of files) {
        if (createEntries.length >= MAX_ARCHIVE_ENTRIES) {
          errors.push(`${f.name}: Maximum ${MAX_ARCHIVE_ENTRIES} files per archive.`);
          continue;
        }
        const safeName = sanitizeFilename(f.name || 'file');
        try {
          validateFlatArchiveFilename(safeName);
        } catch (err) {
          errors.push(err.userMessage);
          continue;
        }
        if (seenLower.has(safeName.toLowerCase())) {
          errors.push(`${safeName}: Duplicate or case-colliding filename in archive.`);
          continue;
        }
        if (runningBytes + f.size > MAX_ARCHIVE_RAW_BYTES) {
          errors.push(`${safeName}: Combined archive input exceeds 40.00 MiB limit.`);
          continue;
        }
        seenLower.add(safeName.toLowerCase());
        runningBytes += f.size;
        createEntries.push({
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`,
          name: safeName,
          size: f.size,
          fileRef: f,
        });
      }
    }

    errorListEl.replaceChildren();
    errorListEl.hidden = errors.length === 0;
    for (const err of errors) {
      errorListEl.appendChild(createSafeElement('li', { text: err }));
    }
    renderFileList();
    onFilesChange();
    onValidationChange();
    if (errors.length > 0) {
      announce(errors[0]);
    }
  }

  fileInput.addEventListener('change', () => {
    handleIncomingFiles(fileInput.files);
    fileInput.value = '';
  });
  dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    dropZone.classList.add('is-dragover');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('is-dragover'));
  dropZone.addEventListener('drop', (e) => {
    e.preventDefault();
    dropZone.classList.remove('is-dragover');
    if (e.dataTransfer?.files) handleIncomingFiles(e.dataTransfer.files);
  });

  function updateHints() {
    const pw = pwField.input.value;
    if (mode === 'create') {
      const strength = evaluatePasswordStrength(pw);
      strengthEl.textContent = strength.label;
      strengthEl.dataset.strength = strength.level;
      if (!confirmField.input.value) {
        matchEl.textContent = '';
        matchEl.dataset.match = '';
      } else if (pw === confirmField.input.value) {
        matchEl.textContent = 'Passwords match.';
        matchEl.dataset.match = 'ok';
      } else {
        matchEl.textContent = 'Passwords do not match.';
        matchEl.dataset.match = 'mismatch';
      }
    } else {
      strengthEl.textContent = 'Enter the password used to create this archive.';
      strengthEl.dataset.strength = '';
    }
    onValidationChange();
  }

  pwField.input.addEventListener('input', updateHints);
  confirmField.input.addEventListener('input', updateHints);

  function setMode(nextMode) {
    mode = nextMode;
    const isCreate = mode === 'create';
    createBtn.classList.toggle('is-active', isCreate);
    createBtn.setAttribute('aria-pressed', String(isCreate));
    openBtn.classList.toggle('is-active', !isCreate);
    openBtn.setAttribute('aria-pressed', String(!isCreate));

    confirmField.wrap.hidden = !isCreate;
    pwField.input.autocomplete = isCreate ? 'new-password' : 'current-password';
    if (isCreate) {
      fileInput.setAttribute('multiple', '');
      fileInput.removeAttribute('accept');
      dropTitle.textContent = 'Drop files here or choose locally';
      dropSub.textContent = `Max ${MAX_ARCHIVE_ENTRIES} files · up to 40.00 MiB combined · flat filenames`;
    } else {
      fileInput.removeAttribute('multiple');
      fileInput.setAttribute('accept', '.cipherex');
      dropTitle.textContent = 'Drop a .cipherex archive here or choose locally';
      dropSub.textContent = 'Max 1 .cipherex file · authenticated decryption';
    }
    errorListEl.replaceChildren();
    errorListEl.hidden = true;
    clearResult();
    renderFileList();
    updateHints();
    onModeChange(mode);
  }

  createBtn.addEventListener('click', () => setMode('create'));
  openBtn.addEventListener('click', () => setMode('open'));

  function renderExtractedEntries(resultEl, { zipBuffer, entries }) {
    revokeExtraUrls();
    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-success';
    resultEl.setAttribute('role', 'status');

    resultEl.append(
      createSafeElement('strong', {
        text: `Authenticated & extracted ${entries.length} ${entries.length === 1 ? 'file' : 'files'}`,
      }),
      createSafeElement('p', {
        text: 'Warning: Extracted files and the decrypted ZIP download are no longer protected by encryption. Files are never opened or executed automatically.',
      })
    );

    const list = createSafeElement('ul', { className: 'digest-list' });
    for (const entry of entries) {
      const safeName = sanitizeFilename(entry.name);
      const blob = new Blob([entry.buffer], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      extraDownloadUrls.push(url);

      const row = createSafeElement('li', { className: 'digest-row' });
      row.append(
        createSafeElement('span', {
          className: 'digest-alg',
          text: `${safeName} (${formatByteSize(entry.size)})`,
        }),
        createSafeElement('a', {
          className: 'secondary copy-btn',
          text: `Download ${safeName}`,
          attrs: { href: url, download: safeName },
        })
      );
      list.appendChild(row);
    }
    resultEl.appendChild(list);

    const zipBlob = new Blob([zipBuffer], { type: 'application/zip' });
    const zipUrl = URL.createObjectURL(zipBlob);
    extraDownloadUrls.push(zipUrl);
    const actions = createSafeElement('div', { className: 'result-actions' });
    actions.appendChild(
      createSafeElement('a', {
        className: 'primary',
        text: 'Download decrypted ZIP (archive.zip)',
        attrs: { href: zipUrl, download: 'archive.zip' },
      })
    );
    resultEl.appendChild(actions);
    resultEl.hidden = false;
  }

  return {
    modeBar,
    dropZone,
    errorListEl,
    fileListEl,
    sizeSummaryEl,
    fieldGrid,
    getMode: () => mode,
    getCreateEntries: () => createEntries,
    getOpenFile: () => openFileEntry,
    getPassword: () => pwField.input.value,
    isValid: () => {
      const pw = pwField.input.value;
      if (!pw) return false;
      if (mode === 'create') {
        return createEntries.length > 0 && pw === confirmField.input.value;
      }
      return Boolean(openFileEntry?.fileRef);
    },
    clearPasswords: () => {
      pwField.input.value = '';
      confirmField.input.value = '';
      updateHints();
    },
    renderExtractedEntries,
    dispose: () => {
      revokeExtraUrls();
      createEntries = [];
      openFileEntry = null;
    },
  };
}
