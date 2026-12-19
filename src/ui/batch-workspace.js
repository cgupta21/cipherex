import {
  BATCH_OPERATIONS,
  BATCH_STATUS,
  MAX_BATCH_FILES,
  MAX_BATCH_INPUT_BYTES,
  MAX_BATCH_RETAINED_BYTES,
  buildBatchOutputsZip,
  deduplicateFilename,
  validateBatchFiles,
} from '../batch/batch-engine.js';
import { ALLOWED_HASH_ALGORITHMS } from '../hash/hash-engine.js';
import {
  createSafeElement,
  evaluatePasswordStrength,
  formatByteSize,
  sanitizeFilename,
} from '../security/guards.js';
import { createFilePicker, createSelectedFileRow } from './file-picker.js';

function buildBatchOutputFilename(item, opId, resultMeta) {
  if (opId === 'encrypt') {
    return `${sanitizeFilename(item.displayName)}.cipherex`;
  }
  if (opId === 'decrypt') {
    const fallback = item.displayName.toLowerCase().endsWith('.cipherex')
      ? item.displayName.slice(0, -9) || 'restored-file'
      : `restored-${item.displayName}`;
    return sanitizeFilename(resultMeta?.name || fallback);
  }
  if (opId === 'metadata') {
    const clean = sanitizeFilename(item.displayName);
    const dot = clean.lastIndexOf('.');
    const stem = dot > 0 ? clean.slice(0, dot) : clean;
    const ext = dot > 0 ? clean.slice(dot) : '';
    return `${stem}-cleaned${ext}`;
  }
  return item.displayName;
}

/**
 * Create the Batch Processing workspace controller & UI.
 */
export function createBatchWorkspaceControls({
  createPasswordField,
  executeOp,
  onValidationChange,
  clearResult,
  announce,
}) {
  let operationId = 'encrypt';
  let queue = [];
  let isRunning = false;
  let cancelRequested = false;
  let activeHandle = null;
  const allocatedUrls = [];

  function revokeItemUrls() {
    while (allocatedUrls.length > 0) {
      const url = allocatedUrls.pop();
      try {
        URL.revokeObjectURL(url);
      } catch {
        // Ignore.
      }
    }
  }

  // Operation selector
  const opWrap = createSafeElement('div', { className: 'field' });
  opWrap.appendChild(
    createSafeElement('label', { text: 'Batch operation', attrs: { for: 'batch-operation' } })
  );
  const opSelect = createSafeElement('select', { attrs: { id: 'batch-operation' } });
  for (const spec of Object.values(BATCH_OPERATIONS)) {
    opSelect.appendChild(
      createSafeElement('option', { text: spec.label, attrs: { value: spec.id } })
    );
  }
  opWrap.appendChild(opSelect);

  // Operation settings container
  const settingsBox = createSafeElement('div', { className: 'batch-settings' });
  const pwGrid = createSafeElement('div', { className: 'field-grid' });
  const pwField = createPasswordField(
    { id: 'password', label: 'Batch password' },
    'new-password',
    'Enter password'
  );
  const strengthEl = createSafeElement('small', {
    className: 'field-hint',
    text: 'Enter a non-empty password or passphrase.',
  });
  pwField.wrap.appendChild(strengthEl);

  const confirmField = createPasswordField(
    { id: 'confirm-password', label: 'Confirm password' },
    'new-password',
    'Confirm password'
  );
  const matchEl = createSafeElement('small', { className: 'field-hint', text: '' });
  confirmField.wrap.appendChild(matchEl);
  pwGrid.append(pwField.wrap, confirmField.wrap);

  const metaNote = createSafeElement('p', {
    className: 'perm-note',
    text: 'Removes EXIF/GPS/XMP/IPTC and PDF document properties locally. Preserves minimal orientation-only EXIF (2..8) when needed.',
    attrs: { hidden: '' },
  });

  const hashFieldset = createSafeElement('fieldset', {
    className: 'perm-fieldset',
    attrs: { hidden: '' },
  });
  hashFieldset.appendChild(createSafeElement('legend', { text: 'Hash algorithms' }));
  const hashGrid = createSafeElement('div', { className: 'perm-grid' });
  const hashBoxes = {};
  for (const alg of ALLOWED_HASH_ALGORITHMS) {
    const id = `batch-alg-${alg}`;
    const row = createSafeElement('label', { className: 'check-row', attrs: { for: id } });
    const box = createSafeElement('input', {
      attrs: { id, type: 'checkbox', ...(alg === 'SHA-256' ? { checked: '' } : {}) },
    });
    box.checked = alg === 'SHA-256';
    box.addEventListener('change', onValidationChange);
    row.append(box, createSafeElement('span', { text: alg }));
    hashGrid.appendChild(row);
    hashBoxes[alg] = box;
  }
  hashFieldset.appendChild(hashGrid);

  settingsBox.append(pwGrid, metaNote, hashFieldset);

  // Dropzone
  function describeBatchLimits() {
    const formats =
      operationId === 'decrypt'
        ? 'CIPHEREX (.cipherex)'
        : operationId === 'metadata'
          ? 'JPEG, PNG, WebP, PDF'
          : 'All file types';
    return `${formats} · ${formatByteSize(BATCH_OPERATIONS[operationId].maxFileBytes)} each · Max ${MAX_BATCH_FILES} files / ${formatByteSize(MAX_BATCH_INPUT_BYTES)} combined`;
  }
  const picker = createFilePicker({
    label: 'Choose files for Batch Processing',
    heading: 'Drag & drop your files',
    details: describeBatchLimits(),
    multiple: true,
    onFiles: handleFiles,
  });

  const errorListEl = createSafeElement('ul', {
    className: 'error-list',
    attrs: { role: 'alert', 'aria-live': 'assertive', hidden: '' },
  });
  const progressEl = createSafeElement('p', {
    className: 'pw-entropy',
    attrs: { id: 'batch-progress', 'aria-live': 'polite' },
    text: 'Queue: 0 files · 0 completed',
  });
  const queueListEl = createSafeElement('ul', {
    className: 'digest-list batch-queue',
    attrs: { id: 'batch-queue-list', 'aria-live': 'polite' },
  });

  const batchActions = createSafeElement('div', { className: 'result-actions' });
  const retryBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Retry failed',
    attrs: { type: 'button', id: 'batch-retry-failed', hidden: '' },
  });
  const clearQueueBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Clear queue',
    attrs: { type: 'button', id: 'batch-clear', hidden: '' },
  });
  batchActions.append(retryBtn, clearQueueBtn);

  function updatePasswordHints() {
    const pw = pwField.input.value;
    if (operationId === 'encrypt') {
      const s = evaluatePasswordStrength(pw);
      strengthEl.textContent = s.label;
      strengthEl.dataset.strength = s.level;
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
    } else if (operationId === 'decrypt') {
      strengthEl.textContent = 'Enter the password used to encrypt these .cipherex files.';
      strengthEl.dataset.strength = '';
    }
    onValidationChange();
  }

  pwField.input.addEventListener('input', updatePasswordHints);
  confirmField.input.addEventListener('input', updatePasswordHints);

  function renderQueue() {
    queueListEl.replaceChildren();
    picker.setSelected(queue.length > 0);
    let completed = 0;
    let failed = 0;
    let cancelled = 0;

    for (const item of queue) {
      if (item.status === BATCH_STATUS.COMPLETED) completed += 1;
      if (item.status === BATCH_STATUS.FAILED) failed += 1;
      if (item.status === BATCH_STATUS.CANCELLED) cancelled += 1;

      if (!isRunning && item.status === BATCH_STATUS.PENDING) {
        const selectedRow = createSelectedFileRow({
          name: item.displayName,
          size: item.size,
          type: item.status,
          onRemove: () => {
            if (isRunning) return;
            queue = queue.filter((entry) => entry.id !== item.id);
            clearResult();
            renderQueue();
            onValidationChange();
            picker.browse.focus();
          },
        });
        selectedRow.classList.add('batch-item');
        selectedRow.dataset.status = 'pending';
        queueListEl.appendChild(selectedRow);
        continue;
      }

      const row = createSafeElement('li', {
        className: 'digest-row batch-item',
        attrs: { 'data-status': item.status.toLowerCase() },
      });
      row.append(
        createSafeElement('span', {
          className: 'digest-alg',
          text: `${item.displayName} (${formatByteSize(item.size)}) — ${item.status}${item.stage ? ` (${item.stage})` : ''}`,
        })
      );

      if (item.error) {
        row.append(createSafeElement('small', { className: 'field-hint', text: item.error }));
      }
      if (item.status === BATCH_STATUS.COMPLETED && item.outputUrl) {
        row.append(
          createSafeElement('a', {
            className: 'secondary copy-btn',
            text: `Download ${item.outputName}`,
            attrs: { href: item.outputUrl, download: item.outputName },
          })
        );
      } else if (item.status === BATCH_STATUS.COMPLETED && Array.isArray(item.digests)) {
        for (const d of item.digests) {
          row.append(
            createSafeElement('code', {
              className: 'digest-hex',
              text: `${d.algorithm}: ${d.hex}`,
            })
          );
        }
      }
      queueListEl.appendChild(row);
    }

    const totalBytes = queue.reduce((acc, i) => acc + i.size, 0);
    progressEl.textContent = `Queue: ${queue.length} ${queue.length === 1 ? 'file' : 'files'} (${formatByteSize(totalBytes)}) · ${completed} completed · ${failed} failed${cancelled > 0 ? ` · ${cancelled} cancelled` : ''}`;
    retryBtn.hidden = isRunning || (failed === 0 && cancelled === 0);
    clearQueueBtn.hidden = isRunning || queue.length === 0;
  }

  function handleFiles(rawFiles) {
    if (isRunning) return;
    clearResult();
    const { accepted, errors } = validateBatchFiles(queue, rawFiles, operationId);
    queue = queue.concat(accepted);

    errorListEl.replaceChildren();
    errorListEl.hidden = errors.length === 0;
    for (const e of errors) {
      errorListEl.appendChild(createSafeElement('li', { text: e }));
    }
    renderQueue();
    onValidationChange();
    if (errors.length > 0) announce(errors[0]);
  }

  opSelect.addEventListener('change', () => {
    if (isRunning) return;
    operationId = opSelect.value;
    picker.description.textContent = describeBatchLimits();
    pwGrid.hidden = operationId !== 'encrypt' && operationId !== 'decrypt';
    confirmField.wrap.hidden = operationId !== 'encrypt';
    pwField.input.autocomplete = operationId === 'encrypt' ? 'new-password' : 'current-password';
    metaNote.hidden = operationId !== 'metadata';
    hashFieldset.hidden = operationId !== 'hash';
    queue = [];
    revokeItemUrls();
    errorListEl.replaceChildren();
    errorListEl.hidden = true;
    clearResult();
    renderQueue();
    updatePasswordHints();
  });

  function renderBatchSummary(resultEl) {
    const completedItems = queue.filter((i) => i.status === BATCH_STATUS.COMPLETED);
    const failedItems = queue.filter((i) => i.status === BATCH_STATUS.FAILED);
    const cancelledItems = queue.filter((i) => i.status === BATCH_STATUS.CANCELLED);

    resultEl.replaceChildren();
    const hasPartialOrFailure = failedItems.length > 0 || cancelledItems.length > 0;
    resultEl.className = `work-result ${completedItems.length > 0 && !hasPartialOrFailure ? 'work-result-success' : 'work-result-error'}`;
    resultEl.setAttribute('role', 'status');

    const title =
      completedItems.length === queue.length
        ? `Batch complete (${completedItems.length}/${queue.length} succeeded)`
        : `Batch finished with ${completedItems.length} succeeded, ${failedItems.length} failed, ${cancelledItems.length} cancelled`;
    resultEl.appendChild(createSafeElement('strong', { text: title }));

    if (operationId === 'decrypt' || operationId === 'metadata') {
      resultEl.appendChild(
        createSafeElement('p', {
          text: 'Warning: Batch outputs and any downloaded ZIP contain unencrypted files.',
        })
      );
    }

    const actions = createSafeElement('div', { className: 'result-actions' });
    if (operationId === 'hash' && completedItems.length > 0) {
      const lines = ['CIPHEREX Batch Checksum Report', ''];
      for (const item of completedItems) {
        lines.push(`${item.displayName} (${item.size} bytes):`);
        for (const d of item.digests || []) {
          lines.push(`  ${d.algorithm}: ${d.hex}`);
        }
      }
      const reportBlob = new Blob([lines.join('\n') + '\n'], { type: 'text/plain;charset=utf-8' });
      const reportUrl = URL.createObjectURL(reportBlob);
      allocatedUrls.push(reportUrl);
      actions.appendChild(
        createSafeElement('a', {
          className: 'primary',
          text: 'Download checksum report (batch-checksums.txt)',
          attrs: { href: reportUrl, download: 'batch-checksums.txt' },
        })
      );
    } else if (completedItems.some((i) => i.outputBuffer)) {
      try {
        const { zipBytes } = buildBatchOutputsZip(completedItems);
        const zipBlob = new Blob([zipBytes], { type: 'application/zip' });
        const zipUrl = URL.createObjectURL(zipBlob);
        allocatedUrls.push(zipUrl);
        actions.appendChild(
          createSafeElement('a', {
            className: 'primary',
            text: `Download ${completedItems.length} outputs as ZIP`,
            attrs: {
              id: 'batch-download-zip',
              href: zipUrl,
              download: 'cipherex-batch-outputs.zip',
            },
          })
        );
      } catch (err) {
        actions.appendChild(
          createSafeElement('span', {
            className: 'field-hint',
            text: `ZIP packaging unavailable: ${err.userMessage}`,
          })
        );
      }
    }
    if (actions.childElementCount > 0) {
      resultEl.appendChild(actions);
    }
    resultEl.hidden = false;
  }

  async function runQueue({ onlyRetry = false, resultEl, cancelBtn, onDone, isStillActive }) {
    isRunning = true;
    cancelRequested = false;
    clearResult();
    if (cancelBtn) cancelBtn.hidden = false;
    onValidationChange();

    const pw = pwField.input.value;
    const algs = ALLOWED_HASH_ALGORITHMS.filter((a) => hashBoxes[a]?.checked);
    const usedNames = new Set(
      queue
        .filter((i) => i.status === BATCH_STATUS.COMPLETED && i.outputName)
        .map((i) => i.outputName.toLowerCase())
    );
    let retainedBytes = queue.reduce(
      (acc, i) => acc + (i.outputBuffer ? i.outputBuffer.byteLength : 0),
      0
    );

    const targets = queue.filter((item) =>
      onlyRetry
        ? item.status === BATCH_STATUS.FAILED || item.status === BATCH_STATUS.CANCELLED
        : item.status === BATCH_STATUS.PENDING
    );

    for (const item of targets) {
      if (!isStillActive() || cancelRequested) {
        item.status = BATCH_STATUS.CANCELLED;
        item.stage = '';
        continue;
      }

      item.status = BATCH_STATUS.PROCESSING;
      item.error = '';
      item.stage = 'starting';
      renderQueue();

      const opTool = {
        id: operationId === 'metadata' ? 'metadata-remove' : operationId,
        engineStatus: 'ready',
        workerReady: true,
      };
      const handle = executeOp(opTool, {
        file: item.fileRef,
        password: pw,
        mode: operationId === 'hash' ? 'file' : null,
        algorithms: operationId === 'hash' ? algs : null,
        onStage: (st) => {
          if (!isStillActive()) return;
          item.stage = st;
          renderQueue();
        },
      });
      activeHandle = handle;

      try {
        const res = await handle.promise;
        if (!isStillActive()) return;

        if (operationId === 'hash') {
          item.status = BATCH_STATUS.COMPLETED;
          item.digests = res.metadata?.digests || [];
        } else {
          const bufLen = res.buffer?.byteLength ?? 0;
          if (retainedBytes + bufLen > MAX_BATCH_RETAINED_BYTES) {
            item.status = BATCH_STATUS.FAILED;
            item.error = 'Retained batch output limit (80 MiB) exceeded.';
          } else {
            retainedBytes += bufLen;
            item.outputBuffer = res.buffer;
            item.outputName = deduplicateFilename(
              buildBatchOutputFilename(item, operationId, res.metadata),
              usedNames
            );
            const blob = new Blob([res.buffer], { type: 'application/octet-stream' });
            const url = URL.createObjectURL(blob);
            allocatedUrls.push(url);
            item.outputUrl = url;
            item.status = BATCH_STATUS.COMPLETED;
          }
        }
      } catch (err) {
        if (!isStillActive()) return;
        if (err?.code === 'OPERATION_CANCELLED' || cancelRequested) {
          item.status = BATCH_STATUS.CANCELLED;
        } else {
          item.status = BATCH_STATUS.FAILED;
          item.error = err?.userMessage || 'Operation failed.';
        }
      } finally {
        activeHandle = null;
        item.stage = '';
        if (isStillActive()) renderQueue();
      }
    }

    // Mark any remaining pending items as cancelled if cancel was requested
    if (cancelRequested) {
      for (const item of queue) {
        if (item.status === BATCH_STATUS.PENDING) {
          item.status = BATCH_STATUS.CANCELLED;
        }
      }
    }

    if (isStillActive()) {
      isRunning = false;
      pwField.input.value = '';
      confirmField.input.value = '';
      if (cancelBtn) cancelBtn.hidden = true;
      renderQueue();
      renderBatchSummary(resultEl);
      updatePasswordHints();
      onDone();
      announce('Batch processing finished.');
    }
  }

  clearQueueBtn.addEventListener('click', () => {
    if (isRunning) return;
    queue = [];
    revokeItemUrls();
    errorListEl.replaceChildren();
    errorListEl.hidden = true;
    clearResult();
    renderQueue();
    onValidationChange();
  });

  return {
    opWrap,
    settingsBox,
    dropZone: picker.drop,
    errorListEl,
    progressEl,
    queueListEl,
    batchActions,
    retryBtn,
    isRunning: () => isRunning,
    isValid: () => {
      if (isRunning || queue.length === 0) return false;
      const hasPending = queue.some((i) => i.status === BATCH_STATUS.PENDING);
      if (!hasPending) return false;
      if (operationId === 'encrypt') {
        const pw = pwField.input.value;
        return pw.length > 0 && pw === confirmField.input.value;
      }
      if (operationId === 'decrypt') {
        return pwField.input.value.length > 0;
      }
      if (operationId === 'hash') {
        return ALLOWED_HASH_ALGORITHMS.some((a) => hashBoxes[a]?.checked);
      }
      return true;
    },
    runQueue,
    cancelBatch: () => {
      cancelRequested = true;
      if (activeHandle) {
        activeHandle.cancel();
      }
    },
    dispose: () => {
      cancelRequested = true;
      if (activeHandle) activeHandle.cancel();
      revokeItemUrls();
      queue = [];
      pwField.input.value = '';
      confirmField.input.value = '';
    },
  };
}
