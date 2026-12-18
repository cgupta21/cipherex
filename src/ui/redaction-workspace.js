import {
  MAX_REDACTION_RECTS,
  applyOpaqueBlackRedactions,
  normalizeRedactionRect,
  normalizedRectToPixelBox,
} from '../redaction/redaction-coords.js';
import {
  destroyPdfJsDocument,
  inspectRedactionInput,
  openPdfJsDocument,
  redactImageToPng,
  redactPdfToImagePdf,
} from '../redaction/redaction-engine.js';
import { createSafeElement } from '../security/guards.js';

/**
 * Interactive Permanent Redaction editor for PDFs and images (JPEG, PNG, static WebP).
 * Stores normalized [0..1] rectangles with Undo/Redo, keyboard & pointer editing,
 * sanitized preview, and destructive pixel-level export.
 */
export function createRedactionWorkspaceControls({ onValidationChange, clearResult, announce }) {
  let sourceBytes = null;
  let docInfo = null; // { format, pageCount?, width?, height? }
  let pdfDoc = null;
  let imageBitmap = null;
  let currentPage = 0;
  let zoomFactor = 1;
  let previewSanitized = false;

  let rects = [];
  let selectedRectId = null;
  let undoStack = [];
  let redoStack = [];

  // Offscreen cache of the currently displayed page's unredacted raster pixels
  let baseCanvas = null;
  let renderSeq = 0;
  let activeAbort = null;

  const editorWrap = createSafeElement('div', {
    className: 'redact-editor',
    attrs: { id: 'redact-editor', hidden: '' },
  });

  // Top toolbar: page nav + zoom + undo/redo/actions
  const toolbar = createSafeElement('div', { className: 'redact-toolbar' });

  const pageNav = createSafeElement('div', { className: 'redact-group' });
  const prevBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Prev',
    attrs: { type: 'button', id: 'redact-prev-page' },
  });
  const pageIndicator = createSafeElement('span', {
    className: 'redact-label',
    attrs: { id: 'redact-page-indicator' },
    text: 'Page 1 / 1',
  });
  const nextBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Next',
    attrs: { type: 'button', id: 'redact-next-page' },
  });
  pageNav.append(prevBtn, pageIndicator, nextBtn);

  const zoomGroup = createSafeElement('div', { className: 'redact-group' });
  const zoomOutBtn = createSafeElement('button', {
    className: 'secondary',
    text: '−',
    attrs: { type: 'button', id: 'redact-zoom-out', 'aria-label': 'Zoom out' },
  });
  const zoomLabel = createSafeElement('span', {
    className: 'redact-label',
    attrs: { id: 'redact-zoom-label' },
    text: '100%',
  });
  const zoomInBtn = createSafeElement('button', {
    className: 'secondary',
    text: '+',
    attrs: { type: 'button', id: 'redact-zoom-in', 'aria-label': 'Zoom in' },
  });
  const zoomFitBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Fit',
    attrs: { type: 'button', id: 'redact-zoom-fit' },
  });
  zoomGroup.append(zoomOutBtn, zoomLabel, zoomInBtn, zoomFitBtn);

  const editGroup = createSafeElement('div', { className: 'redact-group' });
  const addKeyRectBtn = createSafeElement('button', {
    className: 'secondary',
    text: '+ Add region',
    attrs: { type: 'button', id: 'redact-add-region' },
  });
  const undoBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Undo',
    attrs: { type: 'button', id: 'redact-undo', disabled: '' },
  });
  const redoBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Redo',
    attrs: { type: 'button', id: 'redact-redo', disabled: '' },
  });
  const deleteSelBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Delete selected',
    attrs: { type: 'button', id: 'redact-delete-selected', disabled: '' },
  });
  const clearPageBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Clear page',
    attrs: { type: 'button', id: 'redact-clear-page' },
  });
  const clearAllBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Clear all',
    attrs: { type: 'button', id: 'redact-clear-all' },
  });
  const previewToggleBtn = createSafeElement('button', {
    className: 'secondary',
    text: 'Sanitized preview: Off',
    attrs: { type: 'button', id: 'redact-preview-toggle', 'aria-pressed': 'false' },
  });
  editGroup.append(
    addKeyRectBtn,
    undoBtn,
    redoBtn,
    deleteSelBtn,
    clearPageBtn,
    clearAllBtn,
    previewToggleBtn
  );

  toolbar.append(pageNav, zoomGroup, editGroup);

  const statusLine = createSafeElement('p', {
    className: 'pw-entropy',
    attrs: { id: 'redact-count', 'aria-live': 'polite' },
    text: '0 redaction regions · Draw rectangles on the preview or use + Add region + Arrow keys.',
  });

  // Main layout: thumbnails sidebar + scrollable canvas stage
  const stageBody = createSafeElement('div', { className: 'redact-stage-body' });
  const thumbsEl = createSafeElement('div', {
    className: 'redact-thumbs',
    attrs: { id: 'redact-thumbs', role: 'list', 'aria-label': 'PDF page thumbnails' },
  });
  const canvasWrap = createSafeElement('div', { className: 'redact-canvas-wrap' });
  const displayCanvas = createSafeElement('canvas', {
    className: 'redact-canvas',
    attrs: {
      id: 'redact-canvas',
      tabindex: '0',
      'aria-label':
        'Redaction preview canvas. Drag to draw a region; use Arrow keys to move selected region, Shift+Arrow to resize, Delete to remove.',
    },
  });
  canvasWrap.appendChild(displayCanvas);
  stageBody.append(thumbsEl, canvasWrap);

  // Mandatory disclosure + explicit export confirmation
  const disclosureBox = createSafeElement('div', { className: 'redact-disclosure' });
  disclosureBox.appendChild(
    createSafeElement('p', {
      className: 'perm-note',
      text: 'Selected regions are permanently replaced in the exported file; your original file remains unchanged. PDF exports become image-only (searchable text, accessibility structure, links, forms, annotations, bookmarks, and original signatures are not preserved). File size may increase and raster quality may differ. Review every page—surrounding context may still imply sensitive details.',
    })
  );
  const confirmRow = createSafeElement('label', {
    className: 'check-row auth-confirm',
    attrs: { for: 'redact-confirm-export' },
  });
  const confirmBox = createSafeElement('input', {
    attrs: { id: 'redact-confirm-export', type: 'checkbox' },
  });
  confirmRow.append(
    confirmBox,
    createSafeElement('span', {
      text: 'I have reviewed all pages/regions and confirm permanent pixel redaction export.',
    })
  );
  disclosureBox.appendChild(confirmRow);

  editorWrap.append(toolbar, statusLine, stageBody, disclosureBox);

  function snapshotRects() {
    undoStack.push(rects.map((r) => ({ ...r })));
    if (undoStack.length > 50) undoStack.shift();
    redoStack = [];
    updateToolbarButtons();
  }

  function updateToolbarButtons() {
    const totalPages = docInfo?.format === 'pdf' ? docInfo.pageCount : 1;
    prevBtn.disabled = currentPage <= 0;
    nextBtn.disabled = currentPage >= totalPages - 1;
    pageIndicator.textContent = `Page ${currentPage + 1} / ${totalPages}`;
    zoomLabel.textContent = `${Math.round(zoomFactor * 100)}%`;
    undoBtn.disabled = undoStack.length === 0;
    redoBtn.disabled = redoStack.length === 0;
    deleteSelBtn.disabled = !selectedRectId;

    const pageCount = rects.filter((r) => r.pageIndex === currentPage).length;
    statusLine.textContent = `${rects.length} total redaction ${rects.length === 1 ? 'region' : 'regions'} (${pageCount} on current page) · Max ${MAX_REDACTION_RECTS}.`;
    onValidationChange();
  }

  function drawOverlay() {
    if (!baseCanvas) return;
    const w = baseCanvas.width;
    const h = baseCanvas.height;
    displayCanvas.width = w;
    displayCanvas.height = h;
    displayCanvas.style.width = `${Math.round(w * zoomFactor)}px`;
    displayCanvas.style.height = `${Math.round(h * zoomFactor)}px`;

    const ctx = displayCanvas.getContext('2d');
    ctx.clearRect(0, 0, w, h);
    ctx.drawImage(baseCanvas, 0, 0);

    const pageRects = rects.filter((r) => r.pageIndex === currentPage);
    if (previewSanitized && pageRects.length > 0) {
      const imgData = ctx.getImageData(0, 0, w, h);
      applyOpaqueBlackRedactions(imgData.data, w, h, pageRects);
      ctx.putImageData(imgData, 0, 0);
      return;
    }

    for (const r of pageRects) {
      const box = normalizedRectToPixelBox(r, w, h);
      const bw = box.right - box.left;
      const bh = box.bottom - box.top;
      ctx.fillStyle = 'rgba(0, 0, 0, 0.78)';
      ctx.fillRect(box.left, box.top, bw, bh);
      ctx.lineWidth = r.id === selectedRectId ? 3 : 2;
      ctx.strokeStyle = r.id === selectedRectId ? '#FFC93C' : '#ff4d4f';
      ctx.strokeRect(box.left, box.top, bw, bh);
    }
  }

  async function renderCurrentPage() {
    if (!docInfo) return;
    const seq = ++renderSeq;
    baseCanvas = document.createElement('canvas');

    if (docInfo.format === 'pdf' && pdfDoc) {
      const page = await pdfDoc.getPage(currentPage + 1);
      if (seq !== renderSeq) return;
      const baseVp = page.getViewport({ scale: 1 });
      const previewScale = Math.min(1.5, 900 / Math.max(baseVp.width, 1));
      const vp = page.getViewport({ scale: previewScale });
      baseCanvas.width = Math.max(1, Math.round(vp.width));
      baseCanvas.height = Math.max(1, Math.round(vp.height));
      const ctx = baseCanvas.getContext('2d', { willReadFrequently: true });
      ctx.fillStyle = '#ffffff';
      ctx.fillRect(0, 0, baseCanvas.width, baseCanvas.height);
      await page.render({ canvasContext: ctx, viewport: vp, annotationMode: 0 }).promise;
      page.cleanup();
    } else if (imageBitmap) {
      baseCanvas.width = imageBitmap.width;
      baseCanvas.height = imageBitmap.height;
      const ctx = baseCanvas.getContext('2d', { willReadFrequently: true });
      ctx.drawImage(imageBitmap, 0, 0);
    }

    if (seq !== renderSeq) return;
    drawOverlay();
    updateToolbarButtons();
  }

  function renderThumbnails() {
    thumbsEl.replaceChildren();
    if (!docInfo || docInfo.format !== 'pdf' || docInfo.pageCount <= 1) {
      thumbsEl.hidden = true;
      return;
    }
    thumbsEl.hidden = false;
    for (let i = 0; i < docInfo.pageCount; i += 1) {
      const btn = createSafeElement('button', {
        className: `secondary redact-thumb-btn${i === currentPage ? ' is-active' : ''}`,
        text: `Page ${i + 1}`,
        attrs: { type: 'button', role: 'listitem', 'data-page': String(i) },
      });
      btn.addEventListener('click', () => {
        currentPage = i;
        selectedRectId = null;
        renderThumbnails();
        renderCurrentPage();
      });
      thumbsEl.appendChild(btn);
    }
  }

  // Pointer drawing / moving on canvas
  let dragState = null;

  function getNormalizedPointer(e) {
    const rect = displayCanvas.getBoundingClientRect();
    const x = Math.max(0, Math.min(1, (e.clientX - rect.left) / Math.max(rect.width, 1)));
    const y = Math.max(0, Math.min(1, (e.clientY - rect.top) / Math.max(rect.height, 1)));
    return { x, y };
  }

  displayCanvas.addEventListener('pointerdown', (e) => {
    if (!docInfo || previewSanitized) return;
    displayCanvas.focus();
    const pt = getNormalizedPointer(e);

    // Check if clicking inside an existing rect on this page
    const pageRects = rects.filter((r) => r.pageIndex === currentPage);
    for (let i = pageRects.length - 1; i >= 0; i -= 1) {
      const r = pageRects[i];
      if (pt.x >= r.x && pt.x <= r.x + r.w && pt.y >= r.y && pt.y <= r.y + r.h) {
        selectedRectId = r.id;
        snapshotRects();
        dragState = {
          mode: 'move',
          id: r.id,
          startPt: pt,
          origX: r.x,
          origY: r.y,
        };
        displayCanvas.setPointerCapture?.(e.pointerId);
        drawOverlay();
        updateToolbarButtons();
        return;
      }
    }

    if (rects.length >= MAX_REDACTION_RECTS) {
      announce(`Maximum ${MAX_REDACTION_RECTS} redaction rectangles reached.`);
      return;
    }

    snapshotRects();
    const newRect = {
      id: `r-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
      pageIndex: currentPage,
      x: pt.x,
      y: pt.y,
      w: 0.001,
      h: 0.001,
    };
    rects.push(newRect);
    selectedRectId = newRect.id;
    dragState = { mode: 'draw', id: newRect.id, startPt: pt };
    displayCanvas.setPointerCapture?.(e.pointerId);
    drawOverlay();
  });

  displayCanvas.addEventListener('pointermove', (e) => {
    if (!dragState) return;
    const pt = getNormalizedPointer(e);
    const target = rects.find((r) => r.id === dragState.id);
    if (!target) return;

    if (dragState.mode === 'move') {
      const dx = pt.x - dragState.startPt.x;
      const dy = pt.y - dragState.startPt.y;
      target.x = Math.max(0, Math.min(1 - target.w, dragState.origX + dx));
      target.y = Math.max(0, Math.min(1 - target.h, dragState.origY + dy));
    } else {
      const x0 = Math.min(dragState.startPt.x, pt.x);
      const y0 = Math.min(dragState.startPt.y, pt.y);
      const x1 = Math.max(dragState.startPt.x, pt.x);
      const y1 = Math.max(dragState.startPt.y, pt.y);
      target.x = x0;
      target.y = y0;
      target.w = Math.max(0.005, x1 - x0);
      target.h = Math.max(0.005, y1 - y0);
    }
    drawOverlay();
  });

  displayCanvas.addEventListener('pointerup', () => {
    if (!dragState) return;
    const target = rects.find((r) => r.id === dragState.id);
    if (dragState.mode === 'draw' && target && (target.w < 0.01 || target.h < 0.01)) {
      target.w = Math.max(0.05, target.w);
      target.h = Math.max(0.05, target.h);
    }
    dragState = null;
    drawOverlay();
    updateToolbarButtons();
  });

  // Keyboard editing for selected region
  displayCanvas.addEventListener('keydown', (e) => {
    if (!selectedRectId) return;
    const target = rects.find((r) => r.id === selectedRectId);
    if (!target) return;

    if (e.key === 'Delete' || e.key === 'Backspace') {
      e.preventDefault();
      snapshotRects();
      rects = rects.filter((r) => r.id !== selectedRectId);
      selectedRectId = null;
      drawOverlay();
      updateToolbarButtons();
      return;
    }

    const step = 0.02;
    if (['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown'].includes(e.key)) {
      e.preventDefault();
      snapshotRects();
      if (e.shiftKey) {
        if (e.key === 'ArrowRight') target.w = Math.min(1 - target.x, target.w + step);
        if (e.key === 'ArrowLeft') target.w = Math.max(0.02, target.w - step);
        if (e.key === 'ArrowDown') target.h = Math.min(1 - target.y, target.h + step);
        if (e.key === 'ArrowUp') target.h = Math.max(0.02, target.h - step);
      } else {
        if (e.key === 'ArrowRight') target.x = Math.min(1 - target.w, target.x + step);
        if (e.key === 'ArrowLeft') target.x = Math.max(0, target.x - step);
        if (e.key === 'ArrowDown') target.y = Math.min(1 - target.h, target.y + step);
        if (e.key === 'ArrowUp') target.y = Math.max(0, target.y - step);
      }
      drawOverlay();
      updateToolbarButtons();
    }
  });

  prevBtn.addEventListener('click', () => {
    if (currentPage > 0) {
      currentPage -= 1;
      selectedRectId = null;
      renderThumbnails();
      renderCurrentPage();
    }
  });
  nextBtn.addEventListener('click', () => {
    if (docInfo?.format === 'pdf' && currentPage < docInfo.pageCount - 1) {
      currentPage += 1;
      selectedRectId = null;
      renderThumbnails();
      renderCurrentPage();
    }
  });
  zoomInBtn.addEventListener('click', () => {
    zoomFactor = Math.min(2.5, zoomFactor + 0.25);
    drawOverlay();
    updateToolbarButtons();
  });
  zoomOutBtn.addEventListener('click', () => {
    zoomFactor = Math.max(0.5, zoomFactor - 0.25);
    drawOverlay();
    updateToolbarButtons();
  });
  zoomFitBtn.addEventListener('click', () => {
    zoomFactor = 1;
    drawOverlay();
    updateToolbarButtons();
  });

  addKeyRectBtn.addEventListener('click', () => {
    if (!docInfo || rects.length >= MAX_REDACTION_RECTS) return;
    snapshotRects();
    const added = normalizeRedactionRect({
      pageIndex: currentPage,
      x: 0.1,
      y: 0.1,
      w: 0.3,
      h: 0.15,
    });
    rects.push(added);
    selectedRectId = added.id;
    drawOverlay();
    updateToolbarButtons();
    clearResult();
  });

  undoBtn.addEventListener('click', () => {
    if (undoStack.length === 0) return;
    redoStack.push(rects.map((r) => ({ ...r })));
    rects = undoStack.pop();
    selectedRectId = null;
    drawOverlay();
    updateToolbarButtons();
  });

  redoBtn.addEventListener('click', () => {
    if (redoStack.length === 0) return;
    undoStack.push(rects.map((r) => ({ ...r })));
    rects = redoStack.pop();
    selectedRectId = null;
    drawOverlay();
    updateToolbarButtons();
  });

  deleteSelBtn.addEventListener('click', () => {
    if (!selectedRectId) return;
    snapshotRects();
    rects = rects.filter((r) => r.id !== selectedRectId);
    selectedRectId = null;
    drawOverlay();
    updateToolbarButtons();
  });

  clearPageBtn.addEventListener('click', () => {
    if (!rects.some((r) => r.pageIndex === currentPage)) return;
    snapshotRects();
    rects = rects.filter((r) => r.pageIndex !== currentPage);
    selectedRectId = null;
    drawOverlay();
    updateToolbarButtons();
  });

  clearAllBtn.addEventListener('click', () => {
    if (rects.length === 0) return;
    snapshotRects();
    rects = [];
    selectedRectId = null;
    drawOverlay();
    updateToolbarButtons();
  });

  previewToggleBtn.addEventListener('click', () => {
    previewSanitized = !previewSanitized;
    previewToggleBtn.textContent = `Sanitized preview: ${previewSanitized ? 'On' : 'Off'}`;
    previewToggleBtn.setAttribute('aria-pressed', String(previewSanitized));
    drawOverlay();
  });

  confirmBox.addEventListener('change', onValidationChange);

  async function loadFile(file) {
    disposeResources();
    const raw = new Uint8Array(await file.arrayBuffer());
    const info = await inspectRedactionInput(raw);
    sourceBytes = raw;
    docInfo = info;
    currentPage = 0;
    zoomFactor = 1;
    rects = [];
    undoStack = [];
    redoStack = [];
    selectedRectId = null;
    confirmBox.checked = false;

    if (info.format === 'pdf') {
      pdfDoc = await openPdfJsDocument(raw);
    } else {
      const mimeMap = { jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp' };
      imageBitmap = await createImageBitmap(
        new Blob([raw], { type: mimeMap[info.format] || 'image/png' }),
        { imageOrientation: 'from-image' }
      );
    }

    editorWrap.hidden = false;
    renderThumbnails();
    await renderCurrentPage();
    return info;
  }

  async function exportRedacted(onStage) {
    if (!sourceBytes || !docInfo) {
      throw new Error('No file loaded for redaction.');
    }
    activeAbort = new AbortController();
    const signal = activeAbort.signal;
    try {
      if (docInfo.format === 'pdf') {
        const res = await redactPdfToImagePdf(sourceBytes, rects, { onStage, signal });
        return { ...res, format: 'pdf' };
      }
      const res = await redactImageToPng(sourceBytes, rects, { signal });
      return { ...res, format: 'png' };
    } finally {
      activeAbort = null;
    }
  }

  function disposeResources() {
    renderSeq += 1;
    if (activeAbort) {
      activeAbort.abort();
      activeAbort = null;
    }
    if (pdfDoc) {
      void destroyPdfJsDocument(pdfDoc);
    }
    pdfDoc = null;
    if (imageBitmap && typeof imageBitmap.close === 'function') {
      imageBitmap.close();
    }
    imageBitmap = null;
    sourceBytes = null;
    docInfo = null;
    if (baseCanvas) {
      baseCanvas.width = 0;
      baseCanvas.height = 0;
      baseCanvas = null;
    }
    displayCanvas.width = 0;
    displayCanvas.height = 0;
    editorWrap.hidden = true;
  }

  return {
    editorWrap,
    loadFile,
    exportRedacted,
    cancelExport: () => {
      activeAbort?.abort();
    },
    isValid: () => Boolean(docInfo) && rects.length > 0 && Boolean(confirmBox.checked),
    getDocInfo: () => docInfo,
    getRectCount: () => rects.length,
    dispose: disposeResources,
  };
}
