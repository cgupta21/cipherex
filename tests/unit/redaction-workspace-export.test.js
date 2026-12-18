import { beforeEach, describe, expect, it, vi } from 'vitest';
import { getToolById } from '../../src/core/registry.js';
import { createWorkspaceState } from '../../src/core/state.js';
import { initWorkspaceView } from '../../src/ui/workspace.js';

const mockControls = vi.hoisted(() => ({ current: null }));

vi.mock('../../src/ui/redaction-workspace.js', () => ({
  createRedactionWorkspaceControls: vi.fn(() => {
    const controls = {
      editorWrap: document.createElement('div'),
      loadFile: vi.fn(async (file) => {
        const isPdf = file.name.endsWith('.pdf');
        return isPdf ? { format: 'pdf', pageCount: 2 } : { format: 'png', width: 40, height: 40 };
      }),
      exportRedacted: vi.fn(async (onStage) => {
        onStage?.('packaging');
        return controls.nextResult;
      }),
      cancelExport: vi.fn(),
      isValid: vi.fn(() => true),
      getDocInfo: vi.fn(() => ({ format: 'png', width: 40, height: 40 })),
      getRectCount: vi.fn(() => 1),
      dispose: vi.fn(),
      nextResult: null,
    };
    mockControls.current = controls;
    return controls;
  }),
}));

function createWorkspaceElements() {
  const tags = [
    ['categoryEl', 'span'],
    ['titleEl', 'h1'],
    ['descEl', 'p'],
    ['statusBadgeEl', 'span'],
    ['noticeEl', 'div'],
    ['navEl', 'nav'],
    ['formEl', 'form'],
    ['stageEl', 'p'],
    ['resultEl', 'section'],
    ['processBtn', 'button'],
    ['cancelBtn', 'button'],
    ['resetBtn', 'button'],
    ['footnoteEl', 'p'],
  ];
  return Object.fromEntries(tags.map(([key, tag]) => [key, document.createElement(tag)]));
}

async function waitForEnabled(button) {
  await vi.waitFor(() => {
    expect(button.disabled).toBe(false);
  });
}

async function runRedactionExport({ fileName, mimeType, result }) {
  const elements = createWorkspaceElements();
  const state = createWorkspaceState();
  const announce = vi.fn();
  const workspaceView = initWorkspaceView({ state, elements, announce });
  workspaceView.renderWorkspace(getToolById('redact'));

  mockControls.current.nextResult = result;
  const picker = elements.formEl.querySelector('#file-picker');
  const file = new File([new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10])], fileName, {
    type: mimeType,
  });
  Object.defineProperty(picker, 'files', { value: [file], configurable: true });
  picker.dispatchEvent(new Event('change'));

  await vi.waitFor(() => {
    expect(mockControls.current.loadFile).toHaveBeenCalledTimes(1);
  });
  await waitForEnabled(elements.processBtn);

  elements.processBtn.click();

  await vi.waitFor(() => {
    expect(elements.resultEl.hidden).toBe(false);
  });

  return { elements, announce };
}

describe('Phase 08 Permanent Redaction workspace export', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockControls.current = null;
    Object.defineProperty(window, 'isSecureContext', {
      value: true,
      configurable: true,
      writable: true,
    });
    Object.defineProperty(window, 'crypto', {
      value: globalThis.crypto,
      configurable: true,
      writable: true,
    });
    window.Worker = vi.fn();
    URL.createObjectURL = vi.fn(() => 'blob:cipherex-redacted-output');
    URL.revokeObjectURL = vi.fn();
  });

  it('renders the PNG download result from the redaction export without a TDZ ReferenceError', async () => {
    const { elements, announce } = await runRedactionExport({
      fileName: 'sensitive.png',
      mimeType: 'image/png',
      result: {
        outputBytes: new Uint8Array([137, 80, 78, 71]),
        width: 40,
        height: 40,
        format: 'png',
      },
    });

    expect(elements.resultEl.classList.contains('work-result-success')).toBe(true);
    expect(elements.resultEl.textContent).toContain('Permanent redaction complete');
    expect(elements.resultEl.textContent).toContain('40×40');
    const link = elements.resultEl.querySelector('a[download="sensitive-redacted.png"]');
    expect(link).not.toBeNull();
    expect(elements.resultEl.textContent).not.toContain('Permanent redaction failed.');
    expect(announce).toHaveBeenLastCalledWith(
      'Sanitized file ready for download as sensitive-redacted.png.'
    );
  });

  it('renders the PDF download result from the redaction export without a TDZ ReferenceError', async () => {
    const { elements, announce } = await runRedactionExport({
      fileName: 'secret.pdf',
      mimeType: 'application/pdf',
      result: {
        outputBytes: new Uint8Array([37, 80, 68, 70]),
        pageCount: 2,
        format: 'pdf',
      },
    });

    expect(elements.resultEl.classList.contains('work-result-success')).toBe(true);
    expect(elements.resultEl.textContent).toContain('Permanent redaction complete');
    expect(elements.resultEl.textContent).toContain('2-page image-only PDF');
    const link = elements.resultEl.querySelector('a[download="secret-redacted.pdf"]');
    expect(link).not.toBeNull();
    expect(elements.resultEl.textContent).not.toContain('Permanent redaction failed.');
    expect(announce).toHaveBeenLastCalledWith(
      'Sanitized file ready for download as secret-redacted.pdf.'
    );
  });
});
