import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { TOOLS } from '../../src/core/registry.js';
import { initApp } from '../../src/main.js';

const indexHtml = readFileSync(resolve(process.cwd(), 'index.html'), 'utf8');

function createMemoryStorage() {
  const store = new Map();
  return {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
    clear: () => store.clear(),
  };
}

function mountDom({ reducedMotion = false } = {}) {
  const bodyMatch = indexHtml.match(/<body[^>]*>([\s\S]*)<\/body>/i);
  document.body.innerHTML = bodyMatch ? bodyMatch[1] : '';
  document.documentElement.dataset.theme = 'dark';
  window.location.hash = '#home';
  Object.defineProperty(window, 'localStorage', {
    value: createMemoryStorage(),
    configurable: true,
    writable: true,
  });
  Object.defineProperty(window, 'isSecureContext', {
    value: true,
    configurable: true,
    writable: true,
  });
  window.Worker = vi.fn();
  window.scrollTo = vi.fn();
  window.HTMLElement.prototype.scrollIntoView = vi.fn();
  window.matchMedia = vi.fn().mockImplementation((query) => ({
    matches: query === '(prefers-reduced-motion: reduce)' ? reducedMotion : false,
    media: query,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
  }));
}

describe('CIPHEREX Phase 01 App', () => {
  beforeEach(() => {
    mountDom();
  });

  it('starts up with 12 tool cards and non-blocking Keystone animation', () => {
    const { cleanupRouter } = initApp();

    expect(document.querySelectorAll('#tool-grid .tool-card')).toHaveLength(12);
    expect(document.getElementById('landing').hidden).toBe(false);
    expect(document.getElementById('workspace').hidden).toBe(true);
    expect(document.getElementById('blueprint').classList.contains('animate')).toBe(true);

    cleanupRouter();
  });

  it('respects prefers-reduced-motion', () => {
    mountDom({ reducedMotion: true });
    const { cleanupRouter } = initApp();

    const blueprint = document.getElementById('blueprint');
    expect(blueprint.dataset.reducedMotion).toBe('true');
    expect(blueprint.classList.contains('animate')).toBe(false);

    cleanupRouter();
  });

  it('routes to all 12 workspaces with 11 active tools and 1 unavailable tool', () => {
    const { cleanupRouter } = initApp();
    const activeIds = new Set([
      'encrypt',
      'decrypt',
      'pdf-protect',
      'pdf-unlock',
      'metadata',
      'hash',
      'integrity',
      'password',
      'archive',
      'batch',
      'redact',
    ]);

    for (const tool of TOOLS) {
      window.location.hash = `#tool/${tool.id}`;
      window.dispatchEvent(new HashChangeEvent('hashchange'));

      expect(document.getElementById('landing').hidden).toBe(true);
      expect(document.getElementById('workspace').hidden).toBe(false);
      expect(document.getElementById('work-title').textContent).toBe(tool.title);

      const processBtn = document.getElementById('process');
      expect(processBtn.disabled).toBe(tool.id !== 'password');
      expect(processBtn.textContent).toBe(tool.actionLabel);

      if (activeIds.has(tool.id)) {
        expect(document.getElementById('work-status').textContent).toBe('ACTIVE');
        if (
          tool.id !== 'metadata' &&
          tool.id !== 'hash' &&
          tool.id !== 'integrity' &&
          tool.id !== 'password' &&
          tool.id !== 'batch' &&
          tool.id !== 'redact'
        ) {
          const pwInputs = document.querySelectorAll('#work-form input[type="password"]');
          expect(pwInputs.length).toBeGreaterThan(0);
          for (const pw of pwInputs) {
            expect(pw.disabled).toBe(false);
          }
        }
      } else {
        expect(document.getElementById('work-status').textContent).toBe('UNAVAILABLE');
        const disabledControls = document.querySelectorAll(
          '#work-form input:not([type="file"]), #work-form select'
        );
        for (const control of disabledControls) {
          expect(control.disabled).toBe(true);
        }
      }
    }

    cleanupRouter();
  });

  it('toggles password visibility and enables encrypt button only on matching passwords + file', () => {
    window.Worker = vi.fn();
    const { cleanupRouter } = initApp();

    window.location.hash = '#tool/encrypt';
    window.dispatchEvent(new HashChangeEvent('hashchange'));

    const picker = document.getElementById('file-picker');
    const mockFile = new File(['abc'], 'doc.txt', { type: 'text/plain' });
    Object.defineProperty(picker, 'files', { value: [mockFile], configurable: true });
    picker.dispatchEvent(new Event('change'));

    const pwInput = document.getElementById('field-password');
    const confirmInput = document.getElementById('field-confirm-password');
    const processBtn = document.getElementById('process');
    const toggleBtn = document.querySelector('.toggle-pw');

    expect(pwInput.type).toBe('password');
    toggleBtn.click();
    expect(pwInput.type).toBe('text');

    pwInput.value = 'secret-passphrase';
    pwInput.dispatchEvent(new Event('input'));
    expect(processBtn.disabled).toBe(true);

    confirmInput.value = 'mismatch';
    confirmInput.dispatchEvent(new Event('input'));
    expect(processBtn.disabled).toBe(true);

    confirmInput.value = 'secret-passphrase';
    confirmInput.dispatchEvent(new Event('input'));
    expect(processBtn.disabled).toBe(false);

    cleanupRouter();
  });

  it('filters tools by search query and category', () => {
    const { cleanupRouter } = initApp();

    const search = document.getElementById('search');
    search.value = 'redaction';
    search.dispatchEvent(new Event('input'));
    expect(document.querySelectorAll('#tool-grid .tool-card')).toHaveLength(1);
    expect(document.getElementById('empty').hidden).toBe(true);

    search.value = 'zzzz-nonexistent';
    search.dispatchEvent(new Event('input'));
    expect(document.querySelectorAll('#tool-grid .tool-card')).toHaveLength(0);
    expect(document.getElementById('empty').hidden).toBe(false);

    search.value = '';
    search.dispatchEvent(new Event('input'));
    const verifyBtn = document.querySelector('#filters button[data-category="Verify"]');
    verifyBtn.click();
    expect(document.querySelectorAll('#tool-grid .tool-card')).toHaveLength(3);

    cleanupRouter();
  });

  it('switches themes and persists preference in localStorage', () => {
    const { cleanupRouter } = initApp();
    const themeBtn = document.getElementById('theme');

    expect(document.documentElement.dataset.theme).toBe('dark');
    themeBtn.click();
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(window.localStorage.getItem('cipherex-theme')).toBe('light');

    cleanupRouter();
  });

  it('displays sanitized file metadata and clears it on workspace reset', () => {
    const { cleanupRouter } = initApp();

    window.location.hash = '#tool/encrypt';
    window.dispatchEvent(new HashChangeEvent('hashchange'));

    const picker = document.getElementById('file-picker');
    const mockFile = new File(['hello'], 'secret\u202E/report.txt', { type: 'text/plain' });
    Object.defineProperty(picker, 'files', { value: [mockFile], configurable: true });
    picker.dispatchEvent(new Event('change'));

    const items = document.querySelectorAll('.file-list li');
    expect(items).toHaveLength(1);
    expect(items[0].textContent).toContain('secret_report.txt');
    expect(document.getElementById('process').disabled).toBe(true);

    document.getElementById('reset').click();
    expect(document.querySelectorAll('.file-list li')).toHaveLength(0);

    cleanupRouter();
  });
});
