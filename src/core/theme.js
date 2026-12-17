const THEME_STORAGE_KEY = 'cipherex-theme';
const VALID_THEMES = new Set(['dark', 'light']);

/**
 * Read persisted theme preference safely.
 * Only theme preference is ever persisted in localStorage.
 * @returns {'dark'|'light'}
 */
export function getStoredTheme() {
  try {
    const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
    return VALID_THEMES.has(stored) ? stored : 'dark';
  } catch {
    return 'dark';
  }
}

/**
 * Apply theme to document root and update toggle control.
 * @param {'dark'|'light'} theme
 * @param {HTMLButtonElement|null} toggleButton
 * @returns {'dark'|'light'}
 */
export function applyTheme(theme, toggleButton = null) {
  const resolved = VALID_THEMES.has(theme) ? theme : 'dark';
  document.documentElement.dataset.theme = resolved;

  if (toggleButton) {
    const nextTheme = resolved === 'dark' ? 'light' : 'dark';
    toggleButton.textContent = resolved === 'dark' ? '☀' : '☾';
    toggleButton.setAttribute('aria-label', `Switch to ${nextTheme} theme`);
    toggleButton.setAttribute('aria-pressed', String(resolved === 'light'));
  }

  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, resolved);
  } catch {
    // Ignore storage errors in restricted environments.
  }

  return resolved;
}

/**
 * Initialize theme controller.
 * @param {HTMLButtonElement|null} toggleButton
 */
export function initTheme(toggleButton) {
  const initial = getStoredTheme();
  applyTheme(initial, toggleButton);

  if (!toggleButton) {
    return;
  }

  toggleButton.addEventListener('click', () => {
    const current = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
    const next = current === 'dark' ? 'light' : 'dark';
    applyTheme(next, toggleButton);
  });
}
