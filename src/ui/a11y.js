/**
 * Accessibility utilities: live-region announcer, menu keyboard handling, and focus management.
 */

/**
 * Create a screen-reader live announcer bound to a polite live region.
 * @param {HTMLElement|null} regionEl
 * @returns {(message: string) => void}
 */
export function createAnnouncer(regionEl) {
  return (message) => {
    if (!regionEl) {
      return;
    }
    regionEl.textContent = '';
    // Schedule text update so repeated identical announcements are still read.
    window.requestAnimationFrame(() => {
      regionEl.textContent = String(message ?? '');
    });
  };
}

/**
 * Enhance the <details class="more"> More Tools menu with Escape and outside-click dismissal.
 * @param {HTMLDetailsElement|null} detailsEl
 */
export function initMoreToolsMenu(detailsEl) {
  if (!detailsEl) {
    return;
  }

  const summary = detailsEl.querySelector('summary');

  const closeMenu = (returnFocus = false) => {
    if (detailsEl.open) {
      detailsEl.open = false;
      if (returnFocus && summary) {
        summary.focus();
      }
    }
  };

  detailsEl.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      event.stopPropagation();
      closeMenu(true);
    }
  });

  document.addEventListener('click', (event) => {
    if (detailsEl.open && !detailsEl.contains(event.target)) {
      closeMenu(false);
    }
  });
}

/**
 * Move focus to the main landmark when switching views.
 * @param {HTMLElement|null} mainEl
 */
export function focusMainLandmark(mainEl) {
  if (mainEl && typeof mainEl.focus === 'function') {
    mainEl.focus({ preventScroll: true });
  }
}
