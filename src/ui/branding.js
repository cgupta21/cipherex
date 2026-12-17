/**
 * Keystone Lock signature animation controller (~1.8s).
 * Respects prefers-reduced-motion and never blocks application startup.
 */

/**
 * Check if reduced motion is preferred by the user.
 * @returns {boolean}
 */
export function prefersReducedMotion() {
  return Boolean(window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches);
}

/**
 * Replay the Keystone Lock SVG + CSS animation.
 * @param {HTMLElement|null} blueprintEl
 * @param {(msg: string) => void} [announce]
 */
export function playKeystoneAnimation(blueprintEl, announce) {
  if (!blueprintEl) {
    return;
  }

  const reduced = prefersReducedMotion();
  blueprintEl.dataset.reducedMotion = String(reduced);
  blueprintEl.classList.remove('animate');

  if (reduced) {
    if (announce) {
      announce('Logo displayed without motion because reduced motion is enabled.');
    }
    return;
  }

  // Trigger reflow so CSS animations restart cleanly.
  void blueprintEl.offsetWidth;
  blueprintEl.classList.add('animate');
}

/**
 * Initialize branding animation and replay button.
 * @param {HTMLElement|null} blueprintEl
 * @param {HTMLButtonElement|null} replayButton
 * @param {(msg: string) => void} [announce]
 */
export function initBrandingAnimation(blueprintEl, replayButton, announce) {
  playKeystoneAnimation(blueprintEl);

  if (replayButton) {
    replayButton.addEventListener('click', () => {
      playKeystoneAnimation(blueprintEl, announce);
    });
  }
}
