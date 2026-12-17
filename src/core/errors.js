/**
 * Centralized error handling.
 * Ensures sensitive values, file contents, or raw stack traces are never exposed to the UI or logs.
 */

const SAFE_FALLBACK_MESSAGE = 'An unexpected interface error occurred. Please reset the workspace.';

/**
 * Convert an error into a safe, user-facing message.
 * @param {unknown} error
 * @returns {string}
 */
export function toSafeErrorMessage(error) {
  if (error && typeof error === 'object' && typeof error.userMessage === 'string') {
    return error.userMessage;
  }
  return SAFE_FALLBACK_MESSAGE;
}

/**
 * Create a structured application error with a safe user-facing message.
 * @param {string} code
 * @param {string} userMessage
 * @returns {Error & { code: string, userMessage: string }}
 */
export function createAppError(code, userMessage) {
  const err = new Error(userMessage);
  err.code = code;
  err.userMessage = userMessage;
  return err;
}

/**
 * Register global error handlers for unhandled runtime failures.
 * @param {(message: string) => void} onNotify
 */
export function registerGlobalErrorHandlers(onNotify) {
  window.addEventListener('error', (event) => {
    event.preventDefault();
    onNotify(toSafeErrorMessage(event.error));
  });

  window.addEventListener('unhandledrejection', (event) => {
    event.preventDefault();
    onNotify(toSafeErrorMessage(event.reason));
  });
}
