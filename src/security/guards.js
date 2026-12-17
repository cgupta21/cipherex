/**
 * Shared security utilities for CIPHEREX.
 * - Treats all filenames and file metadata as untrusted input.
 * - Validates file counts, sizes, and types before any future processing.
 * - Verifies secure browser context requirements for Web Crypto.
 * - Releases file references and object URLs deterministically.
 */

// eslint-disable-next-line no-control-regex
const CONTROL_AND_BIDI_CHARS = /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g;
const PATH_SEPARATORS = /[/\\]+/g;

/**
 * Check whether the current browser context supports Web Crypto operations.
 * Future Phase 02+ cryptographic operations require a secure context (HTTPS or localhost).
 * @returns {{ secureContext: boolean, subtleCrypto: boolean, randomValues: boolean, supported: boolean }}
 */
export function checkCryptoContext() {
  const secureContext = Boolean(window.isSecureContext);
  const cryptoObj = window.crypto;
  const subtleCrypto = Boolean(cryptoObj && cryptoObj.subtle);
  const randomValues = Boolean(cryptoObj && typeof cryptoObj.getRandomValues === 'function');

  return {
    secureContext,
    subtleCrypto,
    randomValues,
    supported: secureContext && subtleCrypto && randomValues,
  };
}

/**
 * Sanitize an untrusted filename for safe UI display.
 * Removes control characters, BiDi overrides, and path separators.
 * @param {string} rawName
 * @param {number} maxLength
 * @returns {string}
 */
export function sanitizeFilename(rawName, maxLength = 140) {
  const cleaned = String(rawName ?? '')
    .replace(CONTROL_AND_BIDI_CHARS, '')
    .replace(PATH_SEPARATORS, '_')
    .trim();

  if (!cleaned) {
    return 'unnamed-file';
  }

  if (cleaned.length <= maxLength) {
    return cleaned;
  }

  const dotIndex = cleaned.lastIndexOf('.');
  if (dotIndex > 0 && cleaned.length - dotIndex <= 12) {
    const ext = cleaned.slice(dotIndex);
    const stemLimit = Math.max(8, maxLength - ext.length - 1);
    return `${cleaned.slice(0, stemLimit)}…${ext}`;
  }

  return `${cleaned.slice(0, maxLength - 1)}…`;
}

/**
 * Format a byte count for human-readable display.
 * @param {number} bytes
 * @returns {string}
 */
export function formatByteSize(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KiB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

/**
 * Validate selected files against tool constraints.
 * Never reads file contents.
 * @param {FileList|Array<File>} fileList
 * @param {object|null} limits
 * @returns {{ validFiles: Array<object>, errors: Array<string> }}
 */
export function validateSelectedFiles(fileList, limits) {
  const files = Array.from(fileList ?? []);
  const errors = [];
  const validFiles = [];

  if (!limits || files.length === 0) {
    return { validFiles, errors };
  }

  if (files.length > limits.maxFiles) {
    errors.push(
      `Too many files selected (${files.length}). Maximum allowed for this tool is ${limits.maxFiles}.`
    );
  }

  const boundedFiles = files.slice(0, limits.maxFiles);
  let totalBytes = 0;

  const minSize = Number.isFinite(limits.minFileSizeBytes) ? limits.minFileSizeBytes : 1;

  for (const file of boundedFiles) {
    const displayName = sanitizeFilename(file?.name);
    const size = Number(file?.size ?? 0);
    const mime = String(file?.type ?? '').trim() || 'application/octet-stream';

    if (!Number.isFinite(size) || size < 0) {
      errors.push(`${displayName}: Invalid file size.`);
      continue;
    }

    if (size < minSize) {
      if (minSize === 1) {
        errors.push(`${displayName}: Empty (0 B) files cannot be processed.`);
      } else {
        errors.push(
          `${displayName}: File is smaller than minimum size (${formatByteSize(minSize)}).`
        );
      }
      continue;
    }

    if (size > limits.maxFileSizeBytes) {
      errors.push(
        `${displayName}: Exceeds maximum file size of ${formatByteSize(limits.maxFileSizeBytes)}.`
      );
      continue;
    }

    if (Array.isArray(limits.acceptExtensions) && limits.acceptExtensions.length > 0) {
      const lowerName = displayName.toLowerCase();
      const matchesExt = limits.acceptExtensions.some((ext) => lowerName.endsWith(ext));
      const matchesMime =
        Array.isArray(limits.acceptMimeTypes) && limits.acceptMimeTypes.includes(mime);

      if (!matchesExt && !matchesMime) {
        errors.push(
          `${displayName}: Unsupported file type. Expected ${limits.acceptExtensions.join(', ')}.`
        );
        continue;
      }
    }

    if (totalBytes + size > limits.maxTotalBytes) {
      errors.push(
        `${displayName}: Total selection exceeds ${formatByteSize(limits.maxTotalBytes)} limit.`
      );
      continue;
    }

    totalBytes += size;
    validFiles.push({
      displayName,
      size,
      formattedSize: formatByteSize(size),
      type: mime,
      fileRef: file,
      objectUrl: null,
    });
  }

  return { validFiles, errors };
}

/**
 * Release file references and revoke any temporary object URLs.
 * @param {Array<object>} fileEntries
 */
export function releaseFileReferences(fileEntries) {
  if (!Array.isArray(fileEntries)) {
    return;
  }
  for (const entry of fileEntries) {
    if (entry && typeof entry.objectUrl === 'string' && entry.objectUrl.startsWith('blob:')) {
      try {
        URL.revokeObjectURL(entry.objectUrl);
      } catch {
        // Ignore revocation errors.
      }
      entry.objectUrl = null;
    }
    if (entry && 'fileRef' in entry) {
      entry.fileRef = null;
    }
  }
}

/**
 * Create a DOM element safely using textContent (never innerHTML).
 * @param {string} tag
 * @param {object} [options]
 * @returns {HTMLElement}
 */
export function createSafeElement(tag, options = {}) {
  const el = document.createElement(tag);
  if (options.className) {
    el.className = options.className;
  }
  if (options.text !== undefined) {
    el.textContent = String(options.text);
  }
  if (options.attrs) {
    for (const [key, value] of Object.entries(options.attrs)) {
      if (value !== undefined && value !== null) {
        el.setAttribute(key, String(value));
      }
    }
  }
  return el;
}

/**
 * Evaluate passphrase strength for non-blocking user guidance.
 * Does not trim or normalize the password.
 * @param {string} password
 * @returns {{ level: 'empty'|'weak'|'moderate'|'strong', label: string }}
 */
export function evaluatePasswordStrength(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return { level: 'empty', label: 'Enter a non-empty password or passphrase.' };
  }

  let classes = 0;
  if (/[a-z]/.test(password)) classes++;
  if (/[A-Z]/.test(password)) classes++;
  if (/[0-9]/.test(password)) classes++;
  if (/[^a-zA-Z0-9]/.test(password)) classes++;

  if (password.length >= 16 && classes >= 2) {
    return { level: 'strong', label: 'Strong passphrase length.' };
  }
  if (password.length >= 12 && classes >= 3) {
    return { level: 'strong', label: 'Strong password.' };
  }
  if (password.length >= 8 && classes >= 2) {
    return { level: 'moderate', label: 'Moderate — a longer unique passphrase is recommended.' };
  }
  return {
    level: 'weak',
    label: 'Weak — use at least 12+ characters with a unique passphrase.',
  };
}
