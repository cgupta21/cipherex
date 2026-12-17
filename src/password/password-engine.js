import { createAppError } from '../core/errors.js';

export const MIN_PASSWORD_LENGTH = 8;
export const MAX_PASSWORD_LENGTH = 128;
export const DEFAULT_PASSWORD_LENGTH = 24;
export const MIN_PASSWORD_QUANTITY = 1;
export const MAX_PASSWORD_QUANTITY = 20;
export const DEFAULT_PASSWORD_QUANTITY = 1;

export const MAX_CANDIDATE_ATTEMPTS = 256;
export const MAX_REJECTION_DRAWS_PER_CALL = 200_000;

const AMBIGUOUS_CHARS = new Set(['0', 'O', 'o', '1', 'l', 'I', '|']);

export const CHAR_CATEGORIES = Object.freeze({
  uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  lowercase: 'abcdefghijklmnopqrstuvwxyz',
  numbers: '0123456789',
  special: '!@#$%^&*()-_=+[]{}:;,.?/~',
});

export const DEFAULT_PASSWORD_CONFIG = Object.freeze({
  length: DEFAULT_PASSWORD_LENGTH,
  quantity: DEFAULT_PASSWORD_QUANTITY,
  uppercase: true,
  lowercase: true,
  numbers: true,
  special: true,
  excludeAmbiguous: false,
});

function filterAmbiguous(chars) {
  let out = '';
  for (const ch of chars) {
    if (!AMBIGUOUS_CHARS.has(ch)) {
      out += ch;
    }
  }
  return out;
}

/**
 * Validate configuration and build the effective character sets.
 * @param {object} [rawConfig]
 */
export function resolvePasswordConfig(rawConfig = {}) {
  const config = { ...DEFAULT_PASSWORD_CONFIG, ...rawConfig };

  if (
    !Number.isInteger(config.length) ||
    config.length < MIN_PASSWORD_LENGTH ||
    config.length > MAX_PASSWORD_LENGTH
  ) {
    throw createAppError(
      'INVALID_CONFIG',
      `Password length must be an integer between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH}.`
    );
  }

  if (
    !Number.isInteger(config.quantity) ||
    config.quantity < MIN_PASSWORD_QUANTITY ||
    config.quantity > MAX_PASSWORD_QUANTITY
  ) {
    throw createAppError(
      'INVALID_CONFIG',
      `Quantity must be an integer between ${MIN_PASSWORD_QUANTITY} and ${MAX_PASSWORD_QUANTITY}.`
    );
  }

  const excludeAmbiguous = Boolean(config.excludeAmbiguous);
  const selectedCategories = [];
  for (const key of ['uppercase', 'lowercase', 'numbers', 'special']) {
    if (config[key]) {
      const chars = excludeAmbiguous ? filterAmbiguous(CHAR_CATEGORIES[key]) : CHAR_CATEGORIES[key];
      selectedCategories.push({ key, chars, set: new Set(chars) });
    }
  }

  if (selectedCategories.length === 0) {
    throw createAppError(
      'EMPTY_CHARSET',
      'Select at least one character category (uppercase, lowercase, numbers, or special).'
    );
  }

  if (config.length < selectedCategories.length) {
    throw createAppError(
      'IMPOSSIBLE_CONFIG',
      `Password length (${config.length}) cannot be less than the number of required categories (${selectedCategories.length}).`
    );
  }

  const combinedAlphabet = selectedCategories.map((c) => c.chars).join('');
  return {
    length: config.length,
    quantity: config.quantity,
    excludeAmbiguous,
    selectedCategories,
    combinedAlphabet,
    alphabetSize: combinedAlphabet.length,
  };
}

/**
 * Compute log2(n) accurately for an arbitrary positive BigInt.
 * @param {bigint} n
 * @returns {number}
 */
export function log2BigInt(n) {
  if (n <= 0n) return 0;
  const bitLen = n.toString(2).length;
  if (bitLen <= 53) {
    return Math.log2(Number(n));
  }
  const shift = BigInt(bitLen - 53);
  const top53 = Number(n >> shift);
  return bitLen - 53 + Math.log2(top53);
}

/**
 * Compute exact entropy in bits for uniform sampling over all length-L strings
 * that contain at least one character from each selected disjoint category,
 * using the Inclusion-Exclusion Principle.
 *
 * @param {object} resolvedConfig
 * @returns {{ entropyBits: number, unconstrainedBits: number, alphabetSize: number, categoryCount: number, validCount: bigint, strengthLabel: string }}
 */
export function calculatePasswordEntropy(resolvedConfig) {
  const { length, selectedCategories, alphabetSize } = resolvedConfig;
  const k = selectedCategories.length;
  const L = BigInt(length);
  const N = BigInt(alphabetSize);

  let validCount = 0n;
  const totalMasks = 1 << k;
  for (let mask = 0; mask < totalMasks; mask += 1) {
    let excludedSize = 0n;
    let bitsSet = 0;
    for (let i = 0; i < k; i += 1) {
      if ((mask & (1 << i)) !== 0) {
        excludedSize += BigInt(selectedCategories[i].chars.length);
        bitsSet += 1;
      }
    }
    const base = N - excludedSize;
    const term = base ** L;
    validCount += bitsSet % 2 === 0 ? term : -term;
  }

  const entropyBits = log2BigInt(validCount);
  const unconstrainedBits = length * Math.log2(alphabetSize);

  let strengthLabel = 'Fair';
  if (entropyBits >= 100) {
    strengthLabel = 'Very Strong';
  } else if (entropyBits >= 72) {
    strengthLabel = 'Strong';
  } else if (entropyBits >= 50) {
    strengthLabel = 'Moderate';
  }

  return {
    entropyBits,
    unconstrainedBits,
    alphabetSize,
    categoryCount: k,
    validCount,
    strengthLabel,
  };
}

/**
 * Create a buffered uint32 reader backed by crypto.getRandomValues() (or a test-only provider).
 * @param {(arr: Uint32Array) => Uint32Array} [getRandomValuesFn]
 */
function createRandomUint32Reader(getRandomValuesFn) {
  const provider =
    getRandomValuesFn ??
    ((arr) => {
      const cryptoObj = globalThis.crypto;
      if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
        throw createAppError(
          'CRYPTO_UNAVAILABLE',
          'Cryptographically secure randomness (crypto.getRandomValues) is unavailable in this browser context.'
        );
      }
      return cryptoObj.getRandomValues(arr);
    });

  // Validate availability upfront even before first draw
  if (!getRandomValuesFn) {
    const cryptoObj = globalThis.crypto;
    if (!cryptoObj || typeof cryptoObj.getRandomValues !== 'function') {
      throw createAppError(
        'CRYPTO_UNAVAILABLE',
        'Cryptographically secure randomness (crypto.getRandomValues) is unavailable in this browser context.'
      );
    }
  }

  const buf = new Uint32Array(256);
  let idx = buf.length;
  let totalDraws = 0;

  return () => {
    totalDraws += 1;
    if (totalDraws > MAX_REJECTION_DRAWS_PER_CALL) {
      throw createAppError(
        'SAMPLING_BOUND_EXCEEDED',
        'Random sampling exceeded safety bounds; password generation aborted.'
      );
    }
    if (idx >= buf.length) {
      provider(buf);
      idx = 0;
    }
    const val = buf[idx] >>> 0;
    idx += 1;
    return val;
  };
}

/**
 * Unbiased integer sampling in [0, rangeExclusive) using 32-bit rejection sampling.
 * Eliminates modulo bias completely.
 * @param {number} rangeExclusive
 * @param {() => number} nextUint32
 * @returns {number}
 */
export function sampleUnbiasedIndex(rangeExclusive, nextUint32) {
  if (!Number.isInteger(rangeExclusive) || rangeExclusive <= 0 || rangeExclusive > 0x100000000) {
    throw createAppError('INVALID_CONFIG', 'Invalid sampling range.');
  }
  const maxUint32 = 0x100000000;
  const limit = maxUint32 - (maxUint32 % rangeExclusive);
  while (true) {
    const value = nextUint32();
    if (value < limit) {
      return value % rangeExclusive;
    }
  }
}

function meetsAllCategories(candidate, selectedCategories) {
  for (const cat of selectedCategories) {
    let found = false;
    for (let i = 0; i < candidate.length; i += 1) {
      if (cat.set.has(candidate[i])) {
        found = true;
        break;
      }
    }
    if (!found) {
      return false;
    }
  }
  return true;
}

/**
 * Generate 1..20 cryptographically random passwords using unbiased rejection sampling
 * and uniform complete-candidate rejection for required character categories.
 *
 * @param {object} [rawConfig]
 * @param {object} [options]
 * @param {(arr: Uint32Array) => Uint32Array} [options.getRandomValues] Test-only injection
 * @param {number} [options.maxCandidateAttempts]
 * @returns {{ passwords: string[], config: object, entropy: object }}
 */
export function generatePasswords(rawConfig = {}, options = {}) {
  const resolved = resolvePasswordConfig(rawConfig);
  const entropy = calculatePasswordEntropy(resolved);
  const nextUint32 = createRandomUint32Reader(options.getRandomValues);
  const maxAttempts = options.maxCandidateAttempts ?? MAX_CANDIDATE_ATTEMPTS;

  const passwords = [];
  for (let q = 0; q < resolved.quantity; q += 1) {
    let accepted = null;
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      let candidate = '';
      for (let i = 0; i < resolved.length; i += 1) {
        const idx = sampleUnbiasedIndex(resolved.alphabetSize, nextUint32);
        candidate += resolved.combinedAlphabet[idx];
      }
      if (meetsAllCategories(candidate, resolved.selectedCategories)) {
        accepted = candidate;
        break;
      }
    }
    if (accepted === null) {
      throw createAppError(
        'SAMPLING_BOUND_EXCEEDED',
        'Could not generate a password satisfying all required character categories within bounded attempts.'
      );
    }
    passwords.push(accepted);
  }

  return {
    passwords,
    config: {
      length: resolved.length,
      quantity: resolved.quantity,
      excludeAmbiguous: resolved.excludeAmbiguous,
      categories: resolved.selectedCategories.map((c) => c.key),
    },
    entropy,
  };
}
