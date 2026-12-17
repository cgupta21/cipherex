import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  CHAR_CATEGORIES,
  DEFAULT_PASSWORD_CONFIG,
  MAX_PASSWORD_LENGTH,
  MAX_PASSWORD_QUANTITY,
  MIN_PASSWORD_LENGTH,
  calculatePasswordEntropy,
  generatePasswords,
  resolvePasswordConfig,
  sampleUnbiasedIndex,
} from '../../src/password/password-engine.js';
import { initApp } from '../../src/main.js';

describe('Phase 06 Password Generator Engine & Workspace', () => {
  it('generates default 24-char password with all 4 categories and valid bounds (8..128, 1..20)', () => {
    const def = generatePasswords();
    expect(def.passwords).toHaveLength(1);
    expect(def.passwords[0]).toHaveLength(DEFAULT_PASSWORD_CONFIG.length);
    for (const key of ['uppercase', 'lowercase', 'numbers', 'special']) {
      expect([...def.passwords[0]].some((c) => CHAR_CATEGORIES[key].includes(c))).toBe(true);
    }

    const minRes = generatePasswords({ length: MIN_PASSWORD_LENGTH, quantity: 1 });
    expect(minRes.passwords[0]).toHaveLength(MIN_PASSWORD_LENGTH);

    const maxRes = generatePasswords({
      length: MAX_PASSWORD_LENGTH,
      quantity: MAX_PASSWORD_QUANTITY,
    });
    expect(maxRes.passwords).toHaveLength(MAX_PASSWORD_QUANTITY);
    for (const pw of maxRes.passwords) {
      expect(pw).toHaveLength(MAX_PASSWORD_LENGTH);
    }
  });

  it('supports every individual category and excludes ambiguous characters cleanly', () => {
    for (const key of ['uppercase', 'lowercase', 'numbers', 'special']) {
      const cfg = {
        length: 16,
        uppercase: key === 'uppercase',
        lowercase: key === 'lowercase',
        numbers: key === 'numbers',
        special: key === 'special',
      };
      const res = generatePasswords(cfg);
      expect(res.passwords[0]).toHaveLength(16);
      for (const ch of res.passwords[0]) {
        expect(CHAR_CATEGORIES[key]).toContain(ch);
      }
    }

    const noAmb = generatePasswords({
      length: 64,
      quantity: 5,
      excludeAmbiguous: true,
    });
    const resolved = resolvePasswordConfig({ excludeAmbiguous: true });
    expect(resolved.alphabetSize).toBe(
      CHAR_CATEGORIES.uppercase.length -
        2 + // I, O
        (CHAR_CATEGORIES.lowercase.length - 2) + // l, o
        (CHAR_CATEGORIES.numbers.length - 2) + // 0, 1
        CHAR_CATEGORIES.special.length
    );
    for (const pw of noAmb.passwords) {
      expect(pw).not.toMatch(/[0Oo1lI|]/);
    }
  });

  it('rejects empty charsets, invalid lengths, invalid quantities, and impossible configurations', () => {
    expect(() =>
      generatePasswords({ uppercase: false, lowercase: false, numbers: false, special: false })
    ).toThrow(/at least one character category/i);
    expect(() => generatePasswords({ length: 7 })).toThrow(/between 8 and 128/i);
    expect(() => generatePasswords({ length: 129 })).toThrow(/between 8 and 128/i);
    expect(() => generatePasswords({ length: 12.5 })).toThrow(/between 8 and 128/i);
    expect(() => generatePasswords({ quantity: 0 })).toThrow(/between 1 and 20/i);
    expect(() => generatePasswords({ quantity: 21 })).toThrow(/between 1 and 20/i);
  });

  it('eliminates modulo bias via 32-bit rejection sampling and rejects biased/out-of-limit draws', () => {
    // range = 10 -> limit = 2^32 - (2^32 % 10) = 4294967290
    // Values 4294967290..4294967295 MUST be rejected, then 4294967289 -> index 9 accepted
    const sequence = [4294967295, 4294967290, 4294967289];
    let i = 0;
    const picked = sampleUnbiasedIndex(10, () => sequence[i++]);
    expect(i).toBe(3);
    expect(picked).toBe(9);
  });

  it('rejects candidates failing required-category inclusion and fails safely on bounded attempts', () => {
    // Deterministic RNG that always outputs 0 (first char = 'A', uppercase only)
    const alwaysZeroRng = (arr) => {
      arr.fill(0);
      return arr;
    };
    expect(() =>
      generatePasswords(
        { length: 8, uppercase: true, lowercase: true, numbers: false, special: false },
        { getRandomValues: alwaysZeroRng, maxCandidateAttempts: 4 }
      )
    ).toThrow(/bounded attempts/i);
  });

  it('fails securely when crypto.getRandomValues is unavailable', () => {
    const originalCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, 'crypto', {
      value: undefined,
      configurable: true,
    });
    try {
      expect(() => generatePasswords()).toThrow(/crypto\.getRandomValues/i);
    } finally {
      Object.defineProperty(globalThis, 'crypto', {
        value: originalCrypto,
        configurable: true,
      });
    }
  });

  it('computes exact inclusion-exclusion entropy matching small reference cases', () => {
    // Reference case: L=8, uppercase (26) + numbers (10) -> N=36
    // Exact valid count = 36^8 - 26^8 - 10^8
    const resolved = resolvePasswordConfig({
      length: 8,
      uppercase: true,
      lowercase: false,
      numbers: true,
      special: false,
    });
    const entropy = calculatePasswordEntropy(resolved);
    const expectedValid = 36n ** 8n - 26n ** 8n - 10n ** 8n;
    expect(entropy.validCount).toBe(expectedValid);
    expect(entropy.entropyBits).toBeCloseTo(Math.log2(Number(expectedValid)), 6);
    expect(entropy.entropyBits).toBeLessThan(entropy.unconstrainedBits);
  });

  it('clears transient passwords on reset and navigation without using persistent storage', async () => {
    document.documentElement.innerHTML = readFileSync('index.html', 'utf8');
    window.scrollTo = () => {};
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });
    localStorage.clear();
    sessionStorage.clear();

    const { cleanupRouter } = initApp();
    try {
      window.location.hash = '#tool/password';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
      await new Promise((r) => setTimeout(r, 0));

      document.getElementById('process').click();
      const generatedText = document.querySelector('.pw-output-value')?.textContent ?? '';
      expect(generatedText).toHaveLength(24);
      expect(JSON.stringify(localStorage)).not.toContain(generatedText);
      expect(sessionStorage.length).toBe(0);

      // Navigating away clears #work-result
      window.location.hash = '#tool/hash';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
      expect(document.getElementById('work-result').hidden).toBe(true);
      expect(document.querySelector('.pw-output-value')).toBeNull();
    } finally {
      cleanupRouter();
    }
  });

  it('invokes clipboard only on explicit user copy actions and handles clipboard failure safely', async () => {
    document.documentElement.innerHTML = readFileSync('index.html', 'utf8');
    window.scrollTo = () => {};
    Object.defineProperty(window, 'isSecureContext', { value: true, configurable: true });

    const copiedValues = [];
    Object.defineProperty(navigator, 'clipboard', {
      value: {
        writeText: async (txt) => {
          copiedValues.push(txt);
        },
      },
      configurable: true,
    });

    const { cleanupRouter } = initApp();
    try {
      window.location.hash = '#tool/password';
      window.dispatchEvent(new HashChangeEvent('hashchange'));
      await new Promise((r) => setTimeout(r, 0));

      document.getElementById('pw-quantity').value = '2';
      document.getElementById('pw-quantity').dispatchEvent(new Event('input'));
      document.getElementById('process').click();

      // Never copies automatically on generation
      expect(copiedValues).toHaveLength(0);

      const pw0 = document.querySelectorAll('.pw-output-value')[0].textContent;
      const pw1 = document.querySelectorAll('.pw-output-value')[1].textContent;
      document.querySelector('.pw-copy-btn').click();
      await new Promise((r) => setTimeout(r, 0));
      expect(copiedValues).toEqual([pw0]);

      document.querySelector('#pw-copy-all').click();
      await new Promise((r) => setTimeout(r, 0));
      expect(copiedValues).toEqual([pw0, `${pw0}\n${pw1}`]);

      // Clipboard failure is handled gracefully without throwing
      Object.defineProperty(navigator, 'clipboard', {
        value: {
          writeText: async () => {
            throw new Error('Permission denied');
          },
        },
        configurable: true,
      });
      document.querySelector('.pw-copy-btn').click();
      await new Promise((r) => setTimeout(r, 30));
      expect(document.getElementById('sr-announcer').textContent).toMatch(/failed to copy/i);
    } finally {
      cleanupRouter();
    }
  });
});
