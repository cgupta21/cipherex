import {
  DEFAULT_PASSWORD_CONFIG,
  MAX_PASSWORD_LENGTH,
  MAX_PASSWORD_QUANTITY,
  MIN_PASSWORD_LENGTH,
  MIN_PASSWORD_QUANTITY,
  calculatePasswordEntropy,
  resolvePasswordConfig,
} from '../password/password-engine.js';
import { createSafeElement } from '../security/guards.js';
import { createCopyButton } from './hash-workspace.js';

/**
 * Create the Password Generator workspace controls, live entropy indicator,
 * and transient result renderer.
 */
export function createPasswordGeneratorControls({ onChange, onRegenerate, onClear, announce }) {
  let passwordsVisible = true;
  let lastPasswords = [];

  const wrap = createSafeElement('div', { className: 'pw-gen-controls' });

  // Length slider + numeric input
  const lengthField = createSafeElement('div', { className: 'field' });
  const lengthLabel = createSafeElement('label', {
    text: `Password length (${MIN_PASSWORD_LENGTH}–${MAX_PASSWORD_LENGTH})`,
    attrs: { for: 'pw-length-number' },
  });
  const lengthRow = createSafeElement('div', { className: 'pw-length-row' });
  const lengthRange = createSafeElement('input', {
    attrs: {
      id: 'pw-length-range',
      type: 'range',
      min: String(MIN_PASSWORD_LENGTH),
      max: String(MAX_PASSWORD_LENGTH),
      value: String(DEFAULT_PASSWORD_CONFIG.length),
      'aria-label': 'Password length slider',
    },
  });
  const lengthNumber = createSafeElement('input', {
    attrs: {
      id: 'pw-length-number',
      type: 'number',
      min: String(MIN_PASSWORD_LENGTH),
      max: String(MAX_PASSWORD_LENGTH),
      value: String(DEFAULT_PASSWORD_CONFIG.length),
    },
  });
  lengthRow.append(lengthRange, lengthNumber);
  lengthField.append(lengthLabel, lengthRow);

  // Quantity selector (1-20)
  const qtyField = createSafeElement('div', { className: 'field' });
  qtyField.appendChild(
    createSafeElement('label', {
      text: `Quantity (${MIN_PASSWORD_QUANTITY}–${MAX_PASSWORD_QUANTITY})`,
      attrs: { for: 'pw-quantity' },
    })
  );
  const qtyInput = createSafeElement('input', {
    attrs: {
      id: 'pw-quantity',
      type: 'number',
      min: String(MIN_PASSWORD_QUANTITY),
      max: String(MAX_PASSWORD_QUANTITY),
      value: String(DEFAULT_PASSWORD_CONFIG.quantity),
    },
  });
  qtyField.appendChild(qtyInput);

  const topGrid = createSafeElement('div', { className: 'field-grid' });
  topGrid.append(lengthField, qtyField);

  // Character categories & ambiguous toggle
  const catFieldset = createSafeElement('fieldset', { className: 'perm-fieldset' });
  catFieldset.appendChild(createSafeElement('legend', { text: 'Character sets & exclusions' }));
  const catGrid = createSafeElement('div', { className: 'perm-grid' });

  const toggles = [
    ['uppercase', 'Uppercase (A–Z)', true],
    ['lowercase', 'Lowercase (a–z)', true],
    ['numbers', 'Numbers (0–9)', true],
    ['special', 'Special (!@#$%...)', true],
    ['excludeAmbiguous', 'Exclude ambiguous (0, O, o, 1, l, I, |)', false],
  ];
  const boxes = {};
  for (const [key, labelText, defaultChecked] of toggles) {
    const id = key === 'excludeAmbiguous' ? 'pw-exclude-ambiguous' : `pw-cat-${key}`;
    const row = createSafeElement('label', { className: 'check-row', attrs: { for: id } });
    const box = createSafeElement('input', {
      attrs: { id, type: 'checkbox', ...(defaultChecked ? { checked: '' } : {}) },
    });
    box.checked = defaultChecked;
    box.addEventListener('change', () => {
      updateLiveSummary();
      onChange();
    });
    row.append(box, createSafeElement('span', { text: labelText }));
    catGrid.appendChild(row);
    boxes[key] = box;
  }
  catFieldset.appendChild(catGrid);

  // Live entropy & validation panel
  const entropyEl = createSafeElement('p', {
    className: 'pw-entropy',
    attrs: { id: 'pw-entropy-info', 'aria-live': 'polite' },
  });
  const validationEl = createSafeElement('p', {
    className: 'field-hint',
    attrs: { id: 'pw-validation-error', role: 'alert', hidden: '' },
  });
  validationEl.dataset.match = 'mismatch';

  wrap.append(topGrid, catFieldset, entropyEl, validationEl);

  function getConfig() {
    const rawLen = Number(lengthNumber.value);
    const rawQty = Number(qtyInput.value);
    return {
      length: Number.isFinite(rawLen) ? rawLen : NaN,
      quantity: Number.isFinite(rawQty) ? rawQty : NaN,
      uppercase: Boolean(boxes.uppercase.checked),
      lowercase: Boolean(boxes.lowercase.checked),
      numbers: Boolean(boxes.numbers.checked),
      special: Boolean(boxes.special.checked),
      excludeAmbiguous: Boolean(boxes.excludeAmbiguous.checked),
    };
  }

  function validateAndGetEntropy() {
    const cfg = getConfig();
    try {
      const resolved = resolvePasswordConfig(cfg);
      const entropy = calculatePasswordEntropy(resolved);
      return { valid: true, cfg, resolved, entropy, error: '' };
    } catch (err) {
      return {
        valid: false,
        cfg,
        resolved: null,
        entropy: null,
        error: err.userMessage || 'Invalid password configuration.',
      };
    }
  }

  function updateLiveSummary() {
    const status = validateAndGetEntropy();
    if (status.valid) {
      validationEl.hidden = true;
      validationEl.textContent = '';
      entropyEl.textContent = `Exact entropy: ${status.entropy.entropyBits.toFixed(1)} bits (${status.entropy.strengthLabel}) · Effective alphabet: ${status.entropy.alphabetSize} chars · Required categories: ${status.entropy.categoryCount}`;
    } else {
      validationEl.hidden = false;
      validationEl.textContent = status.error;
      entropyEl.textContent = 'Fix configuration to compute exact entropy.';
    }
    return status;
  }

  lengthRange.addEventListener('input', () => {
    lengthNumber.value = lengthRange.value;
    updateLiveSummary();
    onChange();
  });

  lengthNumber.addEventListener('input', () => {
    const n = Number(lengthNumber.value);
    if (Number.isInteger(n) && n >= MIN_PASSWORD_LENGTH && n <= MAX_PASSWORD_LENGTH) {
      lengthRange.value = String(n);
    }
    updateLiveSummary();
    onChange();
  });

  qtyInput.addEventListener('input', () => {
    updateLiveSummary();
    onChange();
  });

  updateLiveSummary();

  function renderPasswordResults(resultEl, { passwords, entropy }) {
    lastPasswords = passwords.slice();
    resultEl.replaceChildren();
    resultEl.className = 'work-result work-result-success';
    resultEl.setAttribute('role', 'status');

    resultEl.append(
      createSafeElement('strong', {
        text: `Generated ${passwords.length} ${passwords.length === 1 ? 'password' : 'passwords'} locally`,
      }),
      createSafeElement('p', {
        text: `Exact entropy: ${entropy.entropyBits.toFixed(1)} bits (${entropy.strengthLabel}) · Alphabet size: ${entropy.alphabetSize} chars. Clipboard may retain copied passwords.`,
      })
    );

    const toolbar = createSafeElement('div', { className: 'result-actions' });
    const toggleBtn = createSafeElement('button', {
      className: 'secondary',
      text: passwordsVisible ? 'Hide passwords' : 'Show passwords',
      attrs: { type: 'button', id: 'pw-visibility-toggle' },
    });
    const regenBtn = createSafeElement('button', {
      className: 'secondary',
      text: 'Regenerate',
      attrs: { type: 'button', id: 'pw-regenerate' },
    });
    const clearBtn = createSafeElement('button', {
      className: 'secondary',
      text: 'Clear',
      attrs: { type: 'button', id: 'pw-clear' },
    });

    toolbar.append(toggleBtn, regenBtn);
    if (passwords.length > 1) {
      const copyAllBtn = createCopyButton('Copy all', passwords.join('\n'), announce);
      copyAllBtn.id = 'pw-copy-all';
      toolbar.appendChild(copyAllBtn);
    }
    toolbar.appendChild(clearBtn);
    resultEl.appendChild(toolbar);

    const list = createSafeElement('ul', { className: 'digest-list pw-output-list' });
    const codeNodes = [];
    for (let i = 0; i < passwords.length; i += 1) {
      const pw = passwords[i];
      const row = createSafeElement('li', { className: 'digest-row pw-output-row' });
      const codeEl = createSafeElement('code', {
        className: 'digest-hex pw-output-value',
        text: passwordsVisible ? pw : '•'.repeat(pw.length),
      });
      codeEl.dataset.visible = String(passwordsVisible);
      codeNodes.push({ codeEl, pw });
      const copyBtn = createCopyButton(
        passwords.length === 1 ? 'Copy password' : `Copy #${i + 1}`,
        pw,
        announce
      );
      copyBtn.classList.add('pw-copy-btn');
      row.append(codeEl, copyBtn);
      list.appendChild(row);
    }
    resultEl.appendChild(list);

    toggleBtn.addEventListener('click', () => {
      passwordsVisible = !passwordsVisible;
      toggleBtn.textContent = passwordsVisible ? 'Hide passwords' : 'Show passwords';
      for (const item of codeNodes) {
        item.codeEl.textContent = passwordsVisible ? item.pw : '•'.repeat(item.pw.length);
        item.codeEl.dataset.visible = String(passwordsVisible);
      }
      announce(passwordsVisible ? 'Generated passwords shown.' : 'Generated passwords hidden.');
    });

    regenBtn.addEventListener('click', () => {
      onRegenerate();
    });

    clearBtn.addEventListener('click', () => {
      clearPasswords();
      onClear();
    });

    resultEl.hidden = false;
  }

  function clearPasswords() {
    lastPasswords.length = 0;
    lastPasswords = [];
  }

  return {
    wrap,
    getConfig,
    isValid: () => validateAndGetEntropy().valid,
    renderPasswordResults,
    clearPasswords,
  };
}
