import {
  MAX_PRIVATE_KEY_CONTAINER_BYTES,
  MAX_PUBLIC_KEY_BYTES,
  MAX_SIGNATURE_INPUT_BYTES,
  SIGNATURE_ALGORITHM_LABEL,
  SIGNATURE_BYTES,
  SIGNATURE_CURVE_LABEL,
  SIGNATURE_FORMAT_LABEL,
} from '../signature/signature-constants.js';
import {
  createSafeElement,
  evaluatePasswordStrength,
  formatByteSize,
  sanitizeFilename,
  validateSelectedFiles,
} from '../security/guards.js';

/**
 * Build a safe detached-signature download filename from an untrusted original
 * filename. Preserves Unicode text while removing control characters, BiDi
 * overrides, and path separators.
 * @param {string} originalName
 * @returns {string}
 */
export function buildSignatureFilename(originalName) {
  const clean = sanitizeFilename(originalName || 'file', 120);
  return `${clean}.sig`;
}

function createUploadZone({ id, title, subtitle, accept, onFiles }) {
  const wrap = createSafeElement('div', { className: 'sign-upload' });
  const drop = createSafeElement('label', {
    className: 'drop drop-compact',
    attrs: { for: id },
  });
  const input = createSafeElement('input', {
    attrs: {
      id,
      type: 'file',
      'aria-label': title,
      ...(accept ? { accept } : {}),
    },
  });
  const errorList = createSafeElement('ul', {
    className: 'error-list',
    attrs: { role: 'alert', 'aria-live': 'assertive', hidden: '' },
  });
  const fileList = createSafeElement('ul', {
    className: 'file-list',
    attrs: { 'aria-live': 'polite' },
  });

  drop.append(
    createSafeElement('strong', { text: title }),
    input,
    createSafeElement('small', { text: subtitle })
  );
  wrap.append(drop, errorList, fileList);

  input.addEventListener('change', () => {
    onFiles(input.files);
    input.value = '';
  });
  drop.addEventListener('dragover', (event) => {
    event.preventDefault();
    drop.classList.add('is-dragover');
  });
  drop.addEventListener('dragleave', () => drop.classList.remove('is-dragover'));
  drop.addEventListener('drop', (event) => {
    event.preventDefault();
    drop.classList.remove('is-dragover');
    if (event.dataTransfer?.files) {
      onFiles(event.dataTransfer.files);
    }
  });

  function renderFeedback(entry, errors) {
    errorList.replaceChildren();
    errorList.hidden = errors.length === 0;
    for (const message of errors) {
      errorList.appendChild(createSafeElement('li', { text: message }));
    }

    fileList.replaceChildren();
    if (entry) {
      fileList.appendChild(
        createSafeElement('li', {
          text: `${entry.displayName} — ${entry.formattedSize || formatByteSize(entry.size)}`,
        })
      );
    }
  }

  return { wrap, drop, input, errorList, fileList, renderFeedback };
}

function createDisclosure(title, items, id) {
  const box = createSafeElement('div', {
    className: 'sign-disclosure',
    attrs: { ...(id ? { id } : {}) },
  });
  box.appendChild(createSafeElement('strong', { text: title }));
  const list = createSafeElement('ul');
  for (const item of items) {
    list.appendChild(createSafeElement('li', { text: item }));
  }
  box.appendChild(list);
  return box;
}

/**
 * Create the Digital Signatures workspace controls with three modes:
 * Generate Key Pair, Sign File, and Verify Signature.
 */
export function createSignatureWorkspaceControls({
  createPasswordField,
  fileLimits,
  inspectPublicKey,
  onModeChange,
  onChange,
  clearResult,
  announce,
}) {
  let mode = 'keygen';
  let disposed = false;
  let hasGeneratedKeyPair = false;
  let publicKeyInfo = null;
  let publicKeyInspectToken = 0;

  const entries = {
    signFile: null,
    signKey: null,
    verifyFile: null,
    verifySignature: null,
    verifyPublicKey: null,
  };

  const wrap = createSafeElement('div', {
    className: 'signature-workspace',
    attrs: { id: 'sign-controls' },
  });

  const modeBar = createSafeElement('div', {
    className: 'mode-toggle',
    attrs: { role: 'group', 'aria-label': 'Digital signature mode' },
  });
  const keygenBtn = createSafeElement('button', {
    className: 'mode-btn is-active',
    text: 'Generate Key Pair',
    attrs: { type: 'button', id: 'sign-mode-keygen', 'aria-pressed': 'true' },
  });
  const signBtn = createSafeElement('button', {
    className: 'mode-btn',
    text: 'Sign File',
    attrs: { type: 'button', id: 'sign-mode-sign', 'aria-pressed': 'false' },
  });
  const verifyBtn = createSafeElement('button', {
    className: 'mode-btn',
    text: 'Verify Signature',
    attrs: { type: 'button', id: 'sign-mode-verify', 'aria-pressed': 'false' },
  });
  modeBar.append(keygenBtn, signBtn, verifyBtn);

  // ---------- Generate Key Pair panel ----------
  const keygenPanel = createSafeElement('section', {
    className: 'sign-panel',
    attrs: { id: 'sign-panel-keygen', 'aria-label': 'Generate signing key pair' },
  });
  const keygenDisclosure = createDisclosure(
    'Key pair security and key-loss warnings',
    [
      `Generated locally in a dedicated Web Worker with native Web Crypto (${SIGNATURE_ALGORITHM_LABEL}, ${SIGNATURE_CURVE_LABEL}). Keys are never uploaded, logged, or saved by CIPHEREX.`,
      'Save both downloads now. If you lose the encrypted private key or its password, you cannot sign with it—CIPHEREX cannot recover keys or passwords.',
      'The encrypted private key is a password-protected CIPHEREX v1 container. Decrypting it with the general File Decryption tool exposes the raw PKCS#8 private key.',
      'Private keys are never copied automatically. JavaScript cannot guarantee physical RAM erasure; treat the private key file and password as sensitive.',
      'The public key is not secret, but verifiers must trust it only after confirming its fingerprint through an independent channel.',
    ],
    'sign-keygen-disclosures'
  );

  const keygenFieldGrid = createSafeElement('div', { className: 'field-grid' });
  const keygenPw = createPasswordField(
    { id: 'sign-keygen-password', label: 'Private key encryption password' },
    'new-password',
    'Enter a strong password for the private key container'
  );
  const keygenStrengthEl = createSafeElement('small', {
    className: 'field-hint',
    text: 'Enter a non-empty password or passphrase.',
  });
  keygenPw.wrap.appendChild(keygenStrengthEl);

  const keygenConfirm = createPasswordField(
    { id: 'sign-keygen-confirm-password', label: 'Confirm private key password' },
    'new-password',
    'Confirm private key password'
  );
  const keygenMatchEl = createSafeElement('small', { className: 'field-hint', text: '' });
  keygenConfirm.wrap.appendChild(keygenMatchEl);
  keygenFieldGrid.append(keygenPw.wrap, keygenConfirm.wrap);

  const regenWrap = createSafeElement('label', {
    className: 'check-row auth-confirm',
    attrs: {
      id: 'sign-keygen-regenerate-wrap',
      for: 'sign-keygen-confirm-regenerate',
      hidden: '',
    },
  });
  const regenCheckbox = createSafeElement('input', {
    attrs: { id: 'sign-keygen-confirm-regenerate', type: 'checkbox' },
  });
  regenWrap.append(
    regenCheckbox,
    createSafeElement('span', {
      text: 'I understand that regenerating replaces the displayed key pair and that previously generated private keys cannot be recovered by CIPHEREX.',
    })
  );
  regenCheckbox.addEventListener('change', onChange);

  keygenPanel.append(keygenDisclosure, keygenFieldGrid, regenWrap);

  // ---------- Sign File panel ----------
  const signPanel = createSafeElement('section', {
    className: 'sign-panel',
    attrs: { id: 'sign-panel-sign', 'aria-label': 'Sign file', hidden: '' },
  });
  const signDisclosure = createDisclosure('Detached ECDSA signing', [
    `Signs the exact original file bytes locally in a dedicated Web Worker using ${SIGNATURE_ALGORITHM_LABEL}. Web Crypto hashes the original bytes directly; no manual prehash or custom crypto is used.`,
    `The output is a detached ${SIGNATURE_BYTES}-byte IEEE P1363 signature (.sig). The original file is not modified or encrypted.`,
    'The encrypted private key is decrypted only inside the local signing worker for this operation. If the key or its password is lost, signing cannot be recovered.',
    'Share your public key separately through a trusted channel; anyone with it can verify your signatures.',
    'This is not an X.509, CMS, PAdES, OpenPGP, or certificate signature.',
  ]);

  const signUploadGrid = createSafeElement('div', { className: 'sign-upload-grid' });
  const signFileZone = createUploadZone({
    id: 'sign-file-picker',
    title: 'Drop original file here or choose locally',
    subtitle: 'Original file · 0 B to 50.00 MiB · empty files supported',
    onFiles: (rawList) => handleOriginalFiles('signFile', signFileZone, rawList),
  });
  const signKeyZone = createUploadZone({
    id: 'sign-key-picker',
    title: 'Drop encrypted private key here or choose locally',
    subtitle: 'Encrypted private key (.cipherex) · max 64 KiB',
    accept: '.cipherex',
    onFiles: (rawList) => handleSignKeyFile(rawList),
  });
  signUploadGrid.append(signFileZone.wrap, signKeyZone.wrap);

  const signPw = createPasswordField(
    { id: 'sign-sign-password', label: 'Private key password' },
    'current-password',
    'Enter password for the encrypted private key'
  );
  signPw.wrap.appendChild(
    createSafeElement('small', {
      className: 'field-hint',
      text: 'Used only for this local operation and cleared afterward. Never stored or transmitted.',
    })
  );
  signPanel.append(signDisclosure, signUploadGrid, signPw.wrap);

  // ---------- Verify Signature panel ----------
  const verifyPanel = createSafeElement('section', {
    className: 'sign-panel',
    attrs: { id: 'sign-panel-verify', 'aria-label': 'Verify signature', hidden: '' },
  });
  const verifyDisclosure = createDisclosure('Detached signature verification', [
    'Verification requires three inputs: the original file bytes, the detached .sig signature, and the public key you trust independently.',
    'VALID proves the signature matches the exact file bytes and selected public key (possession of the corresponding private key and file integrity). It does NOT prove identity, ownership, signing time, or legal validity.',
    'Never trust a public key bundled with a file or signature as identity proof. Confirm the SHA-256 fingerprint through a separate trusted channel.',
    'Filenames, timestamps, and metadata are not authenticated unless they are included in the signed file bytes.',
    'Malformed files, signatures, or keys are reported as input errors, distinct from a cryptographically INVALID signature result.',
  ]);

  const verifyUploadGrid = createSafeElement('div', { className: 'sign-upload-grid' });
  const verifyFileZone = createUploadZone({
    id: 'sign-verify-file-picker',
    title: 'Drop original file here or choose locally',
    subtitle: 'Original file · 0 B to 50.00 MiB',
    onFiles: (rawList) => handleOriginalFiles('verifyFile', verifyFileZone, rawList),
  });
  const verifySigZone = createUploadZone({
    id: 'sign-sig-picker',
    title: 'Drop detached .sig signature here or choose locally',
    subtitle: 'IEEE P1363 detached signature · exactly 64 bytes',
    accept: '.sig',
    onFiles: (rawList) => handleSignatureFile(rawList),
  });
  const verifyPubKeyZone = createUploadZone({
    id: 'sign-pubkey-picker',
    title: 'Drop trusted public key (.pem) here or choose locally',
    subtitle: 'SPKI PEM ECDSA P-256 public key · max 16 KiB',
    accept: '.pem',
    onFiles: (rawList) => handlePublicKeyFile(rawList),
  });
  verifyUploadGrid.append(verifyFileZone.wrap, verifySigZone.wrap, verifyPubKeyZone.wrap);

  const pubkeyInfoEl = createSafeElement('div', {
    className: 'sign-key-info',
    attrs: { id: 'sign-pubkey-info', 'aria-live': 'polite' },
  });
  pubkeyInfoEl.append(
    createSafeElement('span', {
      className: 'digest-alg',
      text: 'Selected public key SHA-256 fingerprint (SPKI DER)',
    }),
    createSafeElement('code', {
      className: 'digest-hex',
      attrs: { id: 'sign-pubkey-fingerprint', 'data-state': 'empty' },
      text: 'No public key inspected yet.',
    })
  );
  const pubkeyFingerprintEl = pubkeyInfoEl.querySelector('#sign-pubkey-fingerprint');
  verifyPanel.append(verifyDisclosure, verifyUploadGrid, pubkeyInfoEl);

  wrap.append(modeBar, keygenPanel, signPanel, verifyPanel);

  function updateKeygenHints() {
    const pw = keygenPw.input.value;
    const strength = evaluatePasswordStrength(pw);
    keygenStrengthEl.textContent = strength.label;
    keygenStrengthEl.dataset.strength = strength.level;

    if (!keygenConfirm.input.value) {
      keygenMatchEl.textContent = '';
      keygenMatchEl.dataset.match = '';
    } else if (pw === keygenConfirm.input.value) {
      keygenMatchEl.textContent = 'Passwords match.';
      keygenMatchEl.dataset.match = 'ok';
    } else {
      keygenMatchEl.textContent = 'Passwords do not match.';
      keygenMatchEl.dataset.match = 'mismatch';
    }
  }

  function handleOriginalFiles(key, zone, rawList) {
    clearResult();
    const { validFiles, errors } = validateSelectedFiles(rawList, fileLimits);
    const entry = validFiles[0] ?? null;
    entries[key] = entry;
    zone.renderFeedback(entry, errors);
    if (errors.length > 0) {
      announce(errors[0]);
    } else if (entry) {
      announce(`Selected ${entry.displayName}.`);
    }
    onChange();
  }

  function handleSignKeyFile(rawList) {
    clearResult();
    const files = Array.from(rawList || []);
    const errors = [];
    let entry = null;

    if (files.length > 1) {
      errors.push('Select one encrypted private key file.');
    } else if (files.length === 1) {
      const file = files[0];
      const displayName = sanitizeFilename(file.name || 'private-key.cipherex');
      if (file.size === 0) {
        errors.push(`${displayName}: Encrypted private key file is empty.`);
      } else if (file.size > MAX_PRIVATE_KEY_CONTAINER_BYTES) {
        errors.push(
          `${displayName}: Encrypted private key exceeds the ${formatByteSize(MAX_PRIVATE_KEY_CONTAINER_BYTES)} limit.`
        );
      } else {
        entry = {
          displayName,
          size: file.size,
          formattedSize: formatByteSize(file.size),
          fileRef: file,
        };
      }
    }

    entries.signKey = entry;
    signKeyZone.renderFeedback(entry, errors);
    if (errors.length > 0) {
      announce(errors[0]);
    } else if (entry) {
      announce(`Selected encrypted private key ${entry.displayName}.`);
    }
    onChange();
  }

  function handleSignatureFile(rawList) {
    clearResult();
    const files = Array.from(rawList || []);
    const errors = [];
    let entry = null;

    if (files.length > 1) {
      errors.push('Select one detached .sig signature file.');
    } else if (files.length === 1) {
      const file = files[0];
      const displayName = sanitizeFilename(file.name || 'signature.sig');
      if (file.size > MAX_SIGNATURE_INPUT_BYTES) {
        errors.push(
          `${displayName}: Signature file exceeds 1 KiB and cannot be a valid 64-byte ECDSA P-256 signature.`
        );
      } else {
        entry = {
          displayName,
          size: file.size,
          formattedSize: formatByteSize(file.size),
          fileRef: file,
        };
      }
    }

    entries.verifySignature = entry;
    verifySigZone.renderFeedback(entry, errors);
    if (errors.length > 0) {
      announce(errors[0]);
    } else if (entry) {
      announce(`Selected detached signature ${entry.displayName}.`);
    }
    onChange();
  }

  function resetFingerprintDisplay(text = 'No public key inspected yet.') {
    pubkeyFingerprintEl.textContent = text;
    pubkeyFingerprintEl.dataset.state = 'empty';
  }

  function handlePublicKeyFile(rawList) {
    clearResult();
    publicKeyInspectToken += 1;
    const inspectToken = publicKeyInspectToken;
    publicKeyInfo = null;

    const files = Array.from(rawList || []);
    const errors = [];
    let entry = null;

    if (files.length > 1) {
      errors.push('Select one public key PEM file.');
    } else if (files.length === 1) {
      const file = files[0];
      const displayName = sanitizeFilename(file.name || 'public-key.pem');
      if (file.size === 0) {
        errors.push(`${displayName}: Public key PEM file is empty.`);
      } else if (file.size > MAX_PUBLIC_KEY_BYTES) {
        errors.push(
          `${displayName}: Public key file exceeds the ${formatByteSize(MAX_PUBLIC_KEY_BYTES)} limit.`
        );
      } else {
        entry = {
          displayName,
          size: file.size,
          formattedSize: formatByteSize(file.size),
          fileRef: file,
        };
      }
    }

    entries.verifyPublicKey = entry;
    verifyPubKeyZone.renderFeedback(entry, errors);

    if (errors.length > 0) {
      resetFingerprintDisplay('Public key not accepted.');
      announce(errors[0]);
      onChange();
      return;
    }

    if (!entry) {
      resetFingerprintDisplay();
      onChange();
      return;
    }

    pubkeyFingerprintEl.textContent = 'Inspecting public key locally…';
    pubkeyFingerprintEl.dataset.state = 'inspecting';
    announce(`Selected public key ${entry.displayName}. Inspecting key locally.`);
    onChange();

    const inspectedEntry = entry;
    Promise.resolve()
      .then(() => inspectPublicKey(inspectedEntry.fileRef))
      .then((info) => {
        if (
          disposed ||
          inspectToken !== publicKeyInspectToken ||
          entries.verifyPublicKey !== inspectedEntry
        ) {
          return;
        }
        publicKeyInfo = { ...info, fileName: inspectedEntry.displayName };
        verifyPubKeyZone.errorList.replaceChildren();
        verifyPubKeyZone.errorList.hidden = true;
        pubkeyFingerprintEl.textContent = info.fingerprint;
        pubkeyFingerprintEl.dataset.state = 'ready';
        announce(`Public key accepted. SHA-256 fingerprint ${info.fingerprint}.`);
      })
      .catch((error) => {
        if (
          disposed ||
          inspectToken !== publicKeyInspectToken ||
          entries.verifyPublicKey !== inspectedEntry
        ) {
          return;
        }
        publicKeyInfo = null;
        const message =
          error && typeof error.userMessage === 'string'
            ? error.userMessage
            : 'Public key could not be inspected.';
        verifyPubKeyZone.errorList.replaceChildren();
        verifyPubKeyZone.errorList.appendChild(createSafeElement('li', { text: message }));
        verifyPubKeyZone.errorList.hidden = false;
        resetFingerprintDisplay('Public key not accepted.');
        announce(message);
      })
      .finally(() => {
        if (!disposed && inspectToken === publicKeyInspectToken) {
          onChange();
        }
      });
  }

  keygenPw.input.addEventListener('input', () => {
    updateKeygenHints();
    onChange();
  });
  keygenConfirm.input.addEventListener('input', () => {
    updateKeygenHints();
    onChange();
  });
  signPw.input.addEventListener('input', onChange);

  function clearPasswordFields() {
    keygenPw.input.value = '';
    keygenConfirm.input.value = '';
    signPw.input.value = '';
    updateKeygenHints();
  }

  function getModeLabel(nextMode) {
    if (nextMode === 'sign') return 'Sign file';
    if (nextMode === 'verify') return 'Verify signature';
    return 'Generate key pair';
  }

  function setMode(nextMode) {
    if (nextMode !== 'keygen' && nextMode !== 'sign' && nextMode !== 'verify') {
      return;
    }
    if (nextMode === mode) {
      return;
    }
    mode = nextMode;
    const isKeygen = mode === 'keygen';
    const isSign = mode === 'sign';
    const isVerify = mode === 'verify';
    keygenBtn.classList.toggle('is-active', isKeygen);
    keygenBtn.setAttribute('aria-pressed', String(isKeygen));
    signBtn.classList.toggle('is-active', isSign);
    signBtn.setAttribute('aria-pressed', String(isSign));
    verifyBtn.classList.toggle('is-active', isVerify);
    verifyBtn.setAttribute('aria-pressed', String(isVerify));
    keygenPanel.hidden = !isKeygen;
    signPanel.hidden = !isSign;
    verifyPanel.hidden = !isVerify;
    clearPasswordFields();
    clearResult();
    onModeChange(mode);
    onChange();
  }

  keygenBtn.addEventListener('click', () => setMode('keygen'));
  signBtn.addEventListener('click', () => setMode('sign'));
  verifyBtn.addEventListener('click', () => setMode('verify'));

  function isValid() {
    if (mode === 'keygen') {
      const pw = keygenPw.input.value;
      if (!pw) return false;
      if (pw !== keygenConfirm.input.value) return false;
      if (hasGeneratedKeyPair && !regenCheckbox.checked) return false;
      return true;
    }
    if (mode === 'sign') {
      return Boolean(
        entries.signFile?.fileRef && entries.signKey?.fileRef && signPw.input.value.length > 0
      );
    }
    if (mode === 'verify') {
      return Boolean(
        entries.verifyFile?.fileRef &&
        entries.verifySignature?.fileRef &&
        entries.verifyPublicKey?.fileRef &&
        publicKeyInfo?.fingerprint
      );
    }
    return false;
  }

  return {
    wrap,
    modeBar,
    getMode: () => mode,
    getModeLabel,
    getKeygenPassword: () => keygenPw.input.value,
    getSignRequest: () => ({
      file: entries.signFile?.fileRef ?? null,
      privateKeyContainer: entries.signKey?.fileRef ?? null,
      password: signPw.input.value,
      fileName: entries.signFile?.displayName || 'file',
      fileSize: entries.signFile?.size ?? 0,
    }),
    getVerifyRequest: () => ({
      file: entries.verifyFile?.fileRef ?? null,
      signature: entries.verifySignature?.fileRef ?? null,
      publicKey: entries.verifyPublicKey?.fileRef ?? null,
      fileName: entries.verifyFile?.displayName || 'file',
      fileSize: entries.verifyFile?.size ?? 0,
      signatureName: entries.verifySignature?.displayName || 'signature.sig',
      signatureSize: entries.verifySignature?.size ?? 0,
      publicKeyFingerprint: publicKeyInfo?.fingerprint || '',
    }),
    markKeyPairGenerated: () => {
      hasGeneratedKeyPair = true;
      regenCheckbox.checked = false;
      regenWrap.hidden = false;
      onChange();
    },
    clearPasswords: clearPasswordFields,
    isValid,
    dispose: () => {
      disposed = true;
      publicKeyInspectToken += 1;
      publicKeyInfo = null;
      entries.signFile = null;
      entries.signKey = null;
      entries.verifyFile = null;
      entries.verifySignature = null;
      entries.verifyPublicKey = null;
      clearPasswordFields();
    },
  };
}

export {
  SIGNATURE_ALGORITHM_LABEL,
  SIGNATURE_BYTES,
  SIGNATURE_CURVE_LABEL,
  SIGNATURE_FORMAT_LABEL,
};
