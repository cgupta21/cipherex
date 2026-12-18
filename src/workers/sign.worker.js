import {
  MAX_PRIVATE_KEY_CONTAINER_BYTES,
  MAX_PUBLIC_KEY_BYTES,
  MAX_SIGNATURE_INPUT_BYTES,
  MAX_SIGNING_FILE_BYTES,
  SIGNATURE_ALGORITHM_LABEL,
  generateSigningKeyPair,
  importPublicKeyPem,
  inspectPublicKeyPem,
  signFileBytes,
  unlockPrivateKeyContainer,
  validateSignatureBytes,
  verifyFileSignature,
} from '../signature/signature-engine.js';

function structuredError(code, userMessage, operationId) {
  const err = new Error(userMessage);
  err.code = code;
  err.userMessage = userMessage;
  err.operationId = operationId;
  return err;
}

/**
 * Dedicated Web Worker for ECDSA P-256 / SHA-256 key generation, detached
 * signing, and signature verification. Never loads PDF.js, PDF-LIB, or QPDF.
 * Never persists keys, passwords, or file contents.
 */
self.addEventListener('message', async (event) => {
  const payload = event.data;
  if (!payload || typeof payload !== 'object' || typeof payload.operationId !== 'string') {
    self.postMessage({
      type: 'error',
      operationId: '',
      code: 'INVALID_REQUEST',
      message: 'Malformed digital signature worker request.',
    });
    return;
  }

  const { type, operationId } = payload;
  const postStage = (stage) => {
    self.postMessage({ type: 'stage', operationId, stage });
  };

  try {
    if (type === 'sign-keygen') {
      if (typeof payload.password !== 'string' || payload.password.length === 0) {
        throw structuredError(
          'INVALID_PASSWORD',
          'Enter a non-empty password to encrypt the private key.',
          operationId
        );
      }

      const keyPair = await generateSigningKeyPair(payload.password, postStage);
      const encrypted = keyPair.encryptedPrivateKey;
      const encryptedBuffer = encrypted.buffer.slice(
        encrypted.byteOffset,
        encrypted.byteOffset + encrypted.byteLength
      );

      self.postMessage({
        type: 'result',
        operationId,
        buffer: encryptedBuffer,
        metadata: {
          publicKeyPem: keyPair.publicKeyPem,
          fingerprint: keyPair.fingerprint,
          algorithm: keyPair.algorithm,
          publicKeyFormat: keyPair.publicKeyFormat,
          privateKeyFormat: keyPair.privateKeyFormat,
          encryptedPrivateKeyBytes: encrypted.byteLength,
        },
      });
      return;
    }

    if (type === 'sign-inspect-public-key') {
      const publicKeyBlob = payload.publicKey;
      if (!(publicKeyBlob instanceof Blob)) {
        throw structuredError(
          'INVALID_PUBLIC_KEY',
          'Select a public key PEM file to inspect.',
          operationId
        );
      }
      if (publicKeyBlob.size === 0) {
        throw structuredError('INVALID_PUBLIC_KEY', 'Public key PEM file is empty.', operationId);
      }
      if (publicKeyBlob.size > MAX_PUBLIC_KEY_BYTES) {
        throw structuredError(
          'PUBLIC_KEY_TOO_LARGE',
          'Public key file exceeds the 16 KiB limit.',
          operationId
        );
      }
      postStage('reading-key');
      const bytes = new Uint8Array(await publicKeyBlob.arrayBuffer());
      postStage('inspecting-key');
      const info = await inspectPublicKeyPem(bytes);
      self.postMessage({
        type: 'result',
        operationId,
        buffer: null,
        metadata: info,
      });
      return;
    }

    if (type === 'sign-sign') {
      const file = payload.file;
      const keyContainer = payload.privateKeyContainer;
      if (!(file instanceof Blob)) {
        throw structuredError('INVALID_REQUEST', 'Select the original file to sign.', operationId);
      }
      if (file.size > MAX_SIGNING_FILE_BYTES) {
        throw structuredError(
          'FILE_TOO_LARGE',
          'File exceeds the 50 MiB signing limit.',
          operationId
        );
      }
      if (!(keyContainer instanceof Blob)) {
        throw structuredError(
          'INVALID_REQUEST',
          'Select the encrypted private key (.cipherex) file.',
          operationId
        );
      }
      if (keyContainer.size > MAX_PRIVATE_KEY_CONTAINER_BYTES) {
        throw structuredError(
          'PRIVATE_KEY_TOO_LARGE',
          'Encrypted private key file exceeds the 64 KiB limit.',
          operationId
        );
      }
      if (typeof payload.password !== 'string' || payload.password.length === 0) {
        throw structuredError(
          'INVALID_PASSWORD',
          'Enter the password for the encrypted private key file.',
          operationId
        );
      }

      postStage('reading-key');
      let keyContainerBytes = new Uint8Array(await keyContainer.arrayBuffer());
      postStage('decrypting-key');
      const privateKey = await unlockPrivateKeyContainer(
        keyContainerBytes,
        payload.password,
        (stage) => {
          if (stage === 'deriving-key' || stage === 'decrypting') {
            postStage('decrypting-key');
          }
        }
      );
      keyContainerBytes = null;

      postStage('reading');
      let fileBytes = new Uint8Array(await file.arrayBuffer());
      try {
        const signatureBytes = await signFileBytes(fileBytes, privateKey, (stage) => {
          if (stage === 'signing') postStage('signing');
        });
        const signatureBuffer = signatureBytes.buffer.slice(
          signatureBytes.byteOffset,
          signatureBytes.byteOffset + signatureBytes.byteLength
        );
        self.postMessage({
          type: 'result',
          operationId,
          buffer: signatureBuffer,
          metadata: {
            algorithm: SIGNATURE_ALGORITHM_LABEL,
            signatureFormat: 'IEEE P1363 (raw 64-byte r||s)',
            signatureBytes: signatureBytes.byteLength,
            fileBytes: fileBytes.byteLength,
          },
        });
      } finally {
        fileBytes = null;
      }
      return;
    }

    if (type === 'sign-verify') {
      const file = payload.file;
      const signatureBlob = payload.signature;
      const publicKeyBlob = payload.publicKey;
      if (!(file instanceof Blob)) {
        throw structuredError(
          'INVALID_REQUEST',
          'Select the original file to verify.',
          operationId
        );
      }
      if (file.size > MAX_SIGNING_FILE_BYTES) {
        throw structuredError(
          'FILE_TOO_LARGE',
          'File exceeds the 50 MiB signing limit.',
          operationId
        );
      }
      if (!(signatureBlob instanceof Blob)) {
        throw structuredError(
          'MALFORMED_SIGNATURE',
          'Select the detached .sig file to verify.',
          operationId
        );
      }
      if (signatureBlob.size > MAX_SIGNATURE_INPUT_BYTES) {
        throw structuredError(
          'MALFORMED_SIGNATURE',
          'Signature file exceeds 1 KiB and cannot be a valid 64-byte ECDSA P-256 signature.',
          operationId
        );
      }
      if (!(publicKeyBlob instanceof Blob)) {
        throw structuredError(
          'INVALID_PUBLIC_KEY',
          'Select the PEM public key file to verify with.',
          operationId
        );
      }
      if (publicKeyBlob.size === 0) {
        throw structuredError('INVALID_PUBLIC_KEY', 'Public key PEM file is empty.', operationId);
      }
      if (publicKeyBlob.size > MAX_PUBLIC_KEY_BYTES) {
        throw structuredError(
          'PUBLIC_KEY_TOO_LARGE',
          'Public key file exceeds the 16 KiB limit.',
          operationId
        );
      }

      postStage('reading-key');
      let publicKeyBytes = new Uint8Array(await publicKeyBlob.arrayBuffer());
      let keyInfo;
      try {
        postStage('importing-key');
        keyInfo = await importPublicKeyPem(publicKeyBytes);
      } finally {
        publicKeyBytes = null;
      }

      postStage('reading-signature');
      let signatureBytes = new Uint8Array(await signatureBlob.arrayBuffer());
      try {
        validateSignatureBytes(signatureBytes);
        postStage('reading');
        let fileBytes = new Uint8Array(await file.arrayBuffer());
        try {
          const valid = await verifyFileSignature(fileBytes, signatureBytes, keyInfo.key, (s) => {
            if (s === 'verifying') postStage('verifying-signature');
          });
          self.postMessage({
            type: 'result',
            operationId,
            buffer: null,
            metadata: {
              valid,
              algorithm: SIGNATURE_ALGORITHM_LABEL,
              signatureFormat: 'IEEE P1363 (raw 64-byte r||s)',
              signatureBytes: signatureBytes.byteLength,
              fileBytes: fileBytes.byteLength,
              fingerprint: keyInfo.fingerprint,
              publicKeyFormat: 'SPKI PEM',
            },
          });
        } finally {
          fileBytes = null;
        }
      } finally {
        signatureBytes = null;
      }
      return;
    }

    self.postMessage({
      type: 'error',
      operationId,
      code: 'INVALID_REQUEST',
      message: 'Unsupported digital signature worker operation.',
    });
  } catch (error) {
    self.postMessage({
      type: 'error',
      operationId,
      code: error && typeof error.code === 'string' ? error.code : 'SIGNATURE_FAILED',
      message:
        error && typeof error.userMessage === 'string'
          ? error.userMessage
          : 'Digital signature operation failed.',
    });
  }
});
