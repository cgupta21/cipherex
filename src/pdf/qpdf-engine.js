import { createAppError } from '../core/errors.js';
import { clearBuffer } from '../crypto/cipherex-v1.js';

/**
 * QPDF WebAssembly PDF security engine (@wasm-zoo/qpdf@0.1.2, upstream QPDF 12.4.3).
 * Lazy-loaded inside a dedicated Web Worker.
 * Runs a fresh QPDF WASM instance per command to prevent global C++ state leakage
 * and guarantees Emscripten virtual filesystem cleanup after every operation.
 */

export const MAX_PDF_BYTES = 25 * 1024 * 1024; // 25 MiB conservative Phase 03 limit
export const MAX_PDF_PASSWORD_BYTES = 127; // ISO 32000-2 AES-256 Revision 6 UTF-8 password limit

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('latin1');

let qpdfFactoryPromise = null;
let wasmBinaryPromise = null;

async function getQpdfFactory() {
  if (!qpdfFactoryPromise) {
    if (
      typeof globalThis.process !== 'undefined' &&
      globalThis.process.versions?.node &&
      typeof window === 'undefined'
    ) {
      qpdfFactoryPromise = (async () => {
        const fsMod = 'node:fs/promises';
        const vmMod = 'node:vm';
        const [fs, vm] = await Promise.all([
          import(/* @vite-ignore */ fsMod),
          import(/* @vite-ignore */ vmMod),
        ]);
        const code = await fs.readFile('node_modules/@wasm-zoo/qpdf/qpdf-core.js', 'utf8');
        const ctx = {
          ...globalThis,
          console,
          TextEncoder,
          TextDecoder,
          WebAssembly,
          URL,
          fetch,
          crypto,
          performance,
          setTimeout,
          clearTimeout,
        };
        vm.runInNewContext(code, ctx);
        return ctx.createQpdfCore;
      })();
    } else {
      qpdfFactoryPromise = import('virtual:qpdf-core').then((mod) => mod.default ?? mod);
    }
  }
  return qpdfFactoryPromise;
}

async function getWasmBinary() {
  if (!wasmBinaryPromise) {
    wasmBinaryPromise = (async () => {
      if (
        typeof globalThis.process !== 'undefined' &&
        globalThis.process.versions?.node &&
        typeof window === 'undefined'
      ) {
        const nodeFsPromises = 'node:fs/promises';
        const fs = await import(/* @vite-ignore */ nodeFsPromises);
        const bytes = await fs.readFile('node_modules/@wasm-zoo/qpdf/qpdf-core.wasm');
        return new Uint8Array(bytes);
      }
      const mod = await import('@wasm-zoo/qpdf/qpdf-core.wasm?url');
      const response = await fetch(mod.default, { credentials: 'same-origin' });
      if (!response.ok) {
        throw createAppError('WASM_INIT_FAILED', 'Failed to fetch local QPDF WebAssembly binary.');
      }
      return new Uint8Array(await response.arrayBuffer());
    })();
  }
  return wasmBinaryPromise;
}

/**
 * Validate raw bytes start with a PDF header within the first 1024 bytes.
 * @param {Uint8Array} bytes
 */
export function assertValidPdfHeader(bytes) {
  if (
    !(bytes instanceof Uint8Array) &&
    !(ArrayBuffer.isView(bytes) && bytes.BYTES_PER_ELEMENT === 1)
  ) {
    throw createAppError('INVALID_PDF', 'Invalid PDF input buffer.');
  }
  if (bytes.byteLength === 0) {
    throw createAppError('EMPTY_PDF', 'Empty (0 B) PDF files cannot be processed.');
  }
  if (bytes.byteLength > MAX_PDF_BYTES) {
    throw createAppError('PDF_TOO_LARGE', 'PDF exceeds the 25 MiB limit.');
  }
  const head = textDecoder.decode(bytes.subarray(0, Math.min(1024, bytes.byteLength)));
  if (!head.includes('%PDF-')) {
    throw createAppError('INVALID_PDF', 'The selected file does not have a valid PDF header.');
  }
}

/**
 * Validate a PDF password against ISO 32000-2 R=6 UTF-8 byte limits (127 bytes).
 * Never silently truncates.
 * @param {string} password
 * @param {string} label
 */
export function validatePdfPassword(password, label = 'Password') {
  if (typeof password !== 'string' || password.length === 0) {
    throw createAppError('INVALID_PASSWORD', `${label} is required.`);
  }
  if (password.includes('\u0000')) {
    throw createAppError('INVALID_PASSWORD', `${label} cannot contain a null character.`);
  }
  const byteLen = textEncoder.encode(password).byteLength;
  if (byteLen > MAX_PDF_PASSWORD_BYTES) {
    throw createAppError(
      'PASSWORD_TOO_LONG',
      `${label} exceeds the ${MAX_PDF_PASSWORD_BYTES}-byte PDF Revision 6 limit (${byteLen} bytes).`
    );
  }
}

/**
 * Generate a cryptographically random 32-character owner password using crypto.getRandomValues().
 * Ensures an empty owner password is never used.
 * @returns {string}
 */
export function generateSecureOwnerPassword() {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  // Alphabet length is 64, so `byte % 64` is unbiased for 32 random bytes.
  const random = new Uint8Array(32);
  globalThis.crypto.getRandomValues(random);
  let result = '';
  for (let i = 0; i < random.length; i++) {
    result += alphabet[random[i] % alphabet.length];
  }
  clearBuffer(random);
  return result;
}

/**
 * Execute a single QPDF CLI command in a fresh WASM instance with deterministic FS cleanup.
 * @param {object} options
 * @param {string[]} options.args
 * @param {Uint8Array|null} [options.inputBytes]
 * @param {string|null} [options.outputPath]
 * @returns {Promise<{ exitCode: number, stdout: string, stderr: string, outputBytes: Uint8Array|null }>}
 */
export async function runQpdfCommand({
  args,
  inputBytes = null,
  outputPath = null,
  extraFiles = [],
}) {
  const stdoutLines = [];
  const stderrLines = [];

  let qpdf;
  try {
    const [createQpdfCore, wasmBytes] = await Promise.all([getQpdfFactory(), getWasmBinary()]);
    qpdf = await createQpdfCore({
      wasmBinary: wasmBytes,
      thisProgram: 'qpdf',
      noInitialRun: true,
      print: (line) => stdoutLines.push(String(line ?? '')),
      printErr: (line) => stderrLines.push(String(line ?? '')),
    });
  } catch {
    throw createAppError(
      'WASM_INIT_FAILED',
      'Failed to initialize the local PDF WebAssembly engine.'
    );
  }

  const inputPath = inputBytes ? '/in.pdf' : null;
  const writtenExtraPaths = [];

  try {
    if (inputPath && inputBytes) {
      qpdf.FS.writeFile(inputPath, inputBytes);
    }
    for (const extra of extraFiles) {
      if (extra?.path && extra?.data) {
        qpdf.FS.writeFile(extra.path, extra.data);
        writtenExtraPaths.push(extra.path);
      }
    }
    let exitCode = 0;
    try {
      const value = qpdf.callMain(args);
      if (typeof value === 'number') {
        exitCode = value;
      }
    } catch (callErr) {
      if (typeof callErr?.status === 'number') {
        exitCode = callErr.status;
      } else {
        throw callErr;
      }
    }

    let outputBytes = null;
    if (outputPath) {
      try {
        const rawOut = qpdf.FS.readFile(outputPath);
        outputBytes = new Uint8Array(rawOut.slice());
      } catch {
        outputBytes = null;
      }
    }

    return {
      exitCode,
      stdout: stdoutLines.join('\n'),
      stderr: stderrLines.join('\n'),
      outputBytes,
    };
  } catch (err) {
    if (err && typeof err.code === 'string' && err.userMessage) {
      throw err;
    }
    throw createAppError(
      'WASM_MEMORY_OR_EXEC_ERROR',
      'PDF processing failed or exceeded available WebAssembly memory.'
    );
  } finally {
    for (const path of [inputPath, outputPath, ...writtenExtraPaths]) {
      if (!path) continue;
      try {
        qpdf.FS.unlink(path);
      } catch {
        // Ignore if file was not created.
      }
    }
  }
}

/**
 * Query the actual embedded QPDF version string from the WASM binary.
 * @returns {Promise<string>}
 */
export async function getEmbeddedQpdfVersion() {
  const res = await runQpdfCommand({ args: ['--version'] });
  const match = res.stdout.match(/version\s+(\d+\.\d+\.\d+)/i);
  return match ? match[1] : '';
}

function hasDigitalSignatures(pdfBytes, acroformJson) {
  if (acroformJson && Array.isArray(acroformJson.fields)) {
    for (const field of acroformJson.fields) {
      const fieldStr = JSON.stringify(field);
      if (fieldStr.includes('/Sig') || fieldStr.includes('SigFlags')) {
        return true;
      }
    }
  }
  const sample = textDecoder.decode(pdfBytes);
  if (
    /\/FT\s*\/Sig\b/.test(sample) ||
    /\/Type\s*\/Sig\b/.test(sample) ||
    /\/ByteRange\s*\[/.test(sample) ||
    /\/SigFlags\s+[1-9]/.test(sample)
  ) {
    return true;
  }
  return false;
}

/**
 * Inspect PDF encryption, page count, and digital signature status.
 * @param {Uint8Array} pdfBytes
 * @param {string} [password]
 */
export async function inspectPdf(pdfBytes, password = '') {
  assertValidPdfHeader(pdfBytes);

  const args = ['--json', '--json-key=encrypt', '--json-key=pages', '--json-key=acroform'];
  if (password) {
    args.push(`--password=${password}`);
  }
  args.push('/in.pdf');

  const res = await runQpdfCommand({ args, inputBytes: pdfBytes });

  if (res.exitCode !== 0 && !res.stdout) {
    const errText = res.stderr.toLowerCase();
    if (errText.includes('invalid password')) {
      throw createAppError('INVALID_PDF_PASSWORD', 'Incorrect PDF password.');
    }
    throw createAppError('MALFORMED_PDF', 'The selected file is damaged or not a valid PDF.');
  }

  let parsed;
  try {
    parsed = JSON.parse(res.stdout);
  } catch {
    throw createAppError('MALFORMED_PDF', 'Unable to parse PDF structure.');
  }

  const encrypt = parsed.encrypt ?? {};
  const pages = Array.isArray(parsed.pages) ? parsed.pages : [];
  const signed = hasDigitalSignatures(pdfBytes, parsed.acroform);

  return {
    encrypted: Boolean(encrypt.encrypted),
    revision: Number(encrypt.parameters?.R ?? 0),
    bits: Number(encrypt.parameters?.bits ?? 0),
    streamMethod: String(encrypt.parameters?.streammethod ?? 'none'),
    userPasswordMatched: Boolean(encrypt.userpasswordmatched),
    ownerPasswordMatched: Boolean(encrypt.ownerpasswordmatched),
    pageCount: pages.length,
    signed,
  };
}

/**
 * Protect a PDF with AES-256 Revision 6 encryption and verify the output independently.
 * @param {Uint8Array} pdfBytes
 * @param {object} options
 * @param {string} options.userPassword
 * @param {string} [options.ownerPassword]
 * @param {object} [options.permissions]
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<{ outputBytes: Uint8Array, pageCount: number }>}
 */
export async function protectPdf(pdfBytes, options, onStage) {
  assertValidPdfHeader(pdfBytes);
  validatePdfPassword(options?.userPassword, 'Document-opening password');

  const hasCustomOwner =
    typeof options?.ownerPassword === 'string' && options.ownerPassword.length > 0;
  if (hasCustomOwner) {
    validatePdfPassword(options.ownerPassword, 'Owner password');
  }
  const ownerPassword = hasCustomOwner ? options.ownerPassword : generateSecureOwnerPassword();

  onStage?.('inspecting');
  const info = await inspectPdf(pdfBytes);
  if (info.encrypted) {
    throw createAppError(
      'ALREADY_ENCRYPTED',
      'This PDF is already encrypted. Unlock it first before applying new protection.'
    );
  }
  if (info.signed) {
    throw createAppError(
      'SIGNED_PDF_REJECTED',
      'This PDF contains a digital signature. Rewriting a signed PDF invalidates existing signatures, so signed PDFs are rejected.'
    );
  }
  if (info.pageCount <= 0) {
    throw createAppError('MALFORMED_PDF', 'PDF contains no readable pages.');
  }

  onStage?.('protecting');
  const perms = options?.permissions ?? {};
  const printFlag = perms.print === false ? '--print=none' : '--print=full';
  const extractFlag = perms.extract === false ? '--extract=n' : '--extract=y';
  const modifyFlag = perms.modify === false ? '--modify=none' : '--modify=all';
  const annotateFlag = perms.annotate === false ? '--annotate=n' : '--annotate=y';

  const encryptArgs = [
    '/in.pdf',
    '--encrypt',
    `--user-password=${options.userPassword}`,
    `--owner-password=${ownerPassword}`,
    '--bits=256',
    printFlag,
    extractFlag,
    modifyFlag,
    annotateFlag,
    '--',
    '/out.pdf',
  ];

  const encRes = await runQpdfCommand({
    args: encryptArgs,
    inputBytes: pdfBytes,
    outputPath: '/out.pdf',
  });

  if (encRes.exitCode !== 0 || !encRes.outputBytes || encRes.outputBytes.byteLength === 0) {
    throw createAppError('PROTECT_FAILED', 'Failed to encrypt the PDF document.');
  }

  onStage?.('verifying');
  const checkRes = await runQpdfCommand({
    args: ['--check', `--password=${options.userPassword}`, '/in.pdf'],
    inputBytes: encRes.outputBytes,
  });
  if (checkRes.exitCode !== 0 && checkRes.exitCode !== 3) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Protected PDF failed structural validation.'
    );
  }

  const verifiedInfo = await inspectPdf(encRes.outputBytes, options.userPassword);
  if (
    !verifiedInfo.encrypted ||
    verifiedInfo.revision !== 6 ||
    verifiedInfo.bits !== 256 ||
    verifiedInfo.pageCount !== info.pageCount
  ) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Protected PDF failed AES-256 Revision 6 or page-count verification.'
    );
  }

  await expectPasswordRejected(encRes.outputBytes, '');
  // An appended suffix can be truncated to the actual password by QPDF at
  // the 127-byte limit. Use an independent, short verification password.
  let wrongPassword = generateSecureOwnerPassword();
  while (wrongPassword === options.userPassword || wrongPassword === ownerPassword) {
    wrongPassword = generateSecureOwnerPassword();
  }
  await expectPasswordRejected(encRes.outputBytes, wrongPassword);

  return {
    outputBytes: encRes.outputBytes,
    pageCount: verifiedInfo.pageCount,
  };
}

async function expectPasswordRejected(encryptedBytes, candidatePassword) {
  let rejected = false;
  try {
    await inspectPdf(encryptedBytes, candidatePassword);
  } catch (error) {
    if (error?.code !== 'INVALID_PDF_PASSWORD') throw error;
    rejected = true;
  }
  if (!rejected) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Protected PDF opened without the required password.'
    );
  }
}

/**
 * Unlock an encrypted PDF using the user or owner password, and verify the unlocked output.
 * @param {Uint8Array} pdfBytes
 * @param {object} options
 * @param {string} [options.password]
 * @param {(stage: string) => void} [onStage]
 * @returns {Promise<{ outputBytes: Uint8Array, pageCount: number, restrictionType: string }>}
 */
export async function unlockPdf(pdfBytes, options, onStage) {
  assertValidPdfHeader(pdfBytes);

  const password = typeof options?.password === 'string' ? options.password : '';
  if (password.length > 0) {
    validatePdfPassword(password, 'PDF password');
  }

  onStage?.('inspecting');

  let preInfo = null;
  try {
    preInfo = await inspectPdf(pdfBytes, '');
  } catch (err) {
    if (err?.code === 'INVALID_PDF_PASSWORD') {
      preInfo = null;
    } else {
      throw err;
    }
  }

  if (preInfo?.signed) {
    throw createAppError(
      'SIGNED_PDF_REJECTED',
      'This PDF contains a digital signature. Rewriting a signed PDF invalidates existing signatures, so signed PDFs are rejected.'
    );
  }

  if (preInfo && !preInfo.encrypted) {
    throw createAppError(
      'NOT_ENCRYPTED',
      'This PDF is not password-protected. No unlocking is required.'
    );
  }

  if (preInfo === null && password.length === 0) {
    throw createAppError(
      'PASSWORD_REQUIRED',
      'This PDF requires a document-opening password to unlock.'
    );
  }

  const info = preInfo ?? (await inspectPdf(pdfBytes, password));

  if (info.signed) {
    throw createAppError(
      'SIGNED_PDF_REJECTED',
      'This PDF contains a digital signature. Rewriting a signed PDF invalidates existing signatures, so signed PDFs are rejected.'
    );
  }

  onStage?.('unlocking');
  const decryptArgs = ['/in.pdf', '--decrypt'];
  if (password) {
    decryptArgs.push(`--password=${password}`);
  }
  decryptArgs.push('/out.pdf');

  const decRes = await runQpdfCommand({
    args: decryptArgs,
    inputBytes: pdfBytes,
    outputPath: '/out.pdf',
  });

  if (decRes.exitCode !== 0 || !decRes.outputBytes || decRes.outputBytes.byteLength === 0) {
    const errText = decRes.stderr.toLowerCase();
    if (errText.includes('invalid password')) {
      throw createAppError('INVALID_PDF_PASSWORD', 'Incorrect PDF password.');
    }
    throw createAppError('UNLOCK_FAILED', 'Unable to decrypt this PDF with the supplied password.');
  }

  onStage?.('verifying');
  const checkRes = await runQpdfCommand({
    args: ['--check', '/in.pdf'],
    inputBytes: decRes.outputBytes,
  });
  if (checkRes.exitCode !== 0 && checkRes.exitCode !== 3) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Unlocked PDF failed structural validation.'
    );
  }

  const verifiedInfo = await inspectPdf(decRes.outputBytes, '');
  if (verifiedInfo.encrypted || verifiedInfo.pageCount !== info.pageCount) {
    throw createAppError(
      'OUTPUT_VERIFICATION_FAILED',
      'Unlocked PDF failed encryption-removal or page-count verification.'
    );
  }

  return {
    outputBytes: decRes.outputBytes,
    pageCount: verifiedInfo.pageCount,
    restrictionType: preInfo ? 'owner-restrictions' : 'document-password',
  };
}
