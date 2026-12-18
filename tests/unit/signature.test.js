// @vitest-environment node
import crypto from 'node:crypto';
import { beforeAll, describe, expect, it } from 'vitest';
import { encryptFileV1 } from '../../src/crypto/cipherex-v1.js';
import {
  MAX_PRIVATE_KEY_CONTAINER_BYTES,
  MAX_PUBLIC_KEY_BYTES,
  MAX_SIGNATURE_INPUT_BYTES,
  MAX_SIGNING_FILE_BYTES,
  PRIVATE_KEY_CONTAINER_METADATA_NAME,
  SIGNATURE_BYTES,
  assertSigningFileSize,
  computeSpkiFingerprint,
  formatPublicKeyPem,
  generateSigningKeyPair,
  importPrivateKeyPkcs8,
  importPublicKeyPem,
  inspectPublicKeyPem,
  parsePublicKeyPem,
  signFileBytes,
  unlockPrivateKeyContainer,
  validateSignatureBytes,
  verifyFileSignature,
} from '../../src/signature/signature-engine.js';
import { formatSignatureVerificationReport } from '../../src/signature/signature-report.js';

const NODE_VECTOR = Object.freeze({
  message: 'CIPHEREX-SIGNATURE-VECTOR',
  spkiHex:
    '3059301306072a8648ce3d020106082a8648ce3d03010703420004ec9d767afa5c5e4219c06c87799fa925717b252906dd9a3139ca6c17589c4f3301db4682b504915fa49926c893a9861a95b36939bcb386727bdbd3487fe5e6b9',
  pkcs8Hex:
    '308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b0201010420d332ab088f6a03d9b07098733beff1a7b33e915d70d3984efa5dbdb5d828e4b4a14403420004ec9d767afa5c5e4219c06c87799fa925717b252906dd9a3139ca6c17589c4f3301db4682b504915fa49926c893a9861a95b36939bcb386727bdbd3487fe5e6b9',
  pem: '-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7J12evpcXkIZwGyHeZ+pJXF7JSkG\n3ZoxOcpsF1icTzMB20aCtQSRX6SZJsiTqYYalbNpObyzhnJ729NIf+XmuQ==\n-----END PUBLIC KEY-----\n',
  fingerprint: '593e7e7a14c9ae1ef9f5758d4e2b1d40b4a1a98082115d9286288e9d59400261',
  signatureHex:
    '497559eb55d10bf9d7a3dd535c63b456ef1f7db8c1c06d8fffea6cd9fc2ebeffae6a45ce3bb5a8443a7acbb8c95ca54730c45d5e0a0ad63cea44f4cf774666c8',
});

const OID_EC_PUBLIC_KEY = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_PRIME256V1 = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P256_ORDER = Buffer.from(
  'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551',
  'hex'
);

function hexToBytes(hex) {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function bytesToHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function derLength(length) {
  if (length < 0x80) return Buffer.from([length]);
  const parts = [];
  let value = length;
  while (value > 0) {
    parts.unshift(value & 0xff);
    value >>= 8;
  }
  return Buffer.from([0x80 | parts.length, ...parts]);
}

function der(tag, ...parts) {
  const body = Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function derOid(bytes) {
  return der(0x06, Buffer.from(bytes));
}

function buildPkcs8({
  scalar = Buffer.alloc(32, 7),
  outerVersion = 0,
  innerVersion = 1,
  algOid = OID_EC_PUBLIC_KEY,
  curveOid = OID_PRIME256V1,
  extraInner = null,
  innerCurveOid = null,
  trailingOuter = null,
} = {}) {
  const innerParts = [der(0x02, Buffer.from([innerVersion])), der(0x04, scalar)];
  if (innerCurveOid) {
    innerParts.push(der(0xa0, derOid(innerCurveOid)));
  }
  if (extraInner) innerParts.push(extraInner);
  const inner = der(0x30, ...innerParts);
  const outerParts = [
    der(0x02, Buffer.from([outerVersion])),
    der(0x30, derOid(algOid), derOid(curveOid)),
    der(0x04, inner),
  ];
  if (trailingOuter) outerParts.push(trailingOuter);
  return new Uint8Array(der(0x30, ...outerParts));
}

/** Independent Node.js decryption of a CIPHEREX v1 container (no app code). */
function decryptContainerWithNode(containerBytes, password) {
  const buf = Buffer.from(containerBytes);
  const header = buf.subarray(0, 44);
  const iterations = header.readUInt32BE(12);
  const salt = header.subarray(16, 32);
  const iv = header.subarray(32, 44);
  const ciphertext = buf.subarray(44, buf.length - 16);
  const tag = buf.subarray(buf.length - 16);
  const key = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, 32, 'sha256');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAAD(header);
  decipher.setAuthTag(tag);
  const inner = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  const metaLen = inner.readUInt32BE(0);
  const metadata = JSON.parse(inner.subarray(4, 4 + metaLen).toString('utf8'));
  const fileBytes = new Uint8Array(inner.subarray(4 + metaLen));
  return { metadata, fileBytes };
}

async function captureError(action) {
  try {
    await action();
  } catch (error) {
    return error;
  }
  return null;
}

function expectSyncError(action, code, messagePattern) {
  const error = (() => {
    try {
      action();
    } catch (err) {
      return err;
    }
    return null;
  })();
  expect(error).toBeTruthy();
  expect(error.code).toBe(code);
  if (messagePattern) expect(error.userMessage).toMatch(messagePattern);
  return error;
}

async function expectAsyncError(action, code, messagePattern) {
  const error = await captureError(action);
  expect(error).toBeTruthy();
  expect(error.code).toBe(code);
  if (messagePattern) expect(error.userMessage).toMatch(messagePattern);
  return error;
}

describe('Phase 09 Digital Signature Engine', () => {
  const shared = {
    password: 'signing-test-passphrase-9f3a',
    publicKeyPem: '',
    encryptedPrivateKey: null,
    fingerprint: '',
    privateKey: null,
    publicKey: null,
  };

  beforeAll(async () => {
    const generated = await generateSigningKeyPair(shared.password);
    shared.publicKeyPem = generated.publicKeyPem;
    shared.encryptedPrivateKey = generated.encryptedPrivateKey;
    shared.fingerprint = generated.fingerprint;
    shared.privateKey = await unlockPrivateKeyContainer(
      shared.encryptedPrivateKey,
      shared.password
    );
    const importedPublic = await importPublicKeyPem(shared.publicKeyPem);
    shared.publicKey = importedPublic.key;
  });

  it('parses canonical SPKI PEM, formats it identically, and matches the known Node.js fingerprint vector', async () => {
    const spki = parsePublicKeyPem(NODE_VECTOR.pem);
    expect(bytesToHex(spki)).toBe(NODE_VECTOR.spkiHex);
    expect(formatPublicKeyPem(spki)).toBe(NODE_VECTOR.pem);
    expect(await computeSpkiFingerprint(spki)).toBe(NODE_VECTOR.fingerprint);

    const subtleDigest = crypto.createHash('sha256').update(spki).digest('hex');
    expect(subtleDigest).toBe(NODE_VECTOR.fingerprint);

    const info = await inspectPublicKeyPem(NODE_VECTOR.pem);
    expect(info).toEqual({
      fingerprint: NODE_VECTOR.fingerprint,
      algorithm: 'ECDSA P-256 / SHA-256',
      publicKeyFormat: 'SPKI PEM',
      publicKeyBytes: spki.byteLength,
    });
  });

  it('verifies a fixed independent Node.js ieee-p1363 signature over exact bytes', async () => {
    const imported = await importPublicKeyPem(NODE_VECTOR.pem);
    expect(imported.key.extractable).toBe(false);
    expect(imported.key.type).toBe('public');
    expect(imported.key.usages).toEqual(['verify']);
    expect(imported.key.algorithm.name).toBe('ECDSA');
    expect(imported.key.algorithm.namedCurve).toBe('P-256');

    const signature = hexToBytes(NODE_VECTOR.signatureHex);
    expect(signature.byteLength).toBe(SIGNATURE_BYTES);
    const message = new TextEncoder().encode(NODE_VECTOR.message);
    expect(await verifyFileSignature(message, signature, imported.key)).toBe(true);

    const tampered = new Uint8Array(message);
    tampered[0] ^= 0x01;
    expect(await verifyFileSignature(tampered, signature, imported.key)).toBe(false);

    const tamperedSig = new Uint8Array(signature);
    tamperedSig[0] ^= 0x01;
    expect(await verifyFileSignature(message, tamperedSig, imported.key)).toBe(false);
  });

  it('rejects malformed, unsupported, and oversized public key PEM inputs', async () => {
    expectSyncError(() => parsePublicKeyPem(''), 'INVALID_PUBLIC_KEY');
    expectSyncError(
      () => parsePublicKeyPem(NODE_VECTOR.pem.replace('PUBLIC KEY', 'EC PUBLIC KEY')),
      'UNSUPPORTED_PUBLIC_KEY_FORMAT'
    );
    expectSyncError(
      () => parsePublicKeyPem('-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n'),
      'UNSUPPORTED_PUBLIC_KEY_FORMAT'
    );
    expectSyncError(
      () => parsePublicKeyPem(`-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n`),
      'UNSUPPORTED_PUBLIC_KEY_FORMAT'
    );
    expectSyncError(
      () => parsePublicKeyPem(NODE_VECTOR.pem.replace('-----END PUBLIC KEY-----\n', '')),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () =>
        parsePublicKeyPem(
          `${NODE_VECTOR.pem}-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n`
        ),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem(`${NODE_VECTOR.pem}trailing-data`),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem(NODE_VECTOR.pem.replace('MFkw', 'MF!w')),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem(NODE_VECTOR.pem.replace('uQ==', 'uR==')),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem(`${NODE_VECTOR.pem.slice(0, 30)}\u0000${NODE_VECTOR.pem.slice(30)}`),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem(new Uint8Array([0xff, 0xfe, 0xfd])),
      'INVALID_PUBLIC_KEY'
    );
    expectSyncError(
      () => parsePublicKeyPem('x'.repeat(MAX_PUBLIC_KEY_BYTES + 1)),
      'PUBLIC_KEY_TOO_LARGE'
    );
    expectSyncError(
      () => parsePublicKeyPem(new Uint8Array(MAX_PUBLIC_KEY_BYTES + 1)),
      'PUBLIC_KEY_TOO_LARGE'
    );

    // Valid base64/DER shape but non-canonical padding is rejected.
    const pemBytes = new TextEncoder().encode(NODE_VECTOR.pem);
    expect(parsePublicKeyPem(pemBytes)).toHaveLength(91);
    // CRLF line endings and surrounding whitespace are normalized.
    expect(
      bytesToHex(parsePublicKeyPem(`\r\n  ${NODE_VECTOR.pem.replace(/\n/g, '\r\n')}  \r\n`))
    ).toBe(NODE_VECTOR.spkiHex);
  });

  it('rejects unsupported curves/algorithms and off-curve public points', async () => {
    const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }).publicKey;
    const rsaPem = rsa.export({ type: 'spki', format: 'pem' });
    await expectAsyncError(
      () => importPublicKeyPem(rsaPem),
      'UNSUPPORTED_KEY_ALGORITHM',
      /Only ECDSA P-256/
    );

    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).publicKey;
    const p384Pem = p384.export({ type: 'spki', format: 'pem' });
    await expectAsyncError(() => importPublicKeyPem(p384Pem), 'UNSUPPORTED_KEY_ALGORITHM', /P-256/);

    const ed25519 = crypto.generateKeyPairSync('ed25519').publicKey;
    const edPem = ed25519.export({ type: 'spki', format: 'pem' });
    await expectAsyncError(() => importPublicKeyPem(edPem), 'UNSUPPORTED_KEY_ALGORITHM');

    // Valid SPKI DER shape with a mutated point that is not on P-256.
    const spki = parsePublicKeyPem(NODE_VECTOR.pem);
    const offCurve = new Uint8Array(spki);
    offCurve[offCurve.length - 1] ^= 0x01;
    expect(() => formatPublicKeyPem(offCurve)).not.toThrow();
    await expectAsyncError(
      () => importPublicKeyPem(formatPublicKeyPem(offCurve)),
      'INVALID_PUBLIC_KEY',
      /could not be imported/i
    );

    // Zeroed point encoding is rejected before importKey.
    const zeroPoint = new Uint8Array(spki);
    zeroPoint.fill(0, zeroPoint.length - 64);
    expectSyncError(() => formatPublicKeyPem(zeroPoint), 'INVALID_PUBLIC_KEY');

    // Truncated/malformed DER structures.
    expectSyncError(
      () => formatPublicKeyPem(spki.subarray(0, spki.length - 1)),
      'INVALID_PUBLIC_KEY'
    );
    const nonMinimalLength = new Uint8Array([0x30, 0x81, 0x00]);
    expectSyncError(() => formatPublicKeyPem(nonMinimalLength), 'INVALID_PUBLIC_KEY');
  });

  it('generates a P-256 key pair with a v1 encrypted PKCS#8 private key decryptable independently by Node.js', async () => {
    expect(shared.publicKeyPem.startsWith('-----BEGIN PUBLIC KEY-----')).toBe(true);
    expect(shared.publicKeyPem.endsWith('-----END PUBLIC KEY-----\n')).toBe(true);
    expect(shared.encryptedPrivateKey).toBeInstanceOf(Uint8Array);
    expect(shared.fingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(new TextDecoder().decode(shared.encryptedPrivateKey)).not.toContain(shared.password);
    expect(new TextDecoder().decode(shared.encryptedPrivateKey)).not.toContain('BEGIN PUBLIC KEY');
    expect(Buffer.from(shared.encryptedPrivateKey).subarray(0, 8).toString('ascii')).toBe(
      'CIPHEREX'
    );

    // Independent Node.js decryption of the container (PBKDF2 + AES-256-GCM).
    const decrypted = decryptContainerWithNode(shared.encryptedPrivateKey, shared.password);
    expect(decrypted.metadata.name).toBe(PRIVATE_KEY_CONTAINER_METADATA_NAME);
    expect(decrypted.metadata.type).toBe('application/octet-stream');
    expect(decrypted.fileBytes.byteLength).toBeGreaterThan(0);

    const spki = parsePublicKeyPem(shared.publicKeyPem);
    expect(await computeSpkiFingerprint(spki)).toBe(shared.fingerprint);

    const nodePrivate = crypto.createPrivateKey({
      key: Buffer.from(decrypted.fileBytes),
      format: 'der',
      type: 'pkcs8',
    });
    expect(nodePrivate.asymmetricKeyType).toBe('ec');
    expect(nodePrivate.asymmetricKeyDetails.namedCurve).toBe('prime256v1');

    const nodePublicDer = crypto.createPublicKey(nodePrivate).export({
      type: 'spki',
      format: 'der',
    });
    expect(Buffer.from(nodePublicDer).equals(Buffer.from(spki))).toBe(true);

    // Engine-imported private key is non-extractable and restricted to sign.
    expect(shared.privateKey.type).toBe('private');
    expect(shared.privateKey.extractable).toBe(false);
    expect(shared.privateKey.usages).toEqual(['sign']);
    expect(shared.privateKey.algorithm.name).toBe('ECDSA');
    expect(shared.privateKey.algorithm.namedCurve).toBe('P-256');
  });

  it('interoperates with Node.js ieee-p1363 signatures in both directions', async () => {
    const message = new Uint8Array([0x00, 0x43, 0x49, 0x50, 0x48, 0x45, 0x52, 0x45, 0x58, 0xff]);
    // Independently recover the Node.js key handle from the CIPHEREX v1 container.
    const decrypted = decryptContainerWithNode(shared.encryptedPrivateKey, shared.password);
    const nodeKey = crypto.createPrivateKey({
      key: Buffer.from(decrypted.fileBytes),
      format: 'der',
      type: 'pkcs8',
    });

    // Direction 1: Node.js signs -> engine verifies with the engine-exported public PEM.
    const nodeSignature = new Uint8Array(
      crypto.sign('sha256', Buffer.from(message), {
        key: nodeKey,
        dsaEncoding: 'ieee-p1363',
      })
    );
    expect(nodeSignature.byteLength).toBe(SIGNATURE_BYTES);
    expect(validateSignatureBytes(nodeSignature)).toBe(nodeSignature);
    const importedPublic = await importPublicKeyPem(shared.publicKeyPem);
    expect(await verifyFileSignature(message, nodeSignature, importedPublic.key)).toBe(true);
    expect(
      crypto.verify(
        'sha256',
        Buffer.from(message),
        {
          key: Buffer.from(shared.publicKeyPem),
          format: 'pem',
          type: 'spki',
          dsaEncoding: 'ieee-p1363',
        },
        Buffer.from(nodeSignature)
      )
    ).toBe(true);

    // Direction 2: engine signs -> Node.js verifies with the independently recovered SPKI key.
    const engineSignature = await signFileBytes(message, shared.privateKey);
    expect(engineSignature.byteLength).toBe(SIGNATURE_BYTES);
    expect(await verifyFileSignature(message, engineSignature, importedPublic.key)).toBe(true);
    const nodePublicKey = crypto.createPublicKey(nodeKey);
    expect(
      crypto.verify(
        'sha256',
        Buffer.from(message),
        { key: nodePublicKey, dsaEncoding: 'ieee-p1363' },
        Buffer.from(engineSignature)
      )
    ).toBe(true);
    const mutated = Buffer.from(message);
    mutated[mutated.length - 1] ^= 0x01;
    expect(
      crypto.verify(
        'sha256',
        mutated,
        { key: nodePublicKey, dsaEncoding: 'ieee-p1363' },
        Buffer.from(engineSignature)
      )
    ).toBe(false);
    expect(await verifyFileSignature(mutated, engineSignature, importedPublic.key)).toBe(false);

    // Node-generated independent key pair: engine signs with imported Node PKCS#8 and verifies Node SPKI.
    const nodePair = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const nodePairPkcs8 = new Uint8Array(
      nodePair.privateKey.export({ type: 'pkcs8', format: 'der' })
    );
    const nodePairPublicPem = nodePair.publicKey.export({ type: 'spki', format: 'pem' });
    const nodePairSpki = new Uint8Array(nodePair.publicKey.export({ type: 'spki', format: 'der' }));
    const importedNodePrivate = await importPrivateKeyPkcs8(nodePairPkcs8);
    expect(importedNodePrivate.extractable).toBe(false);
    const importedNodePublic = await importPublicKeyPem(nodePairPublicPem);
    expect(importedNodePublic.fingerprint).toBe(
      crypto.createHash('sha256').update(nodePairSpki).digest('hex')
    );

    const nodePairSigByEngine = await signFileBytes(message, importedNodePrivate);
    expect(
      crypto.verify(
        'sha256',
        Buffer.from(message),
        { key: nodePair.publicKey, dsaEncoding: 'ieee-p1363' },
        Buffer.from(nodePairSigByEngine)
      )
    ).toBe(true);
    expect(await verifyFileSignature(message, nodePairSigByEngine, importedNodePublic.key)).toBe(
      true
    );

    const nodePairSigByNode = new Uint8Array(
      crypto.sign('sha256', Buffer.from(message), {
        key: nodePair.privateKey,
        dsaEncoding: 'ieee-p1363',
      })
    );
    expect(await verifyFileSignature(message, nodePairSigByNode, importedNodePublic.key)).toBe(
      true
    );
  });

  it('validates PKCS#8 structure, version, curve, scalar range, and unsupported algorithms', async () => {
    const validKey = await importPrivateKeyPkcs8(buildPkcs8());
    expect(validKey.extractable).toBe(false);
    expect(validKey.usages).toEqual(['sign']);

    // A second valid key with curve OID included in the inner ECPrivateKey.
    const withInnerCurve = await importPrivateKeyPkcs8(
      buildPkcs8({ innerCurveOid: OID_PRIME256V1 })
    );
    expect(withInnerCurve.type).toBe('private');

    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ outerVersion: 1 })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ innerVersion: 0 })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ scalar: Buffer.alloc(32, 0) })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ scalar: P256_ORDER })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () =>
        importPrivateKeyPkcs8(
          buildPkcs8({ scalar: Buffer.concat([Buffer.alloc(31, 0), Buffer.from([0])]) })
        ),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ scalar: Buffer.alloc(31, 1) })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ innerCurveOid: [0x2b, 0x81, 0x04, 0x00, 0x22] })),
      'UNSUPPORTED_KEY_ALGORITHM'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ extraInner: der(0x02, Buffer.from([9])) })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ trailingOuter: der(0x05, Buffer.alloc(0)) })),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(buildPkcs8({ curveOid: [0x2b, 0x81, 0x04, 0x00, 0x22] })),
      'UNSUPPORTED_KEY_ALGORITHM'
    );
    await expectAsyncError(
      () =>
        importPrivateKeyPkcs8(
          buildPkcs8({ algOid: [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x01] })
        ),
      'UNSUPPORTED_KEY_ALGORITHM'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(new Uint8Array([0x30, 0x00])),
      'INVALID_PRIVATE_KEY'
    );
    await expectAsyncError(
      () => importPrivateKeyPkcs8(new Uint8Array(4097)),
      'INVALID_PRIVATE_KEY',
      /exceeds/
    );

    const ecdsaKey = crypto.createPrivateKey({
      key: Buffer.from(buildPkcs8()),
      format: 'der',
      type: 'pkcs8',
    });
    const canonicalNodeKey = new Uint8Array(ecdsaKey.export({ format: 'der', type: 'pkcs8' }));
    const reimported = await importPrivateKeyPkcs8(canonicalNodeKey);
    expect(reimported.extractable).toBe(false);
    expect(reimported.usages).toEqual(['sign']);
    await expectAsyncError(
      () => importPrivateKeyPkcs8(canonicalNodeKey.subarray(0, canonicalNodeKey.length - 1)),
      'INVALID_PRIVATE_KEY'
    );
  });

  it('enforces encrypted private key container bounds, password auth, integrity, and key structure', async () => {
    await expectAsyncError(
      () => unlockPrivateKeyContainer(shared.encryptedPrivateKey, 'wrong-password'),
      'AUTH_FAILED',
      /Incorrect password or the encrypted private key/
    );
    await expectAsyncError(
      () => unlockPrivateKeyContainer(shared.encryptedPrivateKey, ''),
      'INVALID_PASSWORD'
    );

    const tampered = new Uint8Array(shared.encryptedPrivateKey);
    tampered[tampered.length - 1] ^= 0x01;
    await expectAsyncError(
      () => unlockPrivateKeyContainer(tampered, shared.password),
      'AUTH_FAILED'
    );

    await expectAsyncError(
      () => unlockPrivateKeyContainer(new Uint8Array([1, 2, 3]), shared.password),
      'INVALID_PRIVATE_KEY_CONTAINER'
    );
    await expectAsyncError(
      () =>
        unlockPrivateKeyContainer(
          new Uint8Array(MAX_PRIVATE_KEY_CONTAINER_BYTES + 1),
          shared.password
        ),
      'PRIVATE_KEY_TOO_LARGE'
    );
    await expectAsyncError(
      () => unlockPrivateKeyContainer('not-bytes', shared.password),
      'INVALID_PRIVATE_KEY_CONTAINER'
    );

    // Correctly encrypted container holding non-PKCS#8 plaintext is rejected.
    const wrongPlaintext = await encryptFileV1(
      new TextEncoder().encode('not a private key'),
      'container-test-pw',
      { name: 'fake.pkcs8', type: 'application/octet-stream' }
    );
    await expectAsyncError(
      () => unlockPrivateKeyContainer(wrongPlaintext, 'container-test-pw'),
      'INVALID_PRIVATE_KEY'
    );

    // Correctly encrypted container holding an EC P-384 key is rejected as unsupported.
    const p384 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' }).privateKey;
    const p384Pkcs8 = new Uint8Array(p384.export({ type: 'pkcs8', format: 'der' }));
    const p384Container = await encryptFileV1(p384Pkcs8, 'container-test-pw', {
      name: 'p384.pkcs8',
      type: 'application/octet-stream',
    });
    await expectAsyncError(
      () => unlockPrivateKeyContainer(p384Container, 'container-test-pw'),
      'UNSUPPORTED_KEY_ALGORITHM',
      /P-256/
    );

    // Correctly encrypted container holding a PKCS#8 with scalar 0 is rejected.
    const badScalarContainer = await encryptFileV1(
      buildPkcs8({ scalar: Buffer.alloc(32, 0) }),
      'container-test-pw',
      { name: 'zero.pkcs8', type: 'application/octet-stream' }
    );
    await expectAsyncError(
      () => unlockPrivateKeyContainer(badScalarContainer, 'container-test-pw'),
      'INVALID_PRIVATE_KEY'
    );

    // Container with a valid key differing in inner [0] curve is detected as unsupported.
    const wrongCurvePkcs8 = buildPkcs8({ innerCurveOid: [0x2b, 0x81, 0x04, 0x00, 0x22] });
    const wrongCurveContainer = await encryptFileV1(wrongCurvePkcs8, 'container-test-pw', {
      name: 'curve.pkcs8',
      type: 'application/octet-stream',
    });
    await expectAsyncError(
      () => unlockPrivateKeyContainer(wrongCurveContainer, 'container-test-pw'),
      'UNSUPPORTED_KEY_ALGORITHM'
    );

    await expectAsyncError(() => generateSigningKeyPair(''), 'INVALID_PASSWORD');
  });

  it('signs and verifies empty, arbitrary binary, and Unicode bytes without prehashing or mutation', async () => {
    const importedPublic = await importPublicKeyPem(shared.publicKeyPem);
    const cases = [
      new Uint8Array(0),
      new Uint8Array([0x00, 0xff, 0xfe, 0x80, 0x7f, 0x00, 0x0a, 0x0d]),
      new TextEncoder().encode('Unicode 文件 résumé 🔐 exact bytes\n'),
    ];

    for (const bytes of cases) {
      const before = new Uint8Array(bytes);
      const signature = await signFileBytes(bytes, shared.privateKey);
      expect(bytes).toEqual(before);
      expect(signature.byteLength).toBe(SIGNATURE_BYTES);
      expect(validateSignatureBytes(signature)).toBe(signature);
      expect(await verifyFileSignature(bytes, signature, importedPublic.key)).toBe(true);

      // Any appended or modified byte invalidates the signature.
      if (bytes.byteLength === 0) {
        expect(await verifyFileSignature(new Uint8Array([0]), signature, importedPublic.key)).toBe(
          false
        );
      } else {
        const changed = new Uint8Array(bytes);
        changed[0] ^= 0x01;
        expect(await verifyFileSignature(changed, signature, importedPublic.key)).toBe(false);
        const extended = new Uint8Array(bytes.byteLength + 1);
        extended.set(bytes);
        expect(await verifyFileSignature(extended, signature, importedPublic.key)).toBe(false);
      }
    }

    // A different key pair must not verify the signature.
    const other = await generateSigningKeyPair(shared.password);
    const otherPublic = await importPublicKeyPem(other.publicKeyPem);
    const message = new TextEncoder().encode('wrong-key-check');
    const signature = await signFileBytes(message, shared.privateKey);
    expect(await verifyFileSignature(message, signature, otherPublic.key)).toBe(false);
  });

  it('rejects malformed and out-of-range signatures distinctly from false verification', async () => {
    const importedPublic = await importPublicKeyPem(shared.publicKeyPem);
    const message = new TextEncoder().encode('malformed-signature-test');

    expectSyncError(() => validateSignatureBytes(null), 'MALFORMED_SIGNATURE');
    expectSyncError(() => validateSignatureBytes(new Uint8Array(0)), 'MALFORMED_SIGNATURE');
    expectSyncError(() => validateSignatureBytes(new Uint8Array(63)), 'MALFORMED_SIGNATURE');
    expectSyncError(() => validateSignatureBytes(new Uint8Array(65)), 'MALFORMED_SIGNATURE');
    expectSyncError(
      () => validateSignatureBytes(new Uint8Array(MAX_SIGNATURE_INPUT_BYTES + 1)),
      'MALFORMED_SIGNATURE'
    );

    const zeroR = new Uint8Array(64);
    zeroR.fill(1, 32);
    expectSyncError(() => validateSignatureBytes(zeroR), 'MALFORMED_SIGNATURE', /out of range/i);

    const zeroS = new Uint8Array(64);
    zeroS.fill(1, 0, 32);
    expectSyncError(() => validateSignatureBytes(zeroS), 'MALFORMED_SIGNATURE', /out of range/i);

    const orderR = new Uint8Array(64);
    orderR.set(P256_ORDER, 0);
    orderR.fill(1, 32);
    expectSyncError(() => validateSignatureBytes(orderR), 'MALFORMED_SIGNATURE', /out of range/i);

    const orderS = new Uint8Array(64);
    orderS.fill(1, 0, 32);
    orderS.set(P256_ORDER, 32);
    expectSyncError(() => validateSignatureBytes(orderS), 'MALFORMED_SIGNATURE', /out of range/i);

    // Structurally valid scalars (1,1) are not cryptographically valid -> INVALID (false), not an error.
    const structuredButWrong = new Uint8Array(64);
    structuredButWrong[31] = 1;
    structuredButWrong[63] = 1;
    expect(validateSignatureBytes(structuredButWrong)).toBe(structuredButWrong);
    expect(await verifyFileSignature(message, structuredButWrong, importedPublic.key)).toBe(false);

    await expectAsyncError(
      () => verifyFileSignature(message, new Uint8Array(63), importedPublic.key),
      'MALFORMED_SIGNATURE'
    );
    await expectAsyncError(
      () => verifyFileSignature(message, new Uint8Array(65), importedPublic.key),
      'MALFORMED_SIGNATURE'
    );
    await expectAsyncError(
      () => verifyFileSignature(message, structuredButWrong, null),
      'INVALID_PUBLIC_KEY'
    );
    await expectAsyncError(
      () => verifyFileSignature('not-bytes', structuredButWrong, importedPublic.key),
      'INVALID_INPUT'
    );
    await expectAsyncError(() => signFileBytes(message, null), 'INVALID_PRIVATE_KEY');
    await expectAsyncError(() => signFileBytes(message, importedPublic.key), 'INVALID_PRIVATE_KEY');
    await expectAsyncError(() => signFileBytes('not-bytes', shared.privateKey), 'INVALID_INPUT');
    await expectAsyncError(
      () => verifyFileSignature(new Uint8Array(6), structuredButWrong, { type: 'public' }),
      'VERIFICATION_FAILED'
    );
  });

  it('enforces the 50 MiB signing limit boundary including empty files', async () => {
    expect(() => assertSigningFileSize(0)).not.toThrow();
    expect(() => assertSigningFileSize(MAX_SIGNING_FILE_BYTES)).not.toThrow();
    expect(MAX_SIGNING_FILE_BYTES).toBe(50 * 1024 * 1024);
    expectSyncError(
      () => assertSigningFileSize(MAX_SIGNING_FILE_BYTES + 1),
      'FILE_TOO_LARGE',
      /50 MiB/
    );
    expectSyncError(() => assertSigningFileSize(-1), 'INVALID_INPUT');
    expectSyncError(() => assertSigningFileSize(Number.NaN), 'INVALID_INPUT');

    const tooLarge = new Uint8Array(MAX_SIGNING_FILE_BYTES + 1);
    await expectAsyncError(() => signFileBytes(tooLarge, shared.privateKey), 'FILE_TOO_LARGE');
    const importedPublic = await importPublicKeyPem(shared.publicKeyPem);
    await expectAsyncError(
      () => verifyFileSignature(tooLarge, new Uint8Array(64), importedPublic.key),
      'FILE_TOO_LARGE'
    );
  });

  it('formats verification reports with VALID/INVALID verdicts and all required limitations', () => {
    const fingerprint = 'ab'.repeat(32);
    const validReport = formatSignatureVerificationReport({
      valid: true,
      fileName: 'résumé 文件.pdf',
      fileSize: 0,
      fingerprint,
      signatureBytes: 64,
    });
    expect(validReport).toContain('Result: VALID');
    expect(validReport).toContain('Algorithm: ECDSA P-256 / SHA-256');
    expect(validReport).toContain('Detached IEEE P1363 ECDSA signature (64 bytes, raw r||s)');
    expect(validReport).toContain('Original File: résumé 文件.pdf');
    expect(validReport).toContain('File Size: 0 bytes');
    expect(validReport).toContain('Signature Size: 64 bytes');
    expect(validReport).toContain('Public Key Format: SPKI PEM');
    expect(validReport).toContain(fingerprint);
    expect(validReport).toContain(
      'does not prove identity, ownership, key trustworthiness, or when'
    );
    expect(validReport).toContain('independent trusted channel');
    expect(validReport).toContain('Filenames, timestamps, and metadata are not authenticated');
    expect(validReport).toContain('do not encrypt files and do not modify the original file');
    expect(validReport).toContain('not an X.509, CMS, PAdES, OpenPGP, or certificate signature');
    expect(validReport).toContain('No certificate, trusted timestamp, identity verification');
    expect(validReport).toContain('never contains private keys or passwords');
    expect(validReport).not.toContain('PRIVATE KEY-----');

    const invalidReport = formatSignatureVerificationReport({
      valid: false,
      fileName: 'tampered.bin',
      fileSize: 123,
      fingerprint,
    });
    expect(invalidReport).toContain('Result: INVALID');
    expect(invalidReport).toContain('does NOT match the original file bytes');
    expect(invalidReport).not.toContain('Result: VALID');
    expect(invalidReport).toContain('Signature Size: 64 bytes');
  });
});
