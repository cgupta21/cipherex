/**
 * Tool Registry for CIPHEREX Phase 01.
 * Defines the 12 approved security workspaces, categories, field schemas,
 * file validation constraints, and engine availability boundaries.
 */

export const CATEGORIES = Object.freeze(['All', 'Protect', 'Privacy', 'Verify', 'Utilities']);

export const DEFAULT_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 1,
  maxFileSizeBytes: 512 * 1024 * 1024, // 512 MiB
  maxTotalBytes: 512 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const ENCRYPT_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 0, // Empty (0 B) files are supported for encryption round trips
  maxFileSizeBytes: 50 * 1024 * 1024, // 50 MiB Phase 02 limit
  maxTotalBytes: 50 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const HASH_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 0, // Empty (0 B) files have valid SHA digests
  maxFileSizeBytes: 50 * 1024 * 1024, // 50 MiB Phase 05 limit
  maxTotalBytes: 50 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const ARCHIVE_FILE_LIMITS = Object.freeze({
  maxFiles: 20,
  minFileSizeBytes: 0,
  maxFileSizeBytes: 40 * 1024 * 1024,
  maxTotalBytes: 40 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const BATCH_FILE_LIMITS = Object.freeze({
  maxFiles: 20,
  minFileSizeBytes: 0,
  maxFileSizeBytes: 50 * 1024 * 1024 + 16 * 1024 + 64,
  maxTotalBytes: 100 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const SIGNING_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 0, // Empty (0 B) files have valid detached ECDSA signatures
  maxFileSizeBytes: 50 * 1024 * 1024, // 50 MiB Phase 09 signing limit
  maxTotalBytes: 50 * 1024 * 1024,
  acceptExtensions: null,
  acceptMimeTypes: null,
});

export const REDACT_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 1,
  maxFileSizeBytes: 25 * 1024 * 1024,
  maxTotalBytes: 25 * 1024 * 1024,
  acceptExtensions: ['.pdf', '.jpg', '.jpeg', '.png', '.webp'],
  acceptMimeTypes: ['application/pdf', 'image/jpeg', 'image/png', 'image/webp'],
});

export const DECRYPT_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 66, // Minimum v1 container size (44B header + 4B metaLen + 2B JSON + 16B tag)
  maxFileSizeBytes: 50 * 1024 * 1024 + 16 * 1024 + 64,
  maxTotalBytes: 50 * 1024 * 1024 + 16 * 1024 + 64,
  acceptExtensions: ['.cipherex'],
  acceptMimeTypes: null,
});

export const PDF_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 1,
  maxFileSizeBytes: 25 * 1024 * 1024, // 25 MiB conservative Phase 03 PDF limit
  maxTotalBytes: 25 * 1024 * 1024,
  acceptExtensions: ['.pdf'],
  acceptMimeTypes: ['application/pdf'],
});

export const METADATA_FILE_LIMITS = Object.freeze({
  maxFiles: 1,
  minFileSizeBytes: 1,
  maxFileSizeBytes: 25 * 1024 * 1024, // 25 MiB Phase 04 limit for images and PDFs
  maxTotalBytes: 25 * 1024 * 1024,
  acceptExtensions: ['.jpg', '.jpeg', '.png', '.webp', '.pdf'],
  acceptMimeTypes: ['image/jpeg', 'image/png', 'image/webp', 'application/pdf'],
});

export const MULTI_FILE_LIMITS = Object.freeze({
  maxFiles: 20,
  minFileSizeBytes: 1,
  maxFileSizeBytes: 256 * 1024 * 1024,
  maxTotalBytes: 1024 * 1024 * 1024, // 1 GiB
  acceptExtensions: null,
  acceptMimeTypes: null,
});

/** @type {ReadonlyArray<object>} */
export const TOOLS = Object.freeze([
  {
    id: 'encrypt',
    title: 'File Encryption',
    category: 'Protect',
    icon: 'lock',
    description: 'Protect confidential files with AES-256-GCM authenticated encryption.',
    actionLabel: 'Encrypt file',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: ENCRYPT_FILE_LIMITS,
    fields: [
      {
        id: 'algorithm',
        label: 'Encryption & KDF (v1)',
        type: 'select',
        options: ['AES-256-GCM · PBKDF2-HMAC-SHA-256 (600,000)'],
      },
      { id: 'password', label: 'Password', type: 'password' },
      { id: 'confirm-password', label: 'Confirm password', type: 'password' },
    ],
  },
  {
    id: 'decrypt',
    title: 'File Decryption',
    category: 'Protect',
    icon: 'unlock',
    description: 'Restore .cipherex v1 files with authenticated decryption.',
    actionLabel: 'Decrypt file',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: DECRYPT_FILE_LIMITS,
    fields: [{ id: 'password', label: 'Password', type: 'password' }],
  },
  {
    id: 'pdf-protect',
    title: 'PDF Protection',
    category: 'Protect',
    icon: 'doc',
    description: 'Protect PDF documents with AES-256 Revision 6 encryption.',
    actionLabel: 'Protect PDF',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: PDF_FILE_LIMITS,
    fields: [
      {
        id: 'encryption-standard',
        label: 'Encryption standard',
        type: 'select',
        options: ['AES-256 Revision 6 (ISO 32000-2)'],
      },
      { id: 'password', label: 'Document-opening password', type: 'password' },
      { id: 'confirm-password', label: 'Confirm document-opening password', type: 'password' },
      { id: 'owner-password', label: 'Separate owner password (optional)', type: 'password' },
    ],
  },
  {
    id: 'pdf-unlock',
    title: 'PDF Unlocking',
    category: 'Protect',
    icon: 'unlock',
    description: 'Remove password protection or restrictions from an authorized PDF.',
    actionLabel: 'Unlock PDF',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: PDF_FILE_LIMITS,
    fields: [{ id: 'password', label: 'PDF password (if required)', type: 'password' }],
  },
  {
    id: 'metadata',
    title: 'Metadata Removal',
    category: 'Privacy',
    icon: 'scan',
    description: 'Inspect and remove EXIF, GPS, XMP, IPTC, and PDF document metadata.',
    actionLabel: 'Remove metadata',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: METADATA_FILE_LIMITS,
    fields: [
      {
        id: 'supported-formats',
        label: 'Supported formats',
        type: 'select',
        options: ['JPEG / JPG · PNG · WebP · PDF (25 MiB max)'],
      },
    ],
  },
  {
    id: 'hash',
    title: 'Hash Generator',
    category: 'Verify',
    icon: 'hash',
    description: 'Compute SHA-256, SHA-384, and SHA-512 digests locally.',
    actionLabel: 'Generate hash',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: HASH_FILE_LIMITS,
    fields: [
      {
        id: 'hash-algorithm',
        label: 'Hash algorithm',
        type: 'select',
        options: ['SHA-256', 'SHA-384', 'SHA-512'],
      },
    ],
  },
  {
    id: 'integrity',
    title: 'Integrity Verification',
    category: 'Verify',
    icon: 'shield',
    description: 'Verify a file against an expected checksum or compare two files.',
    actionLabel: 'Verify integrity',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: HASH_FILE_LIMITS,
    fields: [
      {
        id: 'hash-algorithm',
        label: 'Hash algorithm',
        type: 'select',
        options: ['SHA-256', 'SHA-384', 'SHA-512'],
      },
      { id: 'expected-checksum', label: 'Expected checksum', type: 'text' },
    ],
  },
  {
    id: 'password',
    title: 'Password Generator',
    category: 'Privacy',
    icon: 'key',
    description: 'Generate high-entropy passwords locally using unbiased CSPRNG sampling.',
    actionLabel: 'Generate password',
    requiresFile: false,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: null,
    fields: [
      {
        id: 'length',
        label: 'Length',
        type: 'select',
        options: ['16 characters', '24 characters', '32 characters'],
      },
      {
        id: 'charset',
        label: 'Character set',
        type: 'select',
        options: ['Letters, numbers and symbols', 'Letters and numbers'],
      },
    ],
  },
  {
    id: 'archive',
    title: 'Secure Archives',
    category: 'Protect',
    icon: 'archive',
    description: 'Bundle multiple files into an authenticated .cipherex v1 archive.',
    actionLabel: 'Create archive',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: ARCHIVE_FILE_LIMITS,
    fields: [
      { id: 'archive-password', label: 'Archive password', type: 'password' },
      { id: 'confirm-password', label: 'Confirm password', type: 'password' },
    ],
  },
  {
    id: 'sign',
    title: 'Digital Signatures',
    category: 'Verify',
    icon: 'sign',
    description:
      'Generate ECDSA P-256 keys, sign files with detached signatures, and verify locally.',
    actionLabel: 'Generate key pair',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: SIGNING_FILE_LIMITS,
    fields: [
      {
        id: 'operation',
        label: 'Operation',
        type: 'select',
        options: ['Generate key pair', 'Sign file', 'Verify signature'],
      },
      {
        id: 'scheme',
        label: 'Signing scheme',
        type: 'select',
        options: ['ECDSA P-256 / SHA-256 · detached IEEE P1363 (.sig)'],
      },
    ],
  },
  {
    id: 'redact',
    title: 'Permanent Redaction',
    category: 'Privacy',
    icon: 'erase',
    description: 'Destructively replace selected PDF and image regions with opaque black.',
    actionLabel: 'Apply permanent redaction',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: REDACT_FILE_LIMITS,
    fields: [
      {
        id: 'workflow',
        label: 'Redaction workflow',
        type: 'select',
        options: ['Destructive raster pixel replacement (150 DPI PDF / lossless PNG)'],
      },
    ],
  },
  {
    id: 'batch',
    title: 'Batch Processing',
    category: 'Utilities',
    icon: 'layers',
    description: 'Run encryption, decryption, metadata removal, or hashing sequentially.',
    actionLabel: 'Start batch',
    requiresFile: true,
    engineStatus: 'ready',
    workerReady: true,
    fileLimits: BATCH_FILE_LIMITS,
    fields: [
      {
        id: 'batch-operation',
        label: 'Operation',
        type: 'select',
        options: ['File Encryption', 'File Decryption', 'Metadata Removal', 'Hash Generation'],
      },
    ],
  },
]);

/**
 * Find a tool definition by ID.
 * @param {string} id
 * @returns {object|null}
 */
export function getToolById(id) {
  return TOOLS.find((tool) => tool.id === id) ?? null;
}

/**
 * Filter tools by category and search query.
 * @param {string} category
 * @param {string} query
 * @returns {Array<object>}
 */
export function filterTools(category, query) {
  const normalizedQuery = String(query ?? '')
    .trim()
    .toLowerCase();

  return TOOLS.filter((tool) => {
    const matchesCategory = category === 'All' || tool.category === category;
    if (!matchesCategory) {
      return false;
    }
    if (!normalizedQuery) {
      return true;
    }
    const haystack = `${tool.title} ${tool.description} ${tool.category}`.toLowerCase();
    return haystack.includes(normalizedQuery);
  });
}
