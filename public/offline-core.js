/* global self,URL,Response,navigator */

export const OFFLINE_META_CACHE = 'cipherex-meta';
export const OFFLINE_STATE_KEY = 'state';
export const CIPHEREX_CACHE_PREFIX = 'cipherex-';

const EXCLUDED_URLS = new Set(['sw.js', 'offline-manifest.json', '_headers']);

export class OfflineError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'OfflineError';
    this.code = code;
  }
}

export function isOfflineStorageSupported() {
  return (
    typeof self !== 'undefined' &&
    'caches' in self &&
    Boolean(self.caches) &&
    typeof self.caches.open === 'function' &&
    typeof self.caches.keys === 'function'
  );
}

function normalizeAssetUrl(value) {
  if (typeof value !== 'string' || value.length === 0) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains an invalid asset URL.');
  }
  if (value.startsWith('//') || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(value)) {
    throw new OfflineError(
      'INVALID_MANIFEST',
      'Offline manifest contains a non-relative asset URL.'
    );
  }
  const normalized = value.replace(/^\.\//, '').replace(/^\/+/, '').replace(/\/+/g, '/');
  if (
    normalized.includes('../') ||
    normalized.startsWith('../') ||
    normalized.endsWith('/') ||
    normalized.includes('?') ||
    normalized.includes('#')
  ) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains an unsafe asset URL.');
  }
  if (EXCLUDED_URLS.has(normalized)) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains a protected asset.');
  }
  return normalized;
}

function normalizeEntries(value, expectedKind) {
  if (!Array.isArray(value) || value.length === 0) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains no assets.');
  }
  return value.map((entry) => {
    if (!entry || typeof entry !== 'object') {
      throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains an invalid asset.');
    }
    const url = normalizeAssetUrl(entry.url);
    const size = entry.size;
    if (!Number.isInteger(size) || size < 0) {
      throw new OfflineError(
        'INVALID_MANIFEST',
        'Offline manifest contains an invalid asset size.'
      );
    }
    const sha256 = String(entry.sha256 ?? '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(sha256)) {
      throw new OfflineError(
        'INVALID_MANIFEST',
        'Offline manifest contains an invalid asset hash.'
      );
    }
    const mime = String(entry.mime ?? '');
    const mediaType = mime.split(';')[0].trim().toLowerCase();
    if (!mediaType || /\s/.test(mediaType) || mime.length > 120) {
      throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains an invalid MIME type.');
    }
    return { url, size, sha256, mime, kind: expectedKind };
  });
}

export function normalizeManifest(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest is invalid.');
  }
  const version = String(raw.version ?? '');
  const buildId = String(raw.buildId ?? '');
  if (!version || !/^[a-f0-9]{8,64}$/i.test(buildId)) {
    throw new OfflineError(
      'INVALID_MANIFEST',
      'Offline manifest is missing its version or build id.'
    );
  }
  const shell = normalizeEntries(raw.shell, 'shell');
  const assets = normalizeEntries(raw.assets, 'full');
  const shellUrls = new Set(shell.map((entry) => entry.url));
  const assetUrls = new Set(assets.map((entry) => entry.url));
  if (shellUrls.size !== shell.length) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains duplicate shell assets.');
  }
  if (assetUrls.size !== assets.length) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains duplicate assets.');
  }
  for (const url of shellUrls) {
    if (!assetUrls.has(url)) {
      throw new OfflineError(
        'INVALID_MANIFEST',
        'Offline manifest shell asset is missing from the full asset list.'
      );
    }
  }
  if (!assetUrls.has('index.html')) {
    throw new OfflineError('INVALID_MANIFEST', 'Offline manifest does not include the app shell.');
  }
  const totalBytes = assets.reduce((sum, entry) => sum + entry.size, 0);
  return { version, buildId, shell, assets, totalBytes, totalFiles: assets.length };
}

export function sha256Hex(bytes, subtle) {
  const implementation = subtle ?? globalThis.crypto?.subtle;
  if (!implementation?.digest) {
    return Promise.reject(
      new OfflineError('HASH_UNSUPPORTED', 'WebCrypto SHA-256 is unavailable.')
    );
  }
  return implementation.digest('SHA-256', bytes).then((digest) =>
    Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, '0'))
      .join('')
  );
}

const BINARY_MEDIA_TYPES = new Set([
  'application/octet-stream',
  'application/vnd.iccprofile',
  'application/x-font-type1',
  'font/ttf',
  'font/woff2',
  'application/wasm',
]);

// Security headers that must survive SW-generated/cached asset responses.
// Mirrors the production header policy in public/_headers.
export const SECURITY_HEADER_ALLOWLIST = Object.freeze([
  'content-security-policy',
  'x-content-type-options',
  'referrer-policy',
  'x-frame-options',
  'permissions-policy',
]);

/**
 * Build validated response headers for a cached/offline asset.
 * Only allowlisted security headers are copied from the network response;
 * framing/type/header values are controlled by the manifest entry.
 */
export function buildAssetHeaders(sourceHeaders, entry) {
  const headers = {
    'Content-Type': entry.mime,
    'Content-Length': String(entry.size),
    'Cache-Control': 'no-store',
  };
  if (sourceHeaders && typeof sourceHeaders.get === 'function') {
    for (const name of SECURITY_HEADER_ALLOWLIST) {
      const value = sourceHeaders.get(name);
      if (typeof value === 'string' && value.length > 0) {
        headers[name] = value;
      }
    }
  }
  return headers;
}

export function mimeMatches(actual, expected) {
  const left = String(actual ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  const right = String(expected ?? '')
    .split(';')[0]
    .trim()
    .toLowerCase();
  if (left === right) return true;
  // Missing Content-Type is tolerated only for explicitly allowlisted binary
  // asset types, and only after manifest identity, exact size, and SHA-256
  // verification succeed (see prepareEntries and sw.js handleFetch).
  if (!left && BINARY_MEDIA_TYPES.has(right)) return true;
  if (right === 'text/javascript' && left === 'application/javascript') return true;
  if (right === 'application/manifest+json' && left === 'application/json') return true;
  return false;
}

export function absoluteAssetUrl(url, baseUrl) {
  try {
    return new URL(url, baseUrl).href;
  } catch {
    return null;
  }
}

// Static hosts commonly normalize `/index.html` to the scope root with a
// redirect. Fetch the root document for the canonical `index.html` manifest
// entry while keeping the cache key as `index.html`. Redirected responses are
// still rejected; only the requested same-origin URL differs.
export function assetFetchUrl(url, baseUrl) {
  const absolute = absoluteAssetUrl(url, baseUrl);
  if (!absolute) return null;
  if (url === 'index.html') {
    try {
      return new URL('./', baseUrl).href;
    } catch {
      return null;
    }
  }
  return absolute;
}

export function findManifestEntry(manifest, absoluteUrl, baseUrl) {
  const target = absoluteAssetUrl(absoluteUrl, baseUrl);
  if (!target) return null;
  return manifest.assets.find((entry) => absoluteAssetUrl(entry.url, baseUrl) === target) ?? null;
}

export function findShellEntry(manifest, absoluteUrl, baseUrl) {
  const target = absoluteAssetUrl(absoluteUrl, baseUrl);
  if (!target) return null;
  return (
    manifest.shell.find((entry) => absoluteAssetUrl(entry.url, baseUrl) === target) ??
    manifest.assets.find((entry) => absoluteAssetUrl(entry.url, baseUrl) === target) ??
    null
  );
}

export async function verifyResponse(response, entry, subtle) {
  if (!response) throw new OfflineError('MISSING_ASSET', 'Cached asset is missing.');
  if (response.status !== 200)
    throw new OfflineError('BAD_ASSET_STATUS', 'Cached asset status is invalid.');
  if (response.redirected || response.type === 'opaqueredirect') {
    throw new OfflineError('REDIRECTED_ASSET', 'Cached asset was redirected.');
  }
  if (response.type === 'opaque') throw new OfflineError('OPAQUE_ASSET', 'Cached asset is opaque.');
  const contentType = response.headers.get('content-type') ?? '';
  if (!mimeMatches(contentType, entry.mime)) {
    throw new OfflineError('BAD_ASSET_MIME', 'Cached asset MIME type does not match the manifest.');
  }
  const declaredLength = response.headers.get('content-length');
  if (declaredLength && Number(declaredLength) !== entry.size) {
    throw new OfflineError('BAD_ASSET_LENGTH', 'Cached asset size does not match the manifest.');
  }
  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength !== entry.size) {
    throw new OfflineError('BAD_ASSET_LENGTH', 'Cached asset size does not match the manifest.');
  }
  const hash = await sha256Hex(buffer, subtle);
  if (hash !== entry.sha256)
    throw new OfflineError('CORRUPT_ASSET', 'Cached asset hash does not match the manifest.');
  return buffer;
}

function quotaError(error) {
  const name = error?.name ?? '';
  const code = error?.code;
  if (name === 'QuotaExceededError' || code === 22 || code === 1014) {
    return new OfflineError('QUOTA_EXCEEDED', 'Browser storage quota exceeded.');
  }
  return null;
}

export async function prepareEntries({
  manifest,
  entries = manifest.assets,
  cacheName,
  baseUrl,
  onProgress,
  signal,
  fetchImpl = globalThis.fetch?.bind(globalThis),
  cachesImpl = globalThis.caches,
  subtle,
}) {
  if (!manifest || !cacheName || !baseUrl || !cachesImpl) {
    throw new OfflineError(
      'INVALID_CONFIGURATION',
      'Offline preparation is missing required configuration.'
    );
  }
  const cache = await cachesImpl.open(cacheName);
  let completedFiles = 0;
  let completedBytes = 0;
  let skippedFiles = 0;
  let skippedBytes = 0;
  const totalFiles = entries.length;
  const totalBytes = entries.reduce((sum, entry) => sum + entry.size, 0);

  const report = (phase, index) => {
    onProgress?.({
      phase,
      completedFiles,
      completedBytes,
      skippedFiles,
      skippedBytes,
      totalFiles,
      totalBytes,
      percent:
        totalFiles === 0
          ? 0
          : Math.round(((completedFiles + skippedFiles) / totalFiles) * 1000) / 10,
      index: index + 1,
    });
  };

  for (let index = 0; index < entries.length; index += 1) {
    if (signal?.aborted)
      throw new OfflineError('PREPARATION_CANCELLED', 'Offline preparation cancelled.');
    const entry = entries[index];
    const absolute = absoluteAssetUrl(entry.url, baseUrl);
    const fetchUrl = assetFetchUrl(entry.url, baseUrl);
    if (!absolute || !fetchUrl)
      throw new OfflineError('INVALID_MANIFEST', 'Offline manifest contains an invalid asset URL.');

    const existing = await cache.match(absolute);
    if (existing) {
      try {
        await verifyResponse(existing, entry, subtle);
        skippedFiles += 1;
        skippedBytes += entry.size;
        completedFiles += 1;
        completedBytes += entry.size;
        report('verified', index);
        continue;
      } catch {
        await cache.delete(absolute);
      }
    }

    report('downloading', index);
    let response;
    try {
      response = await fetchImpl(fetchUrl, {
        cache: 'no-store',
        credentials: 'same-origin',
        mode: 'cors',
      });
    } catch (error) {
      const quota = quotaError(error);
      throw (
        quota ?? new OfflineError('ASSET_FETCH_FAILED', 'An offline asset could not be downloaded.')
      );
    }
    if (!response.ok) {
      throw new OfflineError('ASSET_FETCH_FAILED', 'An offline asset could not be downloaded.');
    }
    if (response.redirected || response.type === 'opaqueredirect' || response.type === 'opaque') {
      throw new OfflineError(
        'INVALID_ASSET_RESPONSE',
        'An offline asset returned an invalid response.'
      );
    }
    const contentType = response.headers.get('content-type') ?? '';
    if (!mimeMatches(contentType, entry.mime)) {
      throw new OfflineError(
        'BAD_ASSET_MIME',
        'An offline asset MIME type does not match the manifest.'
      );
    }
    const buffer = new Uint8Array(await response.arrayBuffer());
    if (buffer.byteLength !== entry.size) {
      throw new OfflineError(
        'BAD_ASSET_LENGTH',
        'An offline asset size does not match the manifest.'
      );
    }
    const hash = await sha256Hex(buffer, subtle);
    if (hash !== entry.sha256) {
      throw new OfflineError('CORRUPT_ASSET', 'An offline asset hash does not match the manifest.');
    }
    const validated = new Response(buffer, {
      status: 200,
      headers: buildAssetHeaders(response.headers, entry),
    });
    try {
      await cache.put(absolute, validated);
    } catch (error) {
      const quota = quotaError(error);
      throw (
        quota ?? new OfflineError('CACHE_WRITE_FAILED', 'An offline asset could not be cached.')
      );
    }
    completedFiles += 1;
    completedBytes += entry.size;
    report('stored', index);
  }

  const verification = await verifyEntries({
    manifest,
    entries,
    cacheName,
    baseUrl,
    cachesImpl,
    subtle,
  });
  if (!verification.complete) {
    throw new OfflineError('INTEGRITY_FAILED', 'Offline cache integrity verification failed.');
  }

  return {
    totalFiles,
    totalBytes,
    completedFiles,
    completedBytes,
    skippedFiles,
    skippedBytes,
  };
}

export async function verifyEntries({
  manifest,
  entries = manifest.assets,
  cacheName,
  baseUrl,
  cachesImpl = globalThis.caches,
  subtle,
}) {
  if (!manifest || !cacheName || !baseUrl || !cachesImpl) {
    throw new OfflineError(
      'INVALID_CONFIGURATION',
      'Offline verification is missing required configuration.'
    );
  }
  const cache = await cachesImpl.open(cacheName);
  let missing = 0;
  let corrupt = 0;
  for (const entry of entries) {
    const absolute = absoluteAssetUrl(entry.url, baseUrl);
    if (!absolute) {
      corrupt += 1;
      continue;
    }
    const response = await cache.match(absolute);
    try {
      await verifyResponse(response, entry, subtle);
    } catch (error) {
      if (error?.code === 'MISSING_ASSET') missing += 1;
      else corrupt += 1;
    }
  }
  return {
    complete: missing === 0 && corrupt === 0,
    missing,
    corrupt,
    totalFiles: entries.length,
    totalBytes: entries.reduce((sum, entry) => sum + entry.size, 0),
  };
}

export async function readState(cachesImpl = globalThis.caches) {
  if (!cachesImpl) return null;
  const cache = await cachesImpl.open(OFFLINE_META_CACHE);
  const response = await cache.match(`${OFFLINE_META_CACHE}/${OFFLINE_STATE_KEY}`);
  if (!response) return null;
  try {
    return await response.json();
  } catch {
    return null;
  }
}

export async function writeState(state, cachesImpl = globalThis.caches) {
  if (!cachesImpl) return;
  const cache = await cachesImpl.open(OFFLINE_META_CACHE);
  await cache.put(
    `${OFFLINE_META_CACHE}/${OFFLINE_STATE_KEY}`,
    new Response(JSON.stringify(state), {
      headers: { 'Content-Type': 'application/json' },
    })
  );
}

export async function clearOfflineCaches({
  cachesImpl = globalThis.caches,
  includeMeta = true,
} = {}) {
  if (!cachesImpl) return { deleted: 0 };
  const keys = await cachesImpl.keys();
  const targeted = keys.filter(
    (key) => key === OFFLINE_META_CACHE || key.startsWith(CIPHEREX_CACHE_PREFIX)
  );
  await Promise.all(targeted.map((key) => cachesImpl.delete(key)));
  return { deleted: targeted.length, includeMeta };
}

export async function getStorageUsage() {
  if (typeof navigator === 'undefined' || !navigator.storage?.estimate) {
    return { usage: null, quota: null };
  }
  try {
    const estimate = await navigator.storage.estimate();
    return { usage: estimate.usage ?? null, quota: estimate.quota ?? null };
  } catch {
    return { usage: null, quota: null };
  }
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`;
}
