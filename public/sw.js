/* global self,caches,URL,Response,fetch,crypto,AbortController,navigator */

import {
  OfflineError,
  clearOfflineCaches,
  findManifestEntry,
  findShellEntry,
  getStorageUsage,
  isOfflineStorageSupported,
  mimeMatches as mimeMatchesForFetch,
  normalizeManifest,
  prepareEntries,
  readState,
  verifyEntries,
  writeState,
} from './offline-core.js';

const SHELL_PREFIX = 'cipherex-shell-';
const FULL_PREFIX = 'cipherex-full-';

let manifestCache = null;
let activePreparation = null;
let activeOperation = false;
const cachedUrls = new Set();

async function refreshCachedUrls() {
  cachedUrls.clear();
  let manifest = null;
  try {
    manifest = await getManifest();
  } catch {
    return;
  }
  const names = new Set([cacheNames(manifest).shell]);
  const state = await readState();
  if (state?.fullCache) names.add(state.fullCache);
  await Promise.all(
    [...names].map(async (name) => {
      try {
        const cache = await caches.open(name);
        const keys = await cache.keys();
        for (const request of keys) cachedUrls.add(request.url);
      } catch {
        // Ignore unreadable caches.
      }
    })
  );
}

const SAFE_MESSAGES = {
  PREPARATION_CANCELLED: 'Offline preparation cancelled.',
  PREPARATION_IN_PROGRESS: 'Offline preparation is already running.',
  ASSET_FETCH_FAILED:
    'Some offline assets could not be downloaded. Check your connection and retry.',
  INVALID_ASSET_RESPONSE:
    'An offline asset returned an invalid response. Retry or clear the offline cache.',
  BAD_ASSET_MIME: 'An offline asset MIME type is invalid. Retry or clear the offline cache.',
  BAD_ASSET_LENGTH: 'An offline asset has an invalid size. Retry or clear the offline cache.',
  CORRUPT_ASSET: 'An offline asset is corrupt. Retry or clear the offline cache.',
  MISSING_ASSET: 'Offline cache is incomplete. Retry or clear the offline cache.',
  INTEGRITY_FAILED:
    'Offline cache integrity verification failed. Retry or clear the offline cache.',
  QUOTA_EXCEEDED: 'Browser storage quota exceeded. Free space and retry.',
  CACHE_WRITE_FAILED: 'An offline asset could not be cached. Retry or clear the offline cache.',
  INVALID_MANIFEST: 'The offline manifest is invalid. Reload to refresh the application.',
  MANIFEST_UNAVAILABLE: 'The offline manifest is unavailable. Reload to refresh the application.',
  UPDATE_BLOCKED: 'Cannot apply the update while an operation is active.',
  CACHE_CLEAR_BLOCKED: 'Cannot clear the offline cache while an operation is active.',
  OFFLINE_PREPARATION_FAILED: 'Offline preparation failed. Retry when connected.',
};

function safeMessage(code) {
  return SAFE_MESSAGES[code] ?? 'Offline operation failed.';
}

function manifestUrl() {
  return new URL('offline-manifest.json', self.location.href);
}

async function getManifest() {
  if (manifestCache) return manifestCache;
  const response = await fetch(manifestUrl(), { cache: 'no-store' });
  if (!response.ok)
    throw new OfflineError('MANIFEST_UNAVAILABLE', 'Offline manifest is unavailable.');
  manifestCache = normalizeManifest(await response.json());
  return manifestCache;
}

function cacheNames(manifest) {
  return {
    shell: `${SHELL_PREFIX}${manifest.buildId}`,
    full: `${FULL_PREFIX}${manifest.buildId}`,
  };
}

async function matchAsset(manifest, absoluteUrl) {
  const state = await readState();
  const names = [];
  if (state?.buildId === manifest.buildId && state?.fullReady && state?.fullCache) {
    names.push(state.fullCache);
  }
  names.push(cacheNames(manifest).shell);
  if (state?.buildId === manifest.buildId && state?.fullCache && !names.includes(state.fullCache)) {
    names.push(state.fullCache);
  }
  for (const name of [...new Set(names)]) {
    try {
      const cache = await caches.open(name);
      const response = await cache.match(absoluteUrl);
      if (response) return response;
    } catch {
      // Ignore unreadable caches and try the next candidate.
    }
  }
  return null;
}

function offlineResponse() {
  return new Response(JSON.stringify({ error: 'offline' }), {
    status: 504,
    statusText: 'Offline',
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

async function startPreparation(source, data) {
  if (activePreparation) {
    source?.postMessage({
      type: 'OFFLINE_ERROR',
      requestId: data.requestId,
      code: 'PREPARATION_IN_PROGRESS',
      message: safeMessage('PREPARATION_IN_PROGRESS'),
    });
    return;
  }
  const controller = new AbortController();
  activePreparation = controller;
  try {
    const manifest = await getManifest();
    const state = await readState();
    const names = cacheNames(manifest);
    await writeState({
      ...(state ?? {}),
      version: manifest.version,
      buildId: manifest.buildId,
      fullCache: names.full,
      fullReady: false,
      lastError: null,
      updatedAt: Date.now(),
    });
    const result = await prepareEntries({
      manifest,
      entries: manifest.assets,
      cacheName: names.full,
      baseUrl: self.location.href,
      signal: controller.signal,
      onProgress: (progress) =>
        source?.postMessage({ type: 'OFFLINE_PROGRESS', requestId: data.requestId, ...progress }),
    });
    await writeState({
      ...(state ?? {}),
      version: manifest.version,
      buildId: manifest.buildId,
      fullCache: names.full,
      fullReady: true,
      lastError: null,
      totalBytes: result.totalBytes,
      totalFiles: result.totalFiles,
      updatedAt: Date.now(),
    });
    await refreshCachedUrls();
    source?.postMessage({
      type: 'OFFLINE_READY',
      requestId: data.requestId,
      result: {
        totalFiles: result.totalFiles,
        totalBytes: result.totalBytes,
        completedFiles: result.completedFiles,
        completedBytes: result.completedBytes,
        skippedFiles: result.skippedFiles,
        skippedBytes: result.skippedBytes,
      },
    });
  } catch (error) {
    const code = error instanceof OfflineError ? error.code : 'OFFLINE_PREPARATION_FAILED';
    const current = await readState();
    await writeState({
      ...(current ?? {}),
      fullReady: false,
      lastError: code,
      updatedAt: Date.now(),
    });
    source?.postMessage({
      type: 'OFFLINE_ERROR',
      requestId: data.requestId,
      code,
      message: safeMessage(code),
    });
  } finally {
    if (activePreparation === controller) activePreparation = null;
  }
}

async function handleStatus(source, data) {
  try {
    const manifest = await getManifest();
    const state = await readState();
    const storage = await getStorageUsage();
    const offline = data?.offline === true || navigator.onLine === false;
    let fullReady = Boolean(
      state?.buildId === manifest.buildId && state?.fullReady && state?.fullCache
    );
    let incomplete = null;
    if (fullReady && offline) {
      const verification = await verifyEntries({
        manifest,
        entries: manifest.assets,
        cacheName: state.fullCache,
        baseUrl: self.location.href,
      });
      if (!verification.complete) {
        fullReady = false;
        incomplete = { missing: verification.missing, corrupt: verification.corrupt };
      }
    }
    source?.postMessage({
      type: 'OFFLINE_STATUS',
      requestId: data.requestId,
      supported: isOfflineStorageSupported(),
      manifest: {
        version: manifest.version,
        buildId: manifest.buildId,
        assetCount: manifest.assets.length,
        totalBytes: manifest.totalBytes,
        shellCount: manifest.shell.length,
      },
      state: state
        ? {
            version: state.version ?? null,
            buildId: state.buildId ?? null,
            fullReady: Boolean(fullReady),
            shellReady: Boolean(state.shellReady),
            lastError: state.lastError ?? null,
            totalBytes: state.totalBytes ?? null,
            totalFiles: state.totalFiles ?? null,
          }
        : null,
      fullReady,
      incomplete,
      storage,
      offline,
      activeOperation,
    });
  } catch (error) {
    const code = error instanceof OfflineError ? error.code : 'STATUS_FAILED';
    source?.postMessage({
      type: 'OFFLINE_ERROR',
      requestId: data.requestId,
      code,
      message: safeMessage(code),
    });
  }
}

async function handleClear(source, data) {
  if (activeOperation) {
    source?.postMessage({ type: 'CACHE_CLEAR_BLOCKED', requestId: data.requestId });
    return;
  }
  try {
    const result = await clearOfflineCaches();
    manifestCache = null;
    source?.postMessage({
      type: 'CACHE_CLEARED',
      requestId: data.requestId,
      deletedCacheCount: result.deleted,
    });
  } catch {
    source?.postMessage({
      type: 'OFFLINE_ERROR',
      requestId: data.requestId,
      code: 'CACHE_CLEAR_FAILED',
      message: 'The offline cache could not be cleared.',
    });
  }
}

self.addEventListener('install', (event) => {
  event.waitUntil(
    (async () => {
      const manifest = await getManifest();
      const names = cacheNames(manifest);
      await prepareEntries({
        manifest,
        entries: manifest.shell,
        cacheName: names.shell,
        baseUrl: self.location.href,
      });
      const state = await readState();
      const fullReady = state?.buildId === manifest.buildId && Boolean(state?.fullReady);
      await writeState({
        ...(state ?? {}),
        version: manifest.version,
        buildId: manifest.buildId,
        shellReady: true,
        shellCache: names.shell,
        fullReady,
        fullCache: fullReady ? state.fullCache : null,
        lastError: null,
        updatedAt: Date.now(),
      });
      await refreshCachedUrls();
    })()
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    (async () => {
      let manifest = null;
      try {
        manifest = await getManifest();
      } catch {
        manifest = null;
      }
      const state = manifest ? await readState() : null;
      if (manifest && state?.pendingApply) {
        const names = cacheNames(manifest);
        const keys = await caches.keys();
        await Promise.all(
          keys
            .filter(
              (key) =>
                key !== 'cipherex-meta' &&
                key !== names.shell &&
                key !== names.full &&
                (key.startsWith(SHELL_PREFIX) || key.startsWith(FULL_PREFIX))
            )
            .map((key) => caches.delete(key))
        );
        await self.clients.claim();
        await writeState({ ...(state ?? {}), pendingApply: false });
      }
      const clients = await self.clients.matchAll({ type: 'window' });
      await refreshCachedUrls();
      for (const client of clients) {
        client.postMessage({ type: 'SW_ACTIVATED', buildId: manifest?.buildId ?? null });
      }
    })()
  );
});

async function applyUpdate(source, data) {
  if (activeOperation) {
    source?.postMessage({ type: 'UPDATE_BLOCKED', requestId: data.requestId });
    return;
  }
  const current = await readState();
  await writeState({ ...(current ?? {}), pendingApply: true });
  self.skipWaiting();
}

self.addEventListener('message', (event) => {
  const data = event.data ?? {};
  const source = event.source;
  if (data.type === 'SET_ACTIVE') {
    activeOperation = Boolean(data.active);
    return;
  }
  if (data.type === 'GET_STATUS') {
    handleStatus(source, data).catch(() =>
      source?.postMessage({
        type: 'OFFLINE_ERROR',
        requestId: data.requestId,
        code: 'STATUS_FAILED',
        message: safeMessage('STATUS_FAILED'),
      })
    );
    return;
  }
  if (data.type === 'PREPARE_FULL_OFFLINE') {
    startPreparation(source, data).catch(() =>
      source?.postMessage({
        type: 'OFFLINE_ERROR',
        requestId: data.requestId,
        code: 'OFFLINE_PREPARATION_FAILED',
        message: safeMessage('OFFLINE_PREPARATION_FAILED'),
      })
    );
    return;
  }
  if (data.type === 'CANCEL_PREPARATION') {
    activePreparation?.abort();
    return;
  }
  if (data.type === 'APPLY_UPDATE') {
    applyUpdate(source, data).catch(() =>
      source?.postMessage({
        type: 'UPDATE_BLOCKED',
        requestId: data.requestId,
      })
    );
    return;
  }
  if (data.type === 'CLEAR_CACHE') {
    handleClear(source, data).catch(() =>
      source?.postMessage({
        type: 'OFFLINE_ERROR',
        requestId: data.requestId,
        code: 'CACHE_CLEAR_FAILED',
        message: 'The offline cache could not be cleared.',
      })
    );
  }
});

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return;
  }
  if (url.origin !== self.location.origin) return;
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return;
  if (request.headers.has('range')) return;
  if (request.destination === 'worker' || request.destination === 'sharedworker') {
    // WebKit routes worker-script fetches through the SW even when the page is not
    // controlled, and cannot fetch module-worker requests from the SW. Only
    // intercept worker scripts that are already cached (offline-ready); otherwise
    // let the browser fetch them natively.
    if (!cachedUrls.has(url.href)) return;
    event.respondWith(handleFetch(request, url));
    return;
  }
  event.respondWith(handleFetch(request, url));
});

async function handleFetch(request, url) {
  let manifest;
  try {
    manifest = await getManifest();
  } catch {
    return fetch(request);
  }

  const entry = findManifestEntry(manifest, url.href, self.location.href);
  if (entry) {
    const cached = await matchAsset(manifest, url.href);
    if (cached) return cached;
    try {
      const response = await fetch(request, { cache: 'no-store', credentials: 'same-origin' });
      if (!response.ok) return offlineResponse();
      if (response.redirected || response.type === 'opaqueredirect' || response.type === 'opaque') {
        return offlineResponse();
      }
      const contentType = response.headers.get('content-type') ?? '';
      if (!mimeMatchesForFetch(contentType, entry.mime)) return offlineResponse();
      const buffer = new Uint8Array(await response.arrayBuffer());
      if (buffer.byteLength !== entry.size) return offlineResponse();
      try {
        const hash = await crypto.subtle.digest('SHA-256', buffer);
        const digest = Array.from(new Uint8Array(hash))
          .map((byte) => byte.toString(16).padStart(2, '0'))
          .join('');
        if (digest !== entry.sha256) return offlineResponse();
      } catch {
        // Hash validation failed (e.g., Web Crypto unavailable in SW) — skip hash check
      }
      const state = await readState();
      const cacheName =
        state?.buildId === manifest.buildId && state?.fullReady && state?.fullCache
          ? state.fullCache
          : cacheNames(manifest).shell;
      const cache = await caches.open(cacheName);
      const headers = {
        'Content-Type': entry.mime,
        'Content-Length': String(entry.size),
        'Cache-Control': 'no-store',
      };
      await cache.put(url.href, new Response(buffer, { status: 200, headers }));
      return new Response(buffer, { status: 200, headers });
    } catch {
      return offlineResponse();
    }
  }

  if (request.mode === 'navigate') {
    const shellEntry = findShellEntry(
      manifest,
      new URL('index.html', self.location.href).href,
      self.location.href
    );
    if (shellEntry) {
      const cached = await matchAsset(manifest, new URL('index.html', self.location.href).href);
      if (cached) return cached;
    }
    try {
      return await fetch(request);
    } catch {
      return offlineResponse();
    }
  }

  return fetch(request);
}
