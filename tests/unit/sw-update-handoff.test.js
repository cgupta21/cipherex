import { createHash } from 'node:crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { selectWorkerForMessage } from '../../src/ui/offline-ui.js';

const OLD_BUILD = 'aaaaaaaaaaaaaaaa';
const NEW_BUILD = 'ffffffffffffffff';
const ANCIENT_BUILD = '0000000000000000';

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function createCacheStore() {
  const caches = new Map();
  const makeCache = (_name) => {
    const entries = new Map();
    return {
      async match(url) {
        const key = typeof url === 'string' ? url : url.url;
        const entry = entries.get(key);
        return entry ? entry.clone() : undefined;
      },
      async put(url, response) {
        const key = typeof url === 'string' ? url : url.url;
        entries.set(key, response.clone());
      },
      async keys() {
        return [...entries.keys()].map((key) => new Request(key));
      },
      async delete(url) {
        const key = typeof url === 'string' ? url : url.url;
        return entries.delete(key);
      },
    };
  };
  return {
    caches,
    open: async (name) => {
      if (!caches.has(name)) caches.set(name, makeCache(name));
      return caches.get(name);
    },
    keys: async () => [...caches.keys()],
    delete: async (name) => caches.delete(name),
  };
}

const APP_BODY = new TextEncoder().encode('console.log(1)');
const SHELL_HTML = new TextEncoder().encode('<html></html>');

function buildManifest(buildId) {
  const asset = (url, mime, body) => ({
    url,
    size: body.byteLength,
    sha256: sha256(body),
    mime,
  });
  const assets = [
    asset('index.html', 'text/html; charset=utf-8', SHELL_HTML),
    asset('assets/app.js', 'text/javascript; charset=utf-8', APP_BODY),
  ];
  return {
    version: '0.10.0',
    buildId,
    shell: [assets[0], assets[1]],
    assets,
    totalBytes: assets.reduce((sum, entry) => sum + entry.size, 0),
  };
}

async function setupEnvironment({
  manifest,
  state,
  cachesImpl,
  assetFetch,
  clientIds = ['tab-a', 'tab-b', 'tab-c'],
}) {
  const listeners = new Map();
  const posted = [];
  const claim = vi.fn(async () => {});
  const skipWaiting = vi.fn();
  const self = {
    location: { href: 'https://app.test/', origin: 'https://app.test' },
    skipWaiting,
    clients: {
      claim,
      matchAll: async () =>
        clientIds.map((id) => ({ id, postMessage: (message) => posted.push(message) })),
    },
    addEventListener: (type, handler) => {
      listeners.set(type, [...(listeners.get(type) ?? []), handler]);
    },
  };
  globalThis.self = self;
  globalThis.caches = cachesImpl;
  globalThis.fetch = async (input, init) => {
    const url = input instanceof URL ? input.href : typeof input === 'string' ? input : input.url;
    if (url.endsWith('/offline-manifest.json')) {
      return new Response(JSON.stringify(manifest), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
    if (assetFetch) return assetFetch(url, init);
    throw new Error(`unexpected fetch: ${url}`);
  };
  globalThis.navigator = { onLine: true };

  const meta = await cachesImpl.open('cipherex-meta');
  await meta.put(
    'cipherex-meta/state',
    new Response(JSON.stringify(state), {
      headers: { 'Content-Type': 'application/json' },
    })
  );

  return { listeners, posted, claim, skipWaiting };
}

async function loadSW() {
  vi.resetModules();
  return import('../../public/sw.js');
}

function dispatchActivate(listeners) {
  return new Promise((resolve, reject) => {
    const handler = listeners.get('activate')?.[0];
    if (!handler) return reject(new Error('activate listener missing'));
    handler({ waitUntil: (promise) => promise.then(resolve, reject) });
  });
}

function dispatchFetch(listeners, request) {
  return new Promise((resolve, reject) => {
    const handler = listeners.get('fetch')?.[0];
    if (!handler) return reject(new Error('fetch listener missing'));
    let responded = false;
    handler({
      request,
      respondWith: (promise) => {
        responded = true;
        Promise.resolve(promise).then(resolve, reject);
      },
    });
    if (!responded) resolve(null);
  });
}

function dispatchMessage(listeners, data, source) {
  const handler = listeners.get('message')?.[0];
  if (!handler) throw new Error('message listener missing');
  handler({ data, source, waitUntil: () => {} });
}

async function seedCaches(cachesImpl, buildId, { old = true, fresh = true } = {}) {
  if (old) {
    const shell = await cachesImpl.open(`cipherex-shell-${buildId}`);
    await shell.put('https://app.test/index.html', new Response('old'));
    const full = await cachesImpl.open(`cipherex-full-${buildId}`);
    await full.put('https://app.test/heavy.bin', new Response('old'));
  }
  if (fresh) {
    const shell = await cachesImpl.open(`cipherex-shell-${NEW_BUILD}`);
    await shell.put('https://app.test/index.html', new Response('new'));
  }
}

async function readSavedState(cachesImpl) {
  const meta = await cachesImpl.open('cipherex-meta');
  const saved = await meta.match('cipherex-meta/state');
  return JSON.parse(await saved.text());
}

describe('service worker update handoff', () => {
  const store = createCacheStore();

  beforeEach(() => {
    store.caches.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('retains previous-build caches across pending apply, prunes older caches, and claims', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: OLD_BUILD,
      shellReady: true,
      shellCache: `cipherex-shell-${OLD_BUILD}`,
      fullReady: true,
      fullCache: `cipherex-full-${OLD_BUILD}`,
      pendingApply: true,
    };
    await seedCaches(store, OLD_BUILD, { old: true, fresh: true });
    const ancient = await store.open(`cipherex-shell-${ANCIENT_BUILD}`);
    await ancient.put('https://app.test/index.html', new Response('ancient'));
    const { listeners, posted, claim } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
    });

    await loadSW();
    await dispatchActivate(listeners);

    expect(claim).toHaveBeenCalledTimes(1);
    expect(store.caches.has(`cipherex-shell-${OLD_BUILD}`)).toBe(true);
    expect(store.caches.has(`cipherex-full-${OLD_BUILD}`)).toBe(true);
    expect(store.caches.has(`cipherex-shell-${ANCIENT_BUILD}`)).toBe(false);
    expect(store.caches.has(`cipherex-shell-${NEW_BUILD}`)).toBe(true);
    const saved = await readSavedState(store);
    expect(saved.buildId).toBe(NEW_BUILD);
    expect(saved.pendingApply).toBe(false);
    expect(saved.retainedCaches).toEqual(
      expect.arrayContaining([`cipherex-shell-${OLD_BUILD}`, `cipherex-full-${OLD_BUILD}`])
    );
    expect(posted.at(-1)).toMatchObject({ type: 'SW_ACTIVATED', buildId: NEW_BUILD });
  });

  it('does not delete old caches or claim without a pending apply', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, OLD_BUILD, { old: true, fresh: true });
    const { listeners, claim } = await setupEnvironment({ manifest, state, cachesImpl: store });

    await loadSW();
    await dispatchActivate(listeners);

    expect(claim).not.toHaveBeenCalled();
    expect(store.caches.has(`cipherex-shell-${OLD_BUILD}`)).toBe(true);
    expect(store.caches.has(`cipherex-full-${OLD_BUILD}`)).toBe(true);
  });

  it('serves previous-build assets from retained caches after claiming open tabs', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: OLD_BUILD,
      shellReady: true,
      shellCache: `cipherex-shell-${OLD_BUILD}`,
      fullReady: true,
      fullCache: `cipherex-full-${OLD_BUILD}`,
      pendingApply: true,
    };
    await seedCaches(store, OLD_BUILD, { old: true, fresh: true });
    const oldFull = await store.open(`cipherex-full-${OLD_BUILD}`);
    await oldFull.put(
      'https://app.test/assets/old-chunk.js',
      new Response('old-chunk', { headers: { 'Content-Type': 'text/javascript' } })
    );
    const { listeners } = await setupEnvironment({ manifest, state, cachesImpl: store });

    await loadSW();
    await dispatchActivate(listeners);

    const response = await dispatchFetch(
      listeners,
      new Request('https://app.test/assets/old-chunk.js')
    );
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('old-chunk');
  });

  it('fails closed when SHA-256 verification throws in the service worker', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: true });
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      assetFetch: async () =>
        new Response(APP_BODY, {
          status: 200,
          headers: {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Content-Length': String(APP_BODY.byteLength),
          },
        }),
    });
    vi.stubGlobal('crypto', {
      subtle: {
        digest: vi.fn().mockRejectedValue(new Error('Web Crypto unavailable')),
      },
    });

    await loadSW();
    const response = await dispatchFetch(listeners, new Request('https://app.test/assets/app.js'));

    expect(response.status).toBe(504);
    expect(await response.json()).toEqual({ error: 'offline' });
  });

  it('rejects a fetched asset whose SHA-256 does not match the manifest', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: true });
    const tamperedBody = new TextEncoder().encode('console.log(2)');
    expect(tamperedBody.byteLength).toBe(APP_BODY.byteLength);
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      assetFetch: async () =>
        new Response(tamperedBody, {
          status: 200,
          headers: {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Content-Length': String(tamperedBody.byteLength),
          },
        }),
    });

    await loadSW();
    const response = await dispatchFetch(listeners, new Request('https://app.test/assets/app.js'));

    expect(response.status).toBe(504);
  });

  it('fetches the root document for index.html and caches the canonical shell URL', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: false });
    const requested = [];
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      assetFetch: async (url) => {
        requested.push(url);
        return new Response(SHELL_HTML, {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(SHELL_HTML.byteLength),
          },
        });
      },
    });

    await loadSW();
    const response = await dispatchFetch(listeners, new Request('https://app.test/index.html'));

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('<html></html>');
    expect(requested).toEqual(['https://app.test/']);
    const shell = await store.open(`cipherex-shell-${NEW_BUILD}`);
    expect(await shell.match('https://app.test/index.html')).toBeTruthy();
  });

  it('rejects a redirected root document response in the service worker', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: false });
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      assetFetch: async () => {
        const response = new Response(SHELL_HTML, {
          status: 200,
          headers: {
            'Content-Type': 'text/html; charset=utf-8',
            'Content-Length': String(SHELL_HTML.byteLength),
          },
        });
        Object.defineProperty(response, 'redirected', { value: true });
        return response;
      },
    });

    await loadSW();
    const response = await dispatchFetch(listeners, new Request('https://app.test/index.html'));

    expect(response.status).toBe(504);
  });

  it('preserves allowlisted security headers on fetched and cached SW responses', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: true });
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      assetFetch: async () =>
        new Response(APP_BODY, {
          status: 200,
          headers: {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Content-Length': String(APP_BODY.byteLength),
            'Content-Security-Policy': "default-src 'self'",
            'X-Content-Type-Options': 'nosniff',
            'Referrer-Policy': 'no-referrer',
            'X-Frame-Options': 'DENY',
            'Permissions-Policy': 'camera=()',
            'X-Unlisted-Header': 'must-not-be-preserved',
          },
        }),
    });

    await loadSW();
    const first = await dispatchFetch(listeners, new Request('https://app.test/assets/app.js'));
    expect(first.status).toBe(200);
    expect(first.headers.get('content-security-policy')).toBe("default-src 'self'");
    expect(first.headers.get('x-content-type-options')).toBe('nosniff');
    expect(first.headers.get('referrer-policy')).toBe('no-referrer');
    expect(first.headers.get('x-frame-options')).toBe('DENY');
    expect(first.headers.get('permissions-policy')).toBe('camera=()');
    expect(first.headers.get('x-unlisted-header')).toBeNull();

    const cached = await dispatchFetch(listeners, new Request('https://app.test/assets/app.js'));
    expect(cached.status).toBe(200);
    expect(cached.headers.get('content-security-policy')).toBe("default-src 'self'");
    expect(cached.headers.get('x-content-type-options')).toBe('nosniff');
    expect(cached.headers.get('x-unlisted-header')).toBeNull();
  });

  it('rejects a corrupt current-build cache hit when the network is unavailable', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = { buildId: NEW_BUILD, fullReady: false };
    const { listeners } = await setupEnvironment({ manifest, state, cachesImpl: store });
    const cache = await store.open(`cipherex-shell-${NEW_BUILD}`);
    const url = 'https://app.test/assets/app.js';
    await cache.put(
      url,
      new Response('console.log(2)', {
        headers: { 'Content-Type': 'text/javascript; charset=utf-8' },
      })
    );
    await loadSW();
    const response = await dispatchFetch(listeners, new Request(url));
    expect(response.status).toBe(504);
    expect(await cache.match(url)).toBeUndefined();
  });

  it('keeps per-client active-operation state so another tab cannot clear it', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: true });
    const { listeners, skipWaiting } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
    });

    await loadSW();
    dispatchMessage(listeners, { type: 'SET_ACTIVE', active: true }, { id: 'tab-a' });
    dispatchMessage(listeners, { type: 'SET_ACTIVE', active: false }, { id: 'tab-b' });
    const messages = [];
    dispatchMessage(
      listeners,
      { type: 'APPLY_UPDATE', requestId: 'req-1' },
      { id: 'tab-c', postMessage: (message) => messages.push(message) }
    );

    await vi.waitFor(() => {
      expect(messages).toContainEqual({ type: 'UPDATE_BLOCKED', requestId: 'req-1' });
    });
    expect(skipWaiting).not.toHaveBeenCalled();
  });

  it('accepts APPLY_UPDATE only when no client has an active operation', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: false,
    };
    await seedCaches(store, NEW_BUILD, { old: false, fresh: true });
    const { listeners, skipWaiting } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
    });

    await loadSW();
    const messages = [];
    dispatchMessage(
      listeners,
      { type: 'APPLY_UPDATE', requestId: 'req-2' },
      { id: 'tab-c', postMessage: (message) => messages.push(message) }
    );

    await vi.waitFor(() => {
      expect(messages).toContainEqual({ type: 'UPDATE_ACCEPTED', requestId: 'req-2' });
    });
    expect(skipWaiting).toHaveBeenCalledTimes(1);
    expect((await readSavedState(store)).pendingApply).toBe(true);
  });

  it('retains the active client gate after the worker global state is restarted', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = { buildId: NEW_BUILD, fullReady: false };
    const env = await setupEnvironment({ manifest, state, cachesImpl: store });
    await loadSW();
    dispatchMessage(env.listeners, { type: 'SET_ACTIVE', active: true }, { id: 'tab-a' });
    await vi.waitFor(async () => {
      const cache = await store.open('cipherex-active');
      expect(await cache.match('https://app.test/cipherex-active/tab-a')).toBeDefined();
    });

    const restarted = await setupEnvironment({ manifest, state, cachesImpl: store });
    await loadSW();
    const messages = [];
    dispatchMessage(
      restarted.listeners,
      { type: 'CLEAR_CACHE', requestId: 'restart' },
      {
        id: 'tab-b',
        postMessage: (message) => messages.push(message),
      }
    );
    await vi.waitFor(() => {
      expect(messages).toContainEqual({ type: 'CACHE_CLEAR_BLOCKED', requestId: 'restart' });
    });
  });

  it('prunes markers for closed clients while preserving a live client marker', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = { buildId: NEW_BUILD, fullReady: false };
    const { listeners } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
      clientIds: ['tab-b'],
    });
    const cache = await store.open('cipherex-active');
    await cache.put('https://app.test/cipherex-active/tab-a', new Response('active'));
    await cache.put('https://app.test/cipherex-active/tab-b', new Response('active'));
    await loadSW();
    const messages = [];
    dispatchMessage(
      listeners,
      { type: 'APPLY_UPDATE', requestId: 'prune' },
      { id: 'tab-b', postMessage: (message) => messages.push(message) }
    );
    await vi.waitFor(() =>
      expect(messages).toContainEqual({ type: 'UPDATE_BLOCKED', requestId: 'prune' })
    );
    expect(await cache.match('https://app.test/cipherex-active/tab-a')).toBeUndefined();
    expect(await (await cache.match('https://app.test/cipherex-active/tab-b')).text()).toBe(
      'active'
    );
    dispatchMessage(listeners, { type: 'SET_ACTIVE', active: false }, { id: 'tab-b' });
    dispatchMessage(
      listeners,
      { type: 'APPLY_UPDATE', requestId: 'idle' },
      { id: 'tab-b', postMessage: (message) => messages.push(message) }
    );
    await vi.waitFor(() =>
      expect(messages).toContainEqual({ type: 'UPDATE_ACCEPTED', requestId: 'idle' })
    );
  });
});

describe('offline update message routing', () => {
  it('routes APPLY_UPDATE to the waiting worker and status messages to the active worker', () => {
    const active = { id: 'active' };
    const waiting = { id: 'waiting' };
    const installing = { id: 'installing' };
    const controller = { id: 'controller' };
    const registration = { active, waiting, installing };

    expect(selectWorkerForMessage(registration, controller, 'APPLY_UPDATE')).toBe(waiting);
    expect(selectWorkerForMessage(registration, controller, 'GET_STATUS')).toBe(active);
    expect(selectWorkerForMessage({ active }, controller, 'APPLY_UPDATE')).toBe(active);
    expect(selectWorkerForMessage({}, controller, 'APPLY_UPDATE')).toBe(controller);
  });
});
