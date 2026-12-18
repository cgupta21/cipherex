import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';

const OLD_BUILD = 'aaaaaaaaaaaaaaaa';
const NEW_BUILD = 'ffffffffffffffff';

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

function buildManifest(buildId) {
  const asset = (url, mime, body) => ({
    url,
    size: body.byteLength,
    sha256: '0'.repeat(64),
    mime,
  });
  const assets = [
    asset('index.html', 'text/html; charset=utf-8', new TextEncoder().encode('<html></html>')),
    asset(
      'assets/app.js',
      'text/javascript; charset=utf-8',
      new TextEncoder().encode('console.log(1)')
    ),
  ];
  return {
    version: '0.10.0',
    buildId,
    shell: [assets[0], assets[1]],
    assets,
    totalBytes: assets.reduce((sum, entry) => sum + entry.size, 0),
  };
}

async function setupEnvironment({ manifest, state, cachesImpl }) {
  const listeners = new Map();
  const posted = [];
  const claim = vi.fn(async () => {});
  const self = {
    location: { href: 'https://app.test/' },
    skipWaiting: vi.fn(),
    clients: {
      claim,
      matchAll: async () => [{ postMessage: (message) => posted.push(message) }],
    },
    addEventListener: (type, handler) => {
      listeners.set(type, [...(listeners.get(type) ?? []), handler]);
    },
  };
  globalThis.self = self;
  globalThis.caches = cachesImpl;
  globalThis.fetch = async (input) => {
    const url = input instanceof URL ? input.href : typeof input === 'string' ? input : input.url;
    if (url.endsWith('/offline-manifest.json')) {
      return new Response(JSON.stringify(manifest), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    }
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

  return { listeners, posted, claim };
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

describe('service worker update handoff', () => {
  const store = createCacheStore();

  beforeEach(() => {
    store.caches.clear();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('deletes old versioned caches and claims only after a pending apply', async () => {
    const manifest = buildManifest(NEW_BUILD);
    const state = {
      version: '0.10.0',
      buildId: NEW_BUILD,
      fullReady: false,
      pendingApply: true,
    };
    await seedCaches(store, OLD_BUILD, { old: true, fresh: true });
    const { listeners, posted, claim } = await setupEnvironment({
      manifest,
      state,
      cachesImpl: store,
    });

    await loadSW();
    await dispatchActivate(listeners);

    expect(claim).toHaveBeenCalledTimes(1);
    expect(await store.caches.has(`cipherex-shell-${OLD_BUILD}`)).toBe(false);
    expect(await store.caches.has(`cipherex-full-${OLD_BUILD}`)).toBe(false);
    expect(await store.caches.has(`cipherex-shell-${NEW_BUILD}`)).toBe(true);
    const meta = await store.open('cipherex-meta');
    const saved = await meta.match('cipherex-meta/state');
    expect(JSON.parse(await saved.text()).pendingApply).toBe(false);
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
    expect(await store.caches.has(`cipherex-shell-${OLD_BUILD}`)).toBe(true);
    expect(await store.caches.has(`cipherex-full-${OLD_BUILD}`)).toBe(true);
  });
});
