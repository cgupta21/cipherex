import { describe, expect, it } from 'vitest';
import {
  assetFetchUrl,
  normalizeManifest,
  OfflineError,
  prepareEntries,
  verifyEntries,
  sha256Hex,
  mimeMatches,
  readState,
  writeState,
  clearOfflineCaches,
} from '../../public/offline-core.js';

function arrayOf(size, value = 0) {
  return new Uint8Array(size).fill(value);
}

function entry(url, size, sha, mime = 'text/javascript') {
  return { url, size, sha256: sha, mime };
}

async function manifest(entries, shellAssets = [entry('index.html', 4)]) {
  const hashEntry = async (e) => ({
    url: e.url,
    size: e.size,
    sha256: await sha256Hex(arrayOf(e.size)),
    mime: e.mime ?? 'text/javascript',
  });
  const assets = await Promise.all(entries.map(hashEntry));
  const shell = await Promise.all(shellAssets.map(hashEntry));
  return normalizeManifest({ version: '0.9.0', buildId: 'abcdef01', shell, assets });
}

function createFakeCache() {
  const store = new Map();
  return {
    async open() {
      return this;
    },
    async match(url) {
      const stored = store.get(String(url));
      if (!stored) return undefined;
      return new Response(stored.body, {
        status: 200,
        headers: { ...stored.headers, 'content-length': String(stored.body.byteLength) },
      });
    },
    async put(url, response) {
      const clone = response.clone();
      store.set(String(url), {
        body: new Uint8Array(await clone.arrayBuffer()),
        headers: Object.fromEntries(clone.headers.entries()),
      });
    },
    async delete(url) {
      return store.delete(String(url));
    },
    async keys() {
      return [...store.keys()];
    },
  };
}

function makeFetch(manifest) {
  const responses = new Map();
  for (const asset of manifest.assets) {
    responses.set(asset.url, new Uint8Array(asset.size));
  }
  return async (url) => {
    const path = String(url)
      .replace(/^https?:\/\/[^/]+/, '')
      .replace(/^\//, '');
    const key = path === '' ? 'index.html' : path;
    const bytes = responses.get(key);
    if (!bytes) {
      return new Response('not found', { status: 404 });
    }
    return new Response(bytes, {
      status: 200,
      headers: {
        'content-type':
          manifest.assets.find((a) => a.url === key)?.mime ?? 'application/octet-stream',
        'content-length': String(bytes.byteLength),
      },
    });
  };
}

describe('offline cache core manifest validation', () => {
  it('accepts a valid manifest', async () => {
    const m = await manifest([entry('index.html', 44), entry('assets/main.js', 100)]);
    expect(m.buildId).toBe('abcdef01');
    expect(m.assetCount ?? m.totalFiles).toBeGreaterThan(0);
  });

  it('rejects manifest without index.html shell asset', async () => {
    await expect(manifest([entry('assets/main.js', 100)], [])).rejects.toThrow(OfflineError);
  });

  it('rejects non-relative manifest URLs', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const bad = {
      ...m,
      assets: [
        ...m.assets,
        {
          url: 'http://example.com/x.js',
          size: 1,
          sha256: '0'.repeat(64),
          mime: 'text/javascript',
        },
      ],
    };
    expect(() => normalizeManifest(bad)).toThrow(OfflineError);
  });

  it('rejects traversal URLs', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const bad = {
      ...m,
      assets: [
        ...m.assets,
        { url: '../secret.js', size: 1, sha256: '0'.repeat(64), mime: 'text/javascript' },
      ],
    };
    expect(() => normalizeManifest(bad)).toThrow(OfflineError);
  });

  it('rejects duplicate manifest assets', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const dup = { ...m, assets: [...m.assets, { ...m.assets[0], size: 2 }] };
    expect(() => normalizeManifest(dup)).toThrow(OfflineError);
  });
});

describe('offline cache core preparation and verification', () => {
  it('downloads and verifies all assets in order', async () => {
    const m = await manifest([entry('index.html', 4), entry('assets/main.js', 10)]);
    const cache = createFakeCache();
    const progress = [];
    const result = await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl: makeFetch(m),
      cachesImpl: cache,
      onProgress: (p) => progress.push(p),
    });

    expect(result.totalFiles).toBe(2);
    expect(result.completedFiles).toBe(2);
    expect(result.completedBytes).toBe(m.totalBytes);
    expect(result.percent).toBeUndefined();
    expect(progress.at(-1).percent).toBe(100);
    expect(await cache.keys()).toHaveLength(m.assets.length);
  });

  it('fetches index.html from the scope root while caching the canonical shell URL', async () => {
    const m = await manifest([entry('index.html', 4), entry('assets/main.js', 10)]);
    const cache = createFakeCache();
    const requested = [];
    const baseFetch = makeFetch(m);
    const result = await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/sw.js',
      fetchImpl: async (url, init) => {
        requested.push(String(url));
        return baseFetch(url, init);
      },
      cachesImpl: cache,
    });

    expect(result.completedFiles).toBe(2);
    expect(requested).toContain('http://localhost/');
    expect(requested).not.toContain('http://localhost/index.html');
    expect(requested).toContain('http://localhost/assets/main.js');
    expect(await cache.match('http://localhost/index.html')).toBeTruthy();
    expect(assetFetchUrl('index.html', 'https://app.test/sub/sw.js')).toBe('https://app.test/sub/');
    expect(assetFetchUrl('assets/main.js', 'https://app.test/sub/sw.js')).toBe(
      'https://app.test/sub/assets/main.js'
    );
  });

  it('rejects a redirected root document response for index.html', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const cache = createFakeCache();
    const bytes = arrayOf(4);
    const redirected = new Response(bytes, {
      status: 200,
      headers: {
        'content-type': m.assets[0].mime,
        'content-length': String(bytes.byteLength),
      },
    });
    Object.defineProperty(redirected, 'redirected', { value: true });
    await expect(
      prepareEntries({
        manifest: m,
        entries: m.assets,
        cacheName: 'cipherex-full-build-abcdef01',
        baseUrl: 'http://localhost/',
        fetchImpl: async () => redirected,
        cachesImpl: cache,
      })
    ).rejects.toMatchObject({ code: 'INVALID_ASSET_RESPONSE' });
  });

  it('skips already verified assets on resume', async () => {
    const m = await manifest([entry('index.html', 4), entry('assets/main.js', 10)]);
    const cache = createFakeCache();
    const fetchImpl = makeFetch(m);
    const result1 = await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl,
      cachesImpl: cache,
    });
    expect(result1.completedFiles).toBe(m.assets.length);
    const calls = [];
    const countingFetch = async (url) => {
      calls.push(url);
      return fetchImpl(url);
    };
    const result2 = await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl: countingFetch,
      cachesImpl: cache,
    });
    expect(result2.completedBytes).toBe(m.totalBytes);
    expect(result2.completedFiles).toBe(m.assets.length);
    expect(calls).toHaveLength(0);
  });

  it('re-downloads a corrupt cached asset', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const cache = createFakeCache();
    await cache.put('http://localhost/index.html', new Response(arrayOf(99)));
    const result = await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl: makeFetch(m),
      cachesImpl: cache,
    });
    expect(result.completedFiles).toBe(1);
  });

  it('aborts preparation and throws PREPARATION_CANCELLED', async () => {
    const m = await manifest(
      [entry('index.html', 4), entry('assets/slow.js', 1000)],
      [entry('index.html', 4)]
    );
    const cache = createFakeCache();
    const controller = new AbortController();
    const slowFetch = async () => {
      await new Promise((resolve) =>
        controller.signal.addEventListener('abort', resolve, { once: true })
      );
      return new Response(arrayOf(1000));
    };
    const promise = prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl: slowFetch,
      cachesImpl: cache,
      signal: controller.signal,
    });
    controller.abort();
    await expect(promise).rejects.toMatchObject({ code: 'PREPARATION_CANCELLED' });
  });

  it('maps quota errors to QUOTA_EXCEEDED', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const cache = createFakeCache();
    const failing = async () => {
      const error = new Error('storage quota exceeded');
      error.name = 'QuotaExceededError';
      throw error;
    };
    await expect(
      prepareEntries({
        manifest: m,
        entries: m.assets,
        cacheName: 'cipherex-full-build-abcdef01',
        baseUrl: 'http://localhost/',
        fetchImpl: failing,
        cachesImpl: cache,
      })
    ).rejects.toMatchObject({ code: 'QUOTA_EXCEEDED' });
  });

  it('preserves allowlisted security headers on cached responses and drops others', async () => {
    const m = await manifest([entry('index.html', 4), entry('assets/main.js', 10)]);
    const cache = createFakeCache();
    const fetchImpl = async (url) => {
      const path = String(url)
        .replace(/^https?:\/\/[^/]+/, '')
        .replace(/^\//, '');
      const key = path === '' ? 'index.html' : path;
      const asset = m.assets.find((a) => a.url === key);
      const bytes = arrayOf(asset.size);
      return new Response(bytes, {
        status: 200,
        headers: {
          'content-type': asset.mime,
          'content-length': String(asset.size),
          'content-security-policy': "default-src 'self'",
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
          'x-frame-options': 'DENY',
          'permissions-policy': 'camera=()',
          'x-unlisted-header': 'must-not-be-cached',
        },
      });
    };
    await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl,
      cachesImpl: cache,
    });

    const cached = await cache.match('http://localhost/index.html');
    expect(cached.headers.get('content-security-policy')).toBe("default-src 'self'");
    expect(cached.headers.get('x-content-type-options')).toBe('nosniff');
    expect(cached.headers.get('referrer-policy')).toBe('no-referrer');
    expect(cached.headers.get('x-frame-options')).toBe('DENY');
    expect(cached.headers.get('permissions-policy')).toBe('camera=()');
    expect(cached.headers.get('x-unlisted-header')).toBeNull();
    expect(cached.headers.get('content-type')).toBe('text/javascript');
  });

  it('verifies complete cache as complete', async () => {
    const m = await manifest([entry('index.html', 4)], [entry('index.html', 4)]);
    const cache = createFakeCache();
    await prepareEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      fetchImpl: makeFetch(m),
      cachesImpl: cache,
    });
    const verified = await verifyEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      cachesImpl: cache,
    });
    expect(verified.complete).toBe(true);
    expect(verified.missing).toBe(0);
    expect(verified.corrupt).toBe(0);
  });

  it('detects missing and corrupt entries', async () => {
    const m = await manifest(
      [entry('index.html', 4), entry('assets/main.js', 10)],
      [entry('index.html', 4)]
    );
    const cache = createFakeCache();
    await cache.put(
      'http://localhost/index.html',
      new Response(arrayOf(4), { headers: { 'content-type': 'text/javascript' } })
    );
    const verified = await verifyEntries({
      manifest: m,
      entries: m.assets,
      cacheName: 'cipherex-full-build-abcdef01',
      baseUrl: 'http://localhost/',
      cachesImpl: cache,
    });
    expect(verified.complete).toBe(false);
    expect(verified.missing).toBe(1);
    expect(verified.corrupt).toBe(0);
  });
});

describe('offline cache core persistence helpers', () => {
  it('round-trips offline state', async () => {
    const cache = createFakeCache();
    const state = {
      version: '0.9.0',
      buildId: 'abc',
      fullReady: true,
      totalBytes: 123,
      totalFiles: 2,
    };
    await writeState(state, cache);
    const read = await readState(cache);
    expect(read.fullReady).toBe(true);
    expect(read.totalBytes).toBe(123);
  });

  it('clears only CIPHEREX caches', async () => {
    const cache = createFakeCache();
    await cache.put('cipherex-shell-build/asset', new Response(arrayOf(4)));
    await cache.put('cipherex-meta/state', new Response('{}'));
    await cache.put('unrelated-cache/data', new Response(arrayOf(4)));
    const cachesImpl = {
      ...cache,
      async keys() {
        return ['cipherex-shell-build', 'cipherex-meta', 'unrelated-cache'];
      },
      async delete(key) {
        if (key.startsWith('cipherex') || key === 'cipherex-meta') return true;
        return false;
      },
    };
    const result = await clearOfflineCaches({ cachesImpl });
    expect(result.deleted).toBe(2);
  });
});

describe('offline cache core utilities', () => {
  it('computes sha256', async () => {
    const hash = await sha256Hex(arrayOf(0));
    expect(hash).toBe('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  });

  it('matches mime types', () => {
    expect(mimeMatches('text/javascript; charset=utf-8', 'text/javascript')).toBe(true);
    expect(mimeMatches('application/javascript', 'text/javascript')).toBe(true);
    expect(mimeMatches('application/wasm', 'application/wasm')).toBe(true);
    expect(mimeMatches('text/html', 'application/wasm')).toBe(false);
    expect(mimeMatches('', 'application/vnd.iccprofile')).toBe(true);
    expect(mimeMatches('', 'application/x-font-type1')).toBe(true);
    expect(mimeMatches('', 'application/wasm')).toBe(true);
    expect(mimeMatches('', 'text/html')).toBe(false);
    expect(mimeMatches('', 'application/manifest+json')).toBe(false);
    expect(mimeMatches('application/json', 'application/manifest+json')).toBe(true);
    expect(mimeMatches('application/vnd.iccprofile', 'application/octet-stream')).toBe(false);
  });
});
