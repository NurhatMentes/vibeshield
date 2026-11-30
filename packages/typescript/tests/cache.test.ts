import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { VibeShieldCache, globalCache } from '../src/core/cache/cache.js';
import {
  buildCacheKey,
  cacheRejection,
  credentialDigest,
  requestCacheKey,
  varyHeaderNames,
  varySignature,
} from '../src/core/cache/cache-policy.js';

const vectors = JSON.parse(readFileSync(new URL('../../../test-vectors/cache-key.json', import.meta.url), 'utf8'));

const lookup = (headers: Record<string, string>) => (name: string) =>
  Object.prototype.hasOwnProperty.call(headers, name) ? headers[name] : null;

/** `count` parçalık, her çekişi sayan bir akış. */
function countingStream(count: number, chunkBytes: number) {
  const state = { pulls: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        state.pulls++;
        if (state.pulls > count) controller.close();
        else controller.enqueue(new Uint8Array(chunkBytes).fill(97));
      },
      cancel() {
        state.cancelled = true;
      },
    },
    { highWaterMark: 0 }
  );
  return { state, stream };
}

describe('cache policy: shared vectors (test-vectors/cache-key.json)', () => {
  it.each(vectors.keys as any[])('key: $name', (item) => {
    expect(buildCacheKey(item.method, item.host, item.path, item.query)).toBe(item.expected);
  });

  it.each(vectors.credentialDigests as any[])('credential digest %#', (item) => {
    expect(credentialDigest(item.authorization, item.cookie)).toBe(item.expected);
  });

  it.each(vectors.requestKeys as any[])('request key: $name', (item) => {
    const key = requestCacheKey({ baseKey: () => item.baseKey, headers: lookup(item.headers), varyByCredentials: item.varyByCredentials });
    expect(key).toBe(item.expected);
  });

  it.each(vectors.vary as any[])('vary %#', (item) => {
    const names = varyHeaderNames(item.vary);
    expect(names).toEqual(item.expectedNames);
    if (names !== null) expect(varySignature(names, lookup(item.headers))).toBe(item.expectedSignature);
  });

  it.each(vectors.rejections as any[])('rejection: $name', (item) => {
    expect(cacheRejection(item.status, lookup(item.headers), item.maxEntryBytes)).toBe(item.expected);
  });
});

describe('cache policy', () => {
  it('distinct queries, hosts and parameter orders never share a key (C-02, P-24, G-11)', () => {
    const key = (host: string, query: string) => buildCacheKey('GET', host, '/api/data', query);
    expect(key('a.example', 'a=1%26b%3D2')).not.toBe(key('a.example', 'a=1&b=2'));
    expect(key('a.example', 'x=1&x=2')).not.toBe(key('a.example', 'x=2&x=1'));
    expect(key('tenant-a.example', '')).not.toBe(key('tenant-b.example', ''));
    expect(key('a.example', 'b=2&a=1')).toBe(key('a.example', 'a=1&b=2'));
  });

  it('a credential digest never contains the credential', () => {
    const digest = credentialDigest('Bearer super-secret-token', 'session=super-secret-cookie');
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    const key = requestCacheKey({
      baseKey: () => 'GET:h:/me',
      headers: lookup({ authorization: 'Bearer super-secret-token', cookie: 'session=super-secret-cookie' }),
      varyByCredentials: true,
    });
    expect(key).toBe(`GET:h:/me#${digest}`);
    expect(key).not.toContain('super-secret');
  });

  it('a key generator that throws makes the request uncached, and is not called for credentialed requests', () => {
    const throwing = () => {
      throw new Error('boom');
    };
    expect(requestCacheKey({ baseKey: throwing, headers: lookup({}), varyByCredentials: false })).toBeNull();
    const baseKey = vi.fn(() => 'k');
    expect(requestCacheKey({ baseKey, headers: lookup({ cookie: 'a=b' }), varyByCredentials: false })).toBeNull();
    expect(baseKey).not.toHaveBeenCalled();
  });

  it('an unencodable query (lone surrogate) throws instead of producing a lossy key', () => {
    expect(() => buildCacheKey('GET', 'h', '/\ud800', '')).toThrow();
  });

  it('header parsing is linear-time on hostile input', () => {
    const hostile = [
      `${' '.repeat(500_000)}x${' '.repeat(500_000)}`,
      ','.repeat(1_000_000),
      `${'a ,'.repeat(300_000)}`,
      `${'='.repeat(1_000_000)}`,
      '0'.repeat(1_000_000),
    ];
    const started = performance.now();
    for (const value of hostile) {
      cacheRejection(200, lookup({ 'cache-control': value, vary: value, 'content-type': value, 'content-length': value }), 100);
      varyHeaderNames(value);
    }
    buildCacheKey('GET', 'h', '/'.repeat(200_000), '&='.repeat(200_000));
    expect(performance.now() - started).toBeLessThan(3000);
  });
});

describe('In-Memory Cache Module', () => {
  let cache: VibeShieldCache;

  beforeEach(() => {
    // Limit cache to 3 elements and default TTL of 1 second for testing
    cache = new VibeShieldCache(3, 1);
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('should store and retrieve cached response', async () => {
    const res = new Response('hello world', {
      status: 200,
      headers: { 'Content-Type': 'text/plain', 'X-Custom': 'test' },
    });

    expect(await cache.set('key-1', res)).toBe(true);

    const hit = cache.get('key-1');
    expect(hit).not.toBeNull();
    expect(await hit!.text()).toBe('hello world');
    expect(hit!.status).toBe(200);
    expect(hit!.headers.get('Content-Type')).toBe('text/plain');
    expect(hit!.headers.get('X-Custom')).toBe('test');
    // Özgün yanıt tüketilmedi.
    expect(await res.text()).toBe('hello world');
  });

  it('should expire entries after TTL', async () => {
    const res = new Response('data');
    await cache.set('key-1', res, 1); // 1s TTL

    // Immediately available
    expect(cache.get('key-1')).not.toBeNull();

    // Fast-forward time by 1.1 seconds
    vi.advanceTimersByTime(1100);

    expect(cache.get('key-1')).toBeNull();
    expect(cache.size()).toBe(0);
  });

  it('should evict Least Recently Used (LRU) item when exceeding capacity', async () => {
    // Limit is 3
    const res1 = new Response('val1');
    const res2 = new Response('val2');
    const res3 = new Response('val3');
    const res4 = new Response('val4');

    await cache.set('key-1', res1);
    await cache.set('key-2', res2);
    await cache.set('key-3', res3);

    expect(cache.size()).toBe(3);

    // Access key-1 to make it recently used
    cache.get('key-1');

    // Add key-4, which should trigger eviction of key-2 (since key-1 was refreshed, and key-2 is now the oldest)
    await cache.set('key-4', res4);

    expect(cache.size()).toBe(3);
    expect(cache.get('key-2')).toBeNull(); // Evicted!
    expect(cache.get('key-1')).not.toBeNull(); // Preserved!
    expect(cache.get('key-3')).not.toBeNull(); // Preserved!
    expect(cache.get('key-4')).not.toBeNull(); // Preserved!
  });

  it('should reconstruct independent response objects', async () => {
    const res = new Response('data');
    await cache.set('key-1', res);

    const hit1 = cache.get('key-1')!;
    const hit2 = cache.get('key-1')!;

    // Can read body of multiple hits (standard response body cannot be read twice)
    expect(await hit1.text()).toBe('data');
    expect(await hit2.text()).toBe('data');
    expect(hit1).not.toBe(hit2); // different instances
  });

  it('a consumer that mutates the bytes of a hit does not change the stored entry', async () => {
    await cache.set('key-1', new Response('data'));
    new Uint8Array(await cache.get('key-1')!.arrayBuffer()).fill(0);
    expect(await cache.get('key-1')!.text()).toBe('data');
  });

  // Önceki "TTL 60 saniyeyi aşarsa uyar ve 60'a indir" beklentisinin yerine: sabit tavanlar kaldırıldı,
  // verilen (doğrulanmış) süre aynen uygulanır.
  it('honours a TTL above 60 seconds without clamping or warning (G-11)', async () => {
    const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
    await cache.set('key-1', new Response('data'), 70);

    vi.advanceTimersByTime(69_000);
    expect(cache.get('key-1')).not.toBeNull();
    vi.advanceTimersByTime(2_000);
    expect(cache.get('key-1')).toBeNull();
    expect(consoleWarnSpy).not.toHaveBeenCalled();
    consoleWarnSpy.mockRestore();
  });

  it('honours a limit above 500 entries (G-11)', async () => {
    const large = new VibeShieldCache(600);
    for (let index = 0; index < 600; index++) await large.set(`key-${index}`, new Response('x'));
    expect(large.size()).toBe(600);
  });

  it.each([0, -1, NaN, Infinity, 1.5, '5', null])('rejects limit %s at construction', (limit) => {
    expect(() => new VibeShieldCache(limit as any)).toThrow(TypeError);
  });

  it.each([0, -1, NaN, Infinity, '60', null])('rejects default TTL %s at construction', (ttl) => {
    expect(() => new VibeShieldCache(10, ttl as any)).toThrow(TypeError);
  });

  it.each([NaN, -5, 0, Infinity, '10'])('rejects TTL %s on set instead of storing an entry that never expires (C-06)', async (ttl) => {
    await expect(cache.set('k', new Response('data'), ttl as any)).rejects.toThrow(TypeError);
    expect(cache.size()).toBe(0);
    expect(cache.get('k')).toBeNull();
  });

  it('keeps the entry limit under concurrent writes (C-03)', async () => {
    const bounded = new VibeShieldCache(500, 60);
    const writes = Array.from({ length: 5000 }, (_, index) => bounded.set(`key-${index}`, new Response(`value-${index}`)));
    await Promise.all(writes);
    expect(bounded.size()).toBeLessThanOrEqual(500);
    await bounded.set('one-more', new Response('x'));
    expect(bounded.size()).toBeLessThanOrEqual(500);
    expect(bounded.get('one-more')).not.toBeNull();
  });

  it.each([
    ['a 201 response', new Response('x', { status: 201 })],
    ['a 404 response', new Response('x', { status: 404 })],
    ['Set-Cookie', new Response('x', { headers: { 'Set-Cookie': 'session=secret' } })],
    ['Cache-Control: no-store', new Response('x', { headers: { 'Cache-Control': 'no-store' } })],
    ['Cache-Control: private', new Response('x', { headers: { 'Cache-Control': 'private, max-age=60' } })],
    ['Cache-Control: no-cache', new Response('x', { headers: { 'Cache-Control': 'no-cache' } })],
    ['Vary: *', new Response('x', { headers: { Vary: '*' } })],
    ['an event stream', new Response('data: 1\n\n', { headers: { 'Content-Type': 'text/event-stream' } })],
  ])('never stores %s (C-01)', async (_name, response) => {
    expect(await cache.set('k', response)).toBe(false);
    expect(cache.get('k')).toBeNull();
    expect(cache.size()).toBe(0);
  });

  it('honours Vary: an entry is served only to requests with the same header values (C-01)', async () => {
    const response = new Response('{"json":true}', { headers: { Vary: 'Accept', 'Content-Type': 'application/json' } });
    await cache.set('k', response, undefined, { requestHeaders: lookup({ accept: 'application/json' }) });

    expect(cache.get('k', lookup({ accept: 'text/csv' }))).toBeNull();
    expect(cache.get('k', lookup({}))).toBeNull();
    expect(cache.get('k')).toBeNull();
    expect(await cache.get('k', lookup({ accept: 'application/json' }))!.text()).toBe('{"json":true}');
  });

  it('does not keep the raw values of Vary headers in memory', async () => {
    const response = new Response('x', { headers: { Vary: 'Cookie' } });
    await cache.set('k', response, undefined, { requestHeaders: lookup({ cookie: 'session=raw-secret-value' }) });
    expect(cache.get('k', lookup({ cookie: 'session=raw-secret-value' }))).not.toBeNull();
    const seen = new WeakSet<object>();
    const dump = JSON.stringify(cache, (_key, value) => {
      if (value instanceof Map) return Array.from(value.entries());
      if (value instanceof Set) return Array.from(value.values());
      if (typeof value === 'object' && value !== null) {
        if (seen.has(value)) return undefined;
        seen.add(value);
      }
      return value;
    });
    expect(dump).toContain('"vary"');
    expect(dump).not.toContain('raw-secret-value');
  });

  it('set() stops reading at maxEntryBytes and stores nothing (C-04)', async () => {
    const { state, stream } = countingStream(2000, 64 * 1024);
    const stored = await cache.set('k', new Response(stream), undefined, { maxEntryBytes: 128 * 1024 });
    expect(stored).toBe(false);
    expect(cache.size()).toBe(0);
    expect(state.pulls).toBeLessThanOrEqual(5);
  });

  it('nothing is implicitly stored in globalCache', () => {
    expect(globalCache).toBeInstanceOf(VibeShieldCache);
    expect(globalCache.size()).toBe(0);
  });
});

describe('VibeShieldCache.capture (client-paced caching)', () => {
  it('reads nothing ahead of the client and stores the body once it was read to the end', async () => {
    const cache = new VibeShieldCache();
    const { state, stream } = countingStream(3, 4);
    const outgoing = cache.capture('k', new Response(stream, { headers: { 'X-A': '1' } }));

    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(state.pulls).toBe(0);
    expect(cache.get('k')).toBeNull();

    expect(await outgoing.text()).toBe('a'.repeat(12));
    expect(outgoing.headers.get('x-a')).toBe('1');
    const hit = cache.get('k')!;
    expect(await hit.text()).toBe('a'.repeat(12));
    expect(hit.headers.get('x-a')).toBe('1');
  });

  it('a body larger than maxEntryBytes reaches the client completely and is not stored', async () => {
    const cache = new VibeShieldCache();
    const { stream } = countingStream(10, 100);
    const outgoing = cache.capture('k', new Response(stream), { maxEntryBytes: 250 });
    expect((await outgoing.arrayBuffer()).byteLength).toBe(1000);
    expect(cache.size()).toBe(0);
  });

  it('a response the client cancels is not stored, and the source is cancelled', async () => {
    const cache = new VibeShieldCache();
    const { state, stream } = countingStream(100, 10);
    const outgoing = cache.capture('k', new Response(stream));
    const reader = outgoing.body!.getReader();
    await reader.read();
    await reader.cancel();
    expect(state.cancelled).toBe(true);
    expect(state.pulls).toBeLessThanOrEqual(2);
    expect(cache.size()).toBe(0);
  });

  it('a body that fails midway is not stored and the error reaches the client', async () => {
    const cache = new VibeShieldCache();
    let pulls = 0;
    const failing = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (++pulls === 1) controller.enqueue(new TextEncoder().encode('part-1,'));
        else controller.error(new Error('upstream failed'));
      },
    });
    const outgoing = cache.capture('k', new Response(failing));
    await expect(outgoing.text()).rejects.toThrow('upstream failed');
    expect(cache.size()).toBe(0);
  });

  it('returns a response that cannot be cached as the same object', () => {
    const cache = new VibeShieldCache();
    const withCookie = new Response('x', { headers: { 'Set-Cookie': 'a=b' } });
    const tooLarge = new Response('x'.repeat(10), { headers: { 'Content-Length': '10' } });
    expect(cache.capture('k', withCookie)).toBe(withCookie);
    expect(cache.capture('k', tooLarge, { maxEntryBytes: 5 })).toBe(tooLarge);
    expect(cache.size()).toBe(0);
  });

  it('stores a bodiless 200 response', async () => {
    const cache = new VibeShieldCache();
    const empty = new Response(null, { headers: { 'X-Empty': '1' } });
    expect(cache.capture('k', empty)).toBe(empty);
    expect(await cache.get('k')!.text()).toBe('');
  });

  it('at most `limit` bodies are captured at once; abandoned captures free their slot', async () => {
    const cache = new VibeShieldCache(2, 60);
    const first = cache.capture('a', new Response('a'));
    const second = cache.capture('b', new Response('b'));
    const third = new Response('c');
    expect(cache.capture('c', third)).toBe(third); // yer yok: yanıt dokunulmadan geçer

    await first.body!.cancel();
    const fourth = cache.capture('d', new Response('d'));
    expect(await fourth.text()).toBe('d');
    expect(await second.text()).toBe('b');
    expect(cache.size()).toBe(2);
    expect(cache.get('a')).toBeNull();
  });

  it('a capture that is never read gives its slot back after the TTL', () => {
    vi.useFakeTimers();
    try {
      const cache = new VibeShieldCache(1, 5);
      cache.capture('a', new Response('a'));
      const blocked = new Response('b');
      expect(cache.capture('b', blocked)).toBe(blocked);
      vi.advanceTimersByTime(5100);
      expect(cache.capture('c', new Response('c'))).not.toBeNull();
      const again = new Response('d');
      expect(cache.capture('d', again)).toBe(again);
    } finally {
      vi.useRealTimers();
    }
  });
});
