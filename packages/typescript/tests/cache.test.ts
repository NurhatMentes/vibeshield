import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { RESERVATION_TIMEOUT_MS, VibeShieldCache, globalCache } from '../src/core/cache/cache.js';
import {
  buildCacheKey,
  cacheRejection,
  credentialDigest,
  DEFAULT_CREDENTIAL_HEADERS,
  MAX_CACHE_TTL_SECONDS,
  normalizeCredentialHeaders,
  parseHttpDate,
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
    expect(credentialDigest(item.names, lookup(item.headers))).toBe(item.expected);
  });

  it.each(vectors.credentialHeaders as any[])('credential header list %#', (item) => {
    if (item.expected === null) {
      expect(() => normalizeCredentialHeaders(item.value, 'credentialHeaders')).toThrow(TypeError);
    } else {
      expect(normalizeCredentialHeaders(item.value, 'credentialHeaders')).toEqual(item.expected);
    }
  });

  it.each(vectors.httpDates as any[])('HTTP date %#', (item) => {
    expect(parseHttpDate(item.value)).toBe(item.expected);
  });

  it.each(vectors.requestKeys as any[])('request key: $name', (item) => {
    const key = requestCacheKey({
      baseKey: () => item.baseKey,
      headers: lookup(item.headers),
      varyByCredentials: item.varyByCredentials,
      credentialHeaders: item.credentialHeaders,
    });
    expect(key).toBe(item.expected);
  });

  it.each(vectors.vary as any[])('vary %#', (item) => {
    const names = varyHeaderNames(item.vary);
    expect(names).toEqual(item.expectedNames);
    if (names !== null) expect(varySignature(names, lookup(item.headers))).toBe(item.expectedSignature);
  });

  it.each(vectors.rejections as any[])('rejection: $name', (item) => {
    expect(cacheRejection(item.status, lookup(item.headers), item.maxEntryBytes, vectors.now)).toBe(item.expected);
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
    const headers = lookup({ authorization: 'Bearer super-secret-token', cookie: 'session=super-secret-cookie', 'x-api-key': 'super-secret-key' });
    const names = [...DEFAULT_CREDENTIAL_HEADERS].sort();
    const digest = credentialDigest(names, headers);
    expect(digest).toMatch(/^[0-9a-f]{64}$/);
    const key = requestCacheKey({ baseKey: () => 'GET:h:/me', headers, varyByCredentials: true, credentialHeaders: names });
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

  it('credentials in any listed header separate callers, with unambiguous framing (M2)', () => {
    const key = (headers: Record<string, string>) =>
      requestCacheKey({ baseKey: () => 'k', headers: lookup(headers), varyByCredentials: true });
    const keys = [
      key({}),
      key({ 'x-api-key': 'alice' }),
      key({ 'x-api-key': 'bob' }),
      key({ 'x-auth-token': 'alice' }),
      key({ authorization: 'alice' }),
      key({ authorization: 'a', cookie: 'b' }),
      key({ authorization: 'a&cookie=b' }),
      key({ authorization: 'a', 'x-api-key': 'b' }),
    ];
    expect(new Set(keys).size).toBe(keys.length);
    expect(requestCacheKey({ baseKey: () => 'k', headers: lookup({ 'x-api-key': 'alice' }), varyByCredentials: false })).toBeNull();
  });

  it('an Expires date is compared with the wall clock by default (L9)', () => {
    const at = (date: Date) => lookup({ expires: date.toUTCString() });
    expect(cacheRejection(200, at(new Date(Date.now() - 60_000)), 100)).toBe('expires');
    expect(cacheRejection(200, at(new Date(Date.now() + 60_000)), 100)).toBeNull();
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
    // Önbellek tekdüze saati (`performance.now`) kullanır.
    vi.useFakeTimers({ toFake: ['performance', 'Date'] });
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

  it.each([0, -1, NaN, Infinity, '60', null, 1e306, Number.MAX_VALUE, MAX_CACHE_TTL_SECONDS + 1])('rejects default TTL %s at construction', (ttl) => {
    expect(() => new VibeShieldCache(10, ttl as any)).toThrow(TypeError);
  });

  it.each([NaN, -5, 0, Infinity, '10', 1e306, MAX_CACHE_TTL_SECONDS + 1])('rejects TTL %s on set instead of storing an entry that never expires (C-06)', async (ttl) => {
    await expect(cache.set('k', new Response('data'), ttl as any)).rejects.toThrow(TypeError);
    expect(cache.size()).toBe(0);
    expect(cache.get('k')).toBeNull();
  });

  it('accepts a TTL of exactly one year and keeps a finite deadline (L11)', async () => {
    const year = new VibeShieldCache(1, MAX_CACHE_TTL_SECONDS);
    await year.set('k', new Response('x'));
    vi.advanceTimersByTime((MAX_CACHE_TTL_SECONDS - 1) * 1000);
    expect(year.get('k')).not.toBeNull();
    vi.advanceTimersByTime(2000);
    expect(year.get('k')).toBeNull();
  });

  it('entries follow a monotonic clock, not the wall clock (L10)', async () => {
    await cache.set('k', new Response('x'), 10);
    vi.setSystemTime(Date.now() + 3_600_000); // sistem saati bir saat ileri alındı
    expect(cache.get('k')).not.toBeNull();
    vi.setSystemTime(Date.now() - 7_200_000); // ve geri
    expect(cache.get('k')).not.toBeNull();
    vi.advanceTimersByTime(10_100);
    expect(cache.get('k')).toBeNull();
  });

  it('a Set-Cookie added to the response while set() reads the body prevents storing (L7)', async () => {
    const response = new Response('x');
    const stored = cache.set('k', response);
    response.headers.append('Set-Cookie', 'session=late');
    expect(await stored).toBe(false);
    expect(cache.size()).toBe(0);
  });

  it.each([
    ['max-age=0', { 'Cache-Control': 'max-age=0' }],
    ['s-maxage=0', { 'Cache-Control': 's-maxage=0' }],
    ['must-revalidate', { 'Cache-Control': 'max-age=60, must-revalidate' }],
    ['Pragma: no-cache', { Pragma: 'no-cache' }],
    ['a past Expires', { Expires: 'Sun, 06 Nov 1994 08:49:37 GMT' }],
    ['an unparseable Expires', { Expires: '0' }],
  ])('never stores a response with %s (L9)', async (_name, headers) => {
    expect(await cache.set('k', new Response('x', { headers }))).toBe(false);
    expect(cache.size()).toBe(0);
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

/** Verilen parçaları sırayla veren, çekişleri sayan akış (parçalar herhangi bir türde olabilir). */
function streamOf(chunks: unknown[]) {
  const state = { pulls: 0 };
  const stream = new ReadableStream<unknown>(
    {
      pull(controller) {
        if (state.pulls < chunks.length) controller.enqueue(chunks[state.pulls]);
        else controller.close();
        state.pulls++;
      },
    },
    { highWaterMark: 0 }
  );
  return { state, stream: stream as ReadableStream<Uint8Array> };
}

async function readAll(response: Response): Promise<unknown[]> {
  const reader = (response.body as ReadableStream<unknown>).getReader();
  const received: unknown[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) return received;
    received.push(value);
  }
}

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

  it('a response with a locked or used body is passed on as is', async () => {
    const cache = new VibeShieldCache();
    const locked = new Response('x');
    locked.body!.getReader();
    expect(cache.capture('k', locked)).toBe(locked);
    const used = new Response('x');
    await used.text();
    expect(cache.capture('k', used)).toBe(used);
    expect(cache.size()).toBe(0);
  });

  // --- M3 / L2 / L3: parça türleri -------------------------------------------------------------

  it('string chunks cannot bypass maxEntryBytes: the capture is abandoned, the chunks pass through (M3)', async () => {
    const cache = new VibeShieldCache();
    const text = 'x'.repeat(50_000);
    const { stream } = streamOf([text]);
    const outgoing = cache.capture('k', new Response(stream), { maxEntryBytes: 100 });
    expect(await readAll(outgoing)).toEqual([text]);
    expect(cache.size()).toBe(0);
  });

  it.each([
    ['a string', () => 'text'],
    ['a DataView', () => new DataView(new ArrayBuffer(4))],
    ['an ArrayBuffer', () => new ArrayBuffer(4)],
    ['a Uint16Array', () => new Uint16Array(2)],
    ['an object', () => ({ byteLength: 1 })],
  ])('%s chunk never breaks the response and is never stored (L2)', async (_name, make) => {
    const cache = new VibeShieldCache();
    const odd = make();
    const first = new TextEncoder().encode('ok');
    const { stream } = streamOf([first, odd, first]);
    const received = await readAll(cache.capture('k', new Response(stream)));
    expect(received).toHaveLength(3);
    expect(received[1]).toBe(odd); // dokunulmadan geçti
    expect(cache.size()).toBe(0);

    expect(await cache.set('k2', new Response(streamOf([first, make()]).stream))).toBe(false);
    expect(cache.size()).toBe(0);
  });

  it('the stored entry is a real copy: a client mutating its Buffer chunk does not corrupt it (L3)', async () => {
    const cache = new VibeShieldCache();
    const { stream } = streamOf([Buffer.from('hello '), Buffer.from('world')]);
    const received = (await readAll(cache.capture('k', new Response(stream)))) as Buffer[];
    for (const chunk of received) chunk.fill(0x58);
    expect(await cache.get('k')!.text()).toBe('hello world');

    const source = Buffer.from('via set');
    await cache.set('k2', new Response(streamOf([source]).stream));
    source.fill(0x58);
    expect(await cache.get('k2')!.text()).toBe('via set');
  });

  // --- L7: başlıklar yakalama anında sabitlenir ---------------------------------------------------

  it('a Set-Cookie appended after the response was returned is neither stored nor replayed (L7)', async () => {
    const cache = new VibeShieldCache();
    const response = new Response('profile');
    const outgoing = cache.capture('k', response);
    response.headers.append('Set-Cookie', 'session=late-secret');
    expect(await outgoing.text()).toBe('profile');
    expect(cache.get('k')).toBeNull();
    expect(cache.size()).toBe(0);
  });

  it.each([
    ['Cache-Control', 'no-store'],
    ['Vary', 'Accept'],
    ['Pragma', 'no-cache'],
    ['Expires', '0'],
  ])('a %s header changed after capture prevents storing (L7)', async (name, value) => {
    const cache = new VibeShieldCache();
    const response = new Response('x');
    const outgoing = cache.capture('k', response);
    response.headers.set(name, value);
    await outgoing.text();
    expect(cache.size()).toBe(0);
  });

  it('an unrelated header changed after capture is not stored either way: the entry holds the snapshot', async () => {
    const cache = new VibeShieldCache();
    const response = new Response('x', { headers: { 'X-A': '1' } });
    const outgoing = cache.capture('k', response);
    response.headers.set('X-A', '2');
    await outgoing.text();
    expect(cache.get('k')!.headers.get('x-a')).toBe('1');
  });

  // --- L5 / L6: yer ayırma ------------------------------------------------------------------------

  it('a response that is never read holds no slot (L5)', async () => {
    const cache = new VibeShieldCache(1, 3600);
    for (let index = 0; index < 5; index++) cache.capture(`unread-${index}`, new Response('never read'));
    expect(await cache.capture('k', new Response('read')).text()).toBe('read');
    expect(await cache.get('k')!.text()).toBe('read');
  });

  it('at most `limit` bodies are captured at once; a cancelled capture frees its slot', async () => {
    const cache = new VibeShieldCache(2, 60);
    const first = cache.capture('a', new Response(countingStream(3, 1).stream)).body!.getReader();
    const second = cache.capture('b', new Response(countingStream(3, 1).stream)).body!.getReader();
    await first.read();
    await second.read();

    expect(await cache.capture('c', new Response('c')).text()).toBe('c'); // yer yok: saklanmaz
    expect(cache.get('c')).toBeNull();

    await first.cancel();
    expect(await cache.capture('d', new Response('d')).text()).toBe('d');
    expect(cache.get('d')).not.toBeNull();

    while (!(await second.read()).done);
    expect(await cache.get('b')!.text()).toBe('aaa');
    expect(cache.get('a')).toBeNull();
  });

  it('a slow reader gives its slot back after a fixed deadline, independent of the entry TTL (L5)', async () => {
    vi.useFakeTimers({ toFake: ['performance'] });
    try {
      const cache = new VibeShieldCache(1, 3600);
      const slow = cache.capture('slow', new Response(countingStream(3, 1).stream)).body!.getReader();
      await slow.read();

      expect(await cache.capture('blocked', new Response('x')).text()).toBe('x');
      expect(cache.get('blocked')).toBeNull();

      vi.advanceTimersByTime(RESERVATION_TIMEOUT_MS + 1);
      expect(await cache.capture('k', new Response('y')).text()).toBe('y');
      expect(cache.get('k')).not.toBeNull();

      while (!(await slow.read()).done);
      expect(cache.get('slow')).toBeNull(); // süresi dolan yer yazamaz
    } finally {
      vi.useRealTimers();
    }
  });

  it('a capture whose reservation died stops copying at once (L6)', async () => {
    vi.useFakeTimers({ toFake: ['performance'] });
    try {
      const cache = new VibeShieldCache(1, 3600);
      const chunks = Array.from({ length: 6 }, () => new Uint8Array(1024));
      const reader = cache.capture('k', new Response(streamOf(chunks).stream)).body!.getReader();
      await reader.read();
      vi.advanceTimersByTime(RESERVATION_TIMEOUT_MS + 1);
      // Yer öldükten sonra biriktirme bırakılır: gövde sınırın altında kalsa da saklanmaz ve yeni
      // bir yakalama hemen yer bulur.
      while (!(await reader.read()).done);
      expect(cache.size()).toBe(0);
      expect(await cache.capture('next', new Response('z')).text()).toBe('z');
      expect(cache.get('next')).not.toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });
});
