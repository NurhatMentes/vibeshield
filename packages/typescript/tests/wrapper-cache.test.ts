/**
 * `vibeShield()` yanıt önbelleğinin bütünleşik testleri (denetim bulguları C-01..C-07, R21-R23, T5 ve
 * kimlik bilgisi / örnek başına depo bulguları). Hepsi gerçek `Request` / `Response` nesneleriyle çalışır.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { vibeShield } from '../src/adapters/next/wrapper.js';
import { VibeShieldCache, globalCache } from '../src/core/cache/cache.js';
import type { CacheOptions } from '../src/types/index.js';

const get = (url: string, headers: Record<string, string> = {}) => new Request(url, { method: 'GET', headers });

/** Çağrıları sayan ve her çağrıda farklı gövde üreten işleyici. */
function countingHandler(init: (req: Request, call: number) => ResponseInit = () => ({})) {
  const state = { calls: 0 };
  const handler = (req: Request) => {
    state.calls++;
    return new Response(`call ${state.calls} ${new URL(req.url).search}`, init(req, state.calls));
  };
  return { state, handler };
}

/** İstemci gibi: yanıtı sonuna kadar okur (önbellek yalnızca eksiksiz okunan yanıtı saklar). */
async function fetchText(wrapped: (req: Request) => Promise<Response>, req: Request): Promise<string> {
  return (await wrapped(req)).text();
}

afterEach(() => {
  vi.restoreAllMocks();
  expect(globalCache.size()).toBe(0); // hiçbir sınama örtük olarak paylaşılan depoya yazmamalı
});

describe('what is stored (C-01)', () => {
  it('a response with Set-Cookie is never replayed to the next caller', async () => {
    const { state, handler } = countingHandler((_req, call) => ({
      headers: { 'Set-Cookie': `session=user${call}-secret`, 'Cache-Control': 'private, no-store' },
    }));
    const wrapped = vibeShield(handler, { cache: { enabled: true } });

    const first = await wrapped(get('http://localhost/api/login'));
    await first.text();
    const second = await wrapped(get('http://localhost/api/login'));

    expect(state.calls).toBe(2);
    expect(first.headers.get('set-cookie')).toBe('session=user1-secret');
    expect(second.headers.get('set-cookie')).toBe('session=user2-secret');
  });

  it.each([
    ['Set-Cookie', { 'Set-Cookie': 'a=b' }],
    ['Cache-Control: no-store', { 'Cache-Control': 'no-store' }],
    ['Cache-Control: private', { 'Cache-Control': 'max-age=10, private' }],
    ['Cache-Control: no-cache', { 'Cache-Control': 'no-cache' }],
    ['Vary: *', { Vary: '*' }],
    ['text/event-stream', { 'Content-Type': 'text/event-stream' }],
  ])('%s is not cached', async (_name, headers) => {
    const { state, handler } = countingHandler(() => ({ headers }));
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    expect(await fetchText(wrapped, get('http://localhost/api'))).toBe('call 1 ');
    expect(await fetchText(wrapped, get('http://localhost/api'))).toBe('call 2 ');
    expect(state.calls).toBe(2);
  });

  it.each([201, 202, 203, 206, 301, 400, 404, 500])('status %i is not cached; only 200 is (G-11)', async (status) => {
    const { state, handler } = countingHandler(() => ({ status }));
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    await fetchText(wrapped, get('http://localhost/api'));
    await fetchText(wrapped, get('http://localhost/api'));
    expect(state.calls).toBe(2);
  });

  it('honours Vary: a request with another Accept value is not answered with the cached JSON', async () => {
    let calls = 0;
    const handler = (req: Request) => {
      calls++;
      const csv = req.headers.get('accept') === 'text/csv';
      return new Response(csv ? 'a,b' : '{"a":"b"}', { headers: { Vary: 'Accept', 'Content-Type': csv ? 'text/csv' : 'application/json' } });
    };
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    const url = 'http://localhost/api/report';

    expect(await fetchText(wrapped, get(url, { Accept: 'application/json' }))).toBe('{"a":"b"}');
    expect(await fetchText(wrapped, get(url, { Accept: 'application/json' }))).toBe('{"a":"b"}');
    expect(calls).toBe(1);
    expect(await fetchText(wrapped, get(url, { Accept: 'text/csv' }))).toBe('a,b');
    expect(calls).toBe(2);
    expect(await fetchText(wrapped, get(url, { Accept: 'text/csv' }))).toBe('a,b');
    expect(calls).toBe(2);
  });

  it('caches a plain 200 GET with its headers, and not POST or HEAD', async () => {
    const { state, handler } = countingHandler(() => ({ headers: { 'X-Custom': 'kept' } }));
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    const url = 'http://localhost/api/users';

    await fetchText(wrapped, new Request(url, { method: 'POST' }));
    await fetchText(wrapped, new Request(url, { method: 'HEAD' }));
    expect(await fetchText(wrapped, get(url))).toBe('call 3 ');
    const hit = await wrapped(get(url));
    expect(await hit.text()).toBe('call 3 ');
    expect(hit.status).toBe(200);
    expect(hit.headers.get('x-custom')).toBe('kept');
    await fetchText(wrapped, new Request(url, { method: 'POST' }));
    expect(state.calls).toBe(4);
  });
});

describe('the default key (C-02, R22, R23, T5)', () => {
  it('different hosts never share an entry', async () => {
    const handler = (req: Request) => new Response(`data for ${new URL(req.url).host}`);
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    expect(await fetchText(wrapped, get('http://tenant-a.example/api/data'))).toBe('data for tenant-a.example');
    expect(await fetchText(wrapped, get('http://tenant-b.example/api/data'))).toBe('data for tenant-b.example');
    expect(await fetchText(wrapped, get('http://tenant-a.example:8080/api/data'))).toBe('data for tenant-a.example:8080');
  });

  it('an encoded separator in a value does not collide with two parameters', async () => {
    const handler = (req: Request) => new Response(JSON.stringify(Object.fromEntries(new URL(req.url).searchParams)));
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    expect(await fetchText(wrapped, get('http://localhost/api?a=1%26b%3D2'))).toBe('{"a":"1&b=2"}');
    expect(await fetchText(wrapped, get('http://localhost/api?a=1&b=2'))).toBe('{"a":"1","b":"2"}');
  });

  it('parameter order is ignored across names and kept for equal names', async () => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true } });

    expect(await fetchText(wrapped, get('http://localhost/api/users?b=2&a=1'))).toBe('call 1 ?b=2&a=1');
    expect(await fetchText(wrapped, get('http://localhost/api/users?a=1&b=2'))).toBe('call 1 ?b=2&a=1');
    expect(state.calls).toBe(1);

    expect(await fetchText(wrapped, get('http://localhost/api/users?x=1&x=2'))).toBe('call 2 ?x=1&x=2');
    expect(await fetchText(wrapped, get('http://localhost/api/users?x=2&x=1'))).toBe('call 3 ?x=2&x=1');
    expect(state.calls).toBe(3);
  });

  it('different paths never share an entry', async () => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    await fetchText(wrapped, get('http://localhost/api/a'));
    await fetchText(wrapped, get('http://localhost/api/b'));
    await fetchText(wrapped, get('http://localhost/api/a%2Fb'));
    await fetchText(wrapped, get('http://localhost/api/a/b'));
    expect(state.calls).toBe(4);
  });
});

describe('credentials (cache key ignored Authorization / Cookie)', () => {
  const me = (req: Request) =>
    new Response(`profile of ${req.headers.get('authorization') ?? req.headers.get('cookie') ?? 'nobody'}`);

  it('user B never receives the body cached for user A', async () => {
    const wrapped = vibeShield(me, { cache: { enabled: true } });
    const url = 'http://localhost/api/me';
    expect(await fetchText(wrapped, get(url, { Authorization: 'Bearer alice' }))).toBe('profile of Bearer alice');
    expect(await fetchText(wrapped, get(url, { Authorization: 'Bearer bob' }))).toBe('profile of Bearer bob');
    expect(await fetchText(wrapped, get(url, { Cookie: 'session=carol' }))).toBe('profile of session=carol');
    expect(await fetchText(wrapped, get(url, { Cookie: 'session=dave' }))).toBe('profile of session=dave');
  });

  it('by default a request with credentials is neither stored nor answered from the cache', async () => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    const url = 'http://localhost/api/feed';

    await fetchText(wrapped, get(url, { Authorization: 'Bearer alice' }));
    await fetchText(wrapped, get(url, { Authorization: 'Bearer alice' }));
    expect(state.calls).toBe(2); // saklanmadı

    await fetchText(wrapped, get(url));
    await fetchText(wrapped, get(url));
    expect(state.calls).toBe(3); // kimliksiz istek saklanır

    expect(await fetchText(wrapped, get(url, { Cookie: 'session=x' }))).toBe('call 4 ');
    expect(await fetchText(wrapped, get(url, { Cookie: '' }))).toBe('call 5 '); // boş başlık da kimlik bilgisidir
    expect(await fetchText(wrapped, get(url))).toBe('call 3 ');
  });

  it('the credential rule applies before a custom keyGenerator', async () => {
    const { state, handler } = countingHandler();
    const keyGenerator = vi.fn(() => 'one-key-for-all');
    const wrapped = vibeShield(handler, { cache: { enabled: true, keyGenerator } });
    const url = 'http://localhost/api/feed';

    await fetchText(wrapped, get(url, { Authorization: 'Bearer alice' }));
    await fetchText(wrapped, get(url, { Authorization: 'Bearer bob' }));
    expect(state.calls).toBe(2);
    expect(keyGenerator).not.toHaveBeenCalled();
  });

  it('varyByCredentials caches per credential and keeps anonymous requests apart', async () => {
    let calls = 0;
    const handler = (req: Request) => {
      calls++;
      return me(req);
    };
    const wrapped = vibeShield(handler, { cache: { enabled: true, varyByCredentials: true } });
    const url = 'http://localhost/api/me';
    const alice = { Authorization: 'Bearer alice' };
    const bob = { Authorization: 'Bearer bob' };

    expect(await fetchText(wrapped, get(url, alice))).toBe('profile of Bearer alice');
    expect(await fetchText(wrapped, get(url, bob))).toBe('profile of Bearer bob');
    expect(await fetchText(wrapped, get(url))).toBe('profile of nobody');
    expect(await fetchText(wrapped, get(url, { ...alice, Cookie: 'theme=dark' }))).toBe('profile of Bearer alice');
    expect(calls).toBe(4);

    expect(await fetchText(wrapped, get(url, alice))).toBe('profile of Bearer alice');
    expect(await fetchText(wrapped, get(url, bob))).toBe('profile of Bearer bob');
    expect(await fetchText(wrapped, get(url))).toBe('profile of nobody');
    expect(calls).toBe(4);
  });

  it('varyByCredentials also separates credentials under a custom keyGenerator', async () => {
    const wrapped = vibeShield(me, { cache: { enabled: true, varyByCredentials: true, keyGenerator: () => 'fixed' } });
    const url = 'http://localhost/api/me';
    expect(await fetchText(wrapped, get(url, { Cookie: 'session=alice' }))).toBe('profile of session=alice');
    expect(await fetchText(wrapped, get(url, { Cookie: 'session=bob' }))).toBe('profile of session=bob');
    expect(await fetchText(wrapped, get(url))).toBe('profile of nobody');
  });
});

describe('credentials in other headers (M2)', () => {
  const who = (req: Request) => new Response(`data of ${req.headers.get('x-api-key') ?? req.headers.get('x-tenant') ?? 'nobody'}`);
  const url = 'http://localhost/api/data';

  it.each(['X-Api-Key', 'X-Auth-Token', 'X-CSRF-Token', 'Proxy-Authorization'])('%s is a credential header by default', async (header) => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    await fetchText(wrapped, get(url, { [header]: 'alice' }));
    await fetchText(wrapped, get(url, { [header]: 'bob' }));
    expect(state.calls).toBe(2);
    expect(await fetchText(wrapped, get(url))).toBe('call 3 ');
    expect(await fetchText(wrapped, get(url))).toBe('call 3 ');
  });

  it('an X-Api-Key response is not served to another key or to anonymous callers', async () => {
    const wrapped = vibeShield(who, { cache: { enabled: true } });
    expect(await fetchText(wrapped, get(url, { 'X-Api-Key': 'alice' }))).toBe('data of alice');
    expect(await fetchText(wrapped, get(url, { 'X-Api-Key': 'bob' }))).toBe('data of bob');
    expect(await fetchText(wrapped, get(url))).toBe('data of nobody');
  });

  it('varyByCredentials caches per API key', async () => {
    let calls = 0;
    const wrapped = vibeShield((req: Request) => (calls++, who(req)), { cache: { enabled: true, varyByCredentials: true } });
    for (let round = 0; round < 2; round++) {
      expect(await fetchText(wrapped, get(url, { 'X-Api-Key': 'alice' }))).toBe('data of alice');
      expect(await fetchText(wrapped, get(url, { 'X-Api-Key': 'bob' }))).toBe('data of bob');
      expect(await fetchText(wrapped, get(url))).toBe('data of nobody');
    }
    expect(calls).toBe(3);
  });

  it('credentialHeaders adds an application-specific header (names are case-insensitive)', async () => {
    const options = { enabled: true, credentialHeaders: ['Authorization', 'X-Tenant'] };
    const bypass = vibeShield(who, { cache: options });
    expect(await fetchText(bypass, get(url, { 'x-tenant': 'acme' }))).toBe('data of acme');
    expect(await fetchText(bypass, get(url, { 'x-tenant': 'globex' }))).toBe('data of globex');
    expect(await fetchText(bypass, get(url))).toBe('data of nobody');

    let calls = 0;
    const perTenant = vibeShield((req: Request) => (calls++, who(req)), { cache: { ...options, varyByCredentials: true } });
    for (let round = 0; round < 2; round++) {
      expect(await fetchText(perTenant, get(url, { 'X-Tenant': 'acme' }))).toBe('data of acme');
      expect(await fetchText(perTenant, get(url, { 'X-Tenant': 'globex' }))).toBe('data of globex');
    }
    expect(calls).toBe(2);
  });
});

describe('requests that must not be answered from the cache (L4, L8)', () => {
  const url = 'http://localhost/api/file';

  it.each([
    ['Range', 'bytes=0-3'],
    ['If-Range', '"v1"'],
    ['If-None-Match', '"v1"'],
    ['If-Modified-Since', 'Sun, 06 Nov 1994 08:49:37 GMT'],
    ['If-Match', '"v1"'],
    ['If-Unmodified-Since', 'Sun, 06 Nov 1994 08:49:37 GMT'],
  ])('a %s request bypasses a primed entry and is not stored', async (header, value) => {
    let calls = 0;
    const handler = (req: Request) => {
      calls++;
      if (req.headers.has('range')) return new Response('0123', { status: 206, headers: { 'Content-Range': 'bytes 0-3/10' } });
      if (req.headers.has('if-none-match') || req.headers.has('if-modified-since')) return new Response(null, { status: 304 });
      return new Response('0123456789');
    };
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    expect(await fetchText(wrapped, get(url))).toBe('0123456789');
    expect(calls).toBe(1);

    const conditional = await wrapped(get(url, { [header]: value }));
    await conditional.text();
    expect(calls).toBe(2); // önbellekteki tam 200 ile yanıtlanmadı
    if (header === 'Range') expect(conditional.status).toBe(206);
    if (header === 'If-None-Match') expect(conditional.status).toBe(304);

    await fetchText(wrapped, get(url, { [header]: value }));
    expect(calls).toBe(3); // saklanmadı
    expect(await fetchText(wrapped, get(url))).toBe('0123456789');
    expect(calls).toBe(3); // özgün girdi duruyor
  });

  it.each([
    ['Content-Length', '2'],
    ['Transfer-Encoding', 'chunked'],
  ])('a GET that declares a body (%s) bypasses the cache', async (header, value) => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    await fetchText(wrapped, get(url));
    const withBody = get(url, { [header]: value });
    expect(withBody.headers.get(header)).toBe(value);
    await fetchText(wrapped, withBody);
    await fetchText(wrapped, get(url, { [header]: value }));
    expect(state.calls).toBe(3);
  });
});

describe('the cache never breaks or taints a response (M3, L7)', () => {
  it('a handler streaming non-Uint8Array chunks still answers every request', async () => {
    const handler = () =>
      new Response(
        new ReadableStream<unknown>({
          start(controller) {
            controller.enqueue(new DataView(new TextEncoder().encode('data').buffer));
            controller.close();
          },
        }) as ReadableStream<Uint8Array>
      );
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    for (let index = 0; index < 2; index++) {
      const response = await wrapped(get('http://localhost/api/odd'));
      expect(response.status).toBe(200);
      const reader = (response.body as ReadableStream<unknown>).getReader();
      expect((await reader.read()).value).toBeInstanceOf(DataView);
      expect((await reader.read()).done).toBe(true);
    }
  });

  it('a Set-Cookie the handler appends after returning is not replayed to other callers', async () => {
    let calls = 0;
    const handler = () => {
      const response = new Response(`call ${++calls}`);
      setTimeout(() => response.headers.append('Set-Cookie', `session=user${calls}-secret`), 0);
      return response;
    };
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    const first = await wrapped(get('http://localhost/api/late'));
    await new Promise((resolve) => setTimeout(resolve, 5));
    expect(await first.text()).toBe('call 1');
    const second = await wrapped(get('http://localhost/api/late'));
    expect(await second.text()).toBe('call 2');
    expect(second.headers.get('set-cookie')).toBeNull();
  });
});

describe('scope: one cache per vibeShield() call', () => {
  it('another handler on the same path is not served the first handler\'s response', async () => {
    const appOne = vibeShield(() => new Response('app one'), { cache: { enabled: true } });
    const appTwo = vibeShield(() => new Response('app two'), { cache: { enabled: true } });
    const url = 'http://localhost/api/data';
    expect(await fetchText(appOne, get(url))).toBe('app one');
    expect(await fetchText(appTwo, get(url))).toBe('app two');
    expect(await fetchText(appOne, get(url))).toBe('app one');
  });

  it('handlers given the same store share entries', async () => {
    const store = new VibeShieldCache(10, 30);
    const first = countingHandler();
    const second = countingHandler();
    const one = vibeShield(first.handler, { cache: { enabled: true, store } });
    const two = vibeShield(second.handler, { cache: { enabled: true, store } });
    const url = 'http://localhost/api/data';

    expect(await fetchText(one, get(url))).toBe('call 1 ');
    expect(await fetchText(two, get(url))).toBe('call 1 ');
    expect(second.state.calls).toBe(0);
    expect(store.size()).toBe(1);
  });

  it('globalCache is used only when it is passed as the store', async () => {
    try {
      const { state, handler } = countingHandler();
      const wrapped = vibeShield(handler, { cache: { enabled: true, store: globalCache } });
      await fetchText(wrapped, get('http://localhost/api/data'));
      await fetchText(wrapped, get('http://localhost/api/data'));
      expect(state.calls).toBe(1);
      expect(globalCache.size()).toBe(1);
    } finally {
      globalCache.clear();
    }
  });
});

describe('limits (C-03, C-04, C-05, R21)', () => {
  it('cache.limit is honoured: the least recently used entry is evicted', async () => {
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true, limit: 2 } });
    const url = (id: number) => get(`http://localhost/api/item?id=${id}`);

    for (let id = 0; id < 10; id++) await fetchText(wrapped, url(id));
    expect(state.calls).toBe(10);

    await fetchText(wrapped, url(9));
    await fetchText(wrapped, url(8));
    expect(state.calls).toBe(10); // son iki girdi duruyor
    await fetchText(wrapped, url(0));
    expect(state.calls).toBe(11); // eskisi atılmış
  });

  it('the limit holds under concurrent requests', async () => {
    const store = new VibeShieldCache(500, 60);
    const wrapped = vibeShield((req: Request) => new Response(req.url), { cache: { enabled: true, store } });
    const responses = await Promise.all(Array.from({ length: 3000 }, (_, id) => wrapped(get(`http://localhost/api/item?id=${id}`))));
    await Promise.all(responses.map((response) => response.text()));
    expect(store.size()).toBeLessThanOrEqual(500);
    expect(store.size()).toBeGreaterThan(0);
  });

  function streamingHandler(chunks: number, chunkBytes: number, headers: Record<string, string>) {
    const state = { pulls: 0, cancelled: false, calls: 0 };
    const handler = () => {
      state.calls++;
      const stream = new ReadableStream<Uint8Array>(
        {
          pull(controller) {
            state.pulls++;
            if (state.pulls > chunks) controller.close();
            else controller.enqueue(new Uint8Array(chunkBytes).fill(120));
          },
          cancel() {
            state.cancelled = true;
          },
        },
        { highWaterMark: 0 }
      );
      return new Response(stream, { headers });
    };
    return { state, handler };
  }

  it.each([
    ['an event stream', { 'Content-Type': 'text/event-stream' }],
    ['a download without a declared length', { 'Content-Type': 'application/octet-stream' }],
  ])('%s is not drained into memory when the client reads one chunk', async (_name, headers) => {
    const store = new VibeShieldCache();
    const { state, handler } = streamingHandler(2000, 64 * 1024, headers);
    const wrapped = vibeShield(handler, { cache: { enabled: true, store } });

    const response = await wrapped(get('http://localhost/api/stream'));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(state.pulls).toBe(0); // istemci okumadan hiçbir şey çekilmez

    const reader = response.body!.getReader();
    const first = await reader.read();
    expect(first.value!.byteLength).toBe(64 * 1024);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(state.pulls).toBeLessThanOrEqual(2);

    await reader.cancel();
    expect(state.cancelled).toBe(true);
    expect(store.size()).toBe(0);
  });

  it('a body over maxEntryBytes reaches the client completely and is not cached', async () => {
    const { state, handler } = streamingHandler(40, 64 * 1024, { 'Content-Type': 'application/octet-stream' });
    const wrapped = vibeShield(handler, { cache: { enabled: true } });

    const body = await (await wrapped(get('http://localhost/api/file'))).arrayBuffer();
    expect(body.byteLength).toBe(40 * 64 * 1024);
    state.pulls = 0;
    const again = await (await wrapped(get('http://localhost/api/file'))).arrayBuffer();
    expect(again.byteLength).toBe(40 * 64 * 1024);
    expect(state.calls).toBe(2);
  });

  it('cache.maxEntryBytes is honoured, and a declared Content-Length over it leaves the response untouched', async () => {
    const original = new Response('0123456789', { headers: { 'Content-Length': '10' } });
    const untouched = vibeShield(() => original, { cache: { enabled: true, maxEntryBytes: 5 } });
    expect(await untouched(get('http://localhost/api'))).toBe(original);

    const { state, handler } = countingHandler();
    const small = vibeShield(handler, { cache: { enabled: true, maxEntryBytes: 3 } });
    await fetchText(small, get('http://localhost/api'));
    await fetchText(small, get('http://localhost/api'));
    expect(state.calls).toBe(2);

    const fits = countingHandler();
    const large = vibeShield(fits.handler, { cache: { enabled: true, maxEntryBytes: 7 } });
    await fetchText(large, get('http://localhost/api'));
    await fetchText(large, get('http://localhost/api'));
    expect(fits.state.calls).toBe(1);
  });

  it('a response the client abandoned midway is not cached', async () => {
    const { state, handler } = streamingHandler(3, 8, { 'Content-Type': 'text/plain' });
    const wrapped = vibeShield(handler, { cache: { enabled: true } });
    const partial = (await wrapped(get('http://localhost/api/report'))).body!.getReader();
    await partial.read();
    await partial.cancel();

    state.pulls = 0;
    expect(await fetchText(wrapped, get('http://localhost/api/report'))).toBe('x'.repeat(24));
    expect(state.calls).toBe(2);
    expect(await fetchText(wrapped, get('http://localhost/api/report'))).toBe('x'.repeat(24));
    expect(state.calls).toBe(2);
  });
});

describe('options are validated at setup (C-06, G-11)', () => {
  const handler = () => new Response('ok');

  it.each<[string, CacheOptions | unknown]>([
    ['ttl NaN', { enabled: true, ttl: NaN }],
    ['ttl negative', { enabled: true, ttl: -1 }],
    ['ttl zero', { enabled: true, ttl: 0 }],
    ['ttl Infinity', { enabled: true, ttl: Infinity }],
    ['ttl string', { enabled: true, ttl: '10' }],
    ['ttl with an infinite deadline', { enabled: true, ttl: 1e306 }],
    ['ttl above one year', { enabled: true, ttl: 31_536_001 }],
    ['credentialHeaders empty', { enabled: true, credentialHeaders: [] }],
    ['credentialHeaders not a list', { enabled: true, credentialHeaders: 'authorization' }],
    ['credentialHeaders with an invalid name', { enabled: true, credentialHeaders: ['x api key'] }],
    ['credentialHeaders with a non-string', { enabled: true, credentialHeaders: [1] }],
    ['ttl invalid while disabled', { enabled: false, ttl: NaN }],
    ['limit zero', { enabled: true, limit: 0 }],
    ['limit fractional', { enabled: true, limit: 2.5 }],
    ['limit NaN', { enabled: true, limit: NaN }],
    ['maxEntryBytes negative', { enabled: true, maxEntryBytes: -1 }],
    ['maxEntryBytes string', { enabled: true, maxEntryBytes: '1mb' }],
    ['enabled not boolean', { enabled: 'yes' }],
    ['varyByCredentials not boolean', { enabled: true, varyByCredentials: 1 }],
    ['keyGenerator not a function', { enabled: true, keyGenerator: 'method:url' }],
    ['store not a cache', { enabled: true, store: new Map() }],
    ['store with limit', { enabled: true, store: new VibeShieldCache(), limit: 10 }],
    ['unknown option', { enabled: true, maxAge: 10 }],
    ['not an object', true],
    ['null', null],
  ])('%s throws', (_name, cache) => {
    expect(() => vibeShield(handler, { cache: cache as CacheOptions })).toThrow(TypeError);
  });

  it('the error does not echo the invalid value', () => {
    expect(() => vibeShield(handler, { cache: { enabled: true, secretOption: 'hunter2' } as CacheOptions })).toThrow(
      '[VibeShield] cache has an unknown option'
    );
  });

  it('a TTL above 60 seconds is honoured', async () => {
    vi.useFakeTimers({ toFake: ['performance'] });
    try {
      const { state, handler: counted } = countingHandler();
      const wrapped = vibeShield(counted, { cache: { enabled: true, ttl: 3600 } });
      await fetchText(wrapped, get('http://localhost/api'));
      vi.advanceTimersByTime(3_500_000);
      await fetchText(wrapped, get('http://localhost/api'));
      expect(state.calls).toBe(1);
      vi.advanceTimersByTime(200_000);
      await fetchText(wrapped, get('http://localhost/api'));
      expect(state.calls).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ['throws', () => { throw new Error('boom'); }],
    ['returns an empty key', () => ''],
    ['returns a non-string', () => undefined as unknown as string],
  ])('a keyGenerator that %s leaves the request uncached (no entry under an empty key)', async (_name, keyGenerator) => {
    const store = new VibeShieldCache();
    const { state, handler: counted } = countingHandler();
    const wrapped = vibeShield(counted, { cache: { enabled: true, store, keyGenerator } });
    expect((await wrapped(get('http://localhost/api/a'))).status).toBe(200);
    await fetchText(wrapped, get('http://localhost/api/a'));
    await fetchText(wrapped, get('http://localhost/api/b'));
    expect(state.calls).toBe(3);
    expect(store.size()).toBe(0);
    expect(store.get('')).toBeNull();
  });

  it('a custom keyGenerator is honoured for anonymous requests', async () => {
    const { state, handler: counted } = countingHandler();
    const wrapped = vibeShield(counted, { cache: { enabled: true, keyGenerator: (req) => new URL(req.url).pathname } });
    await fetchText(wrapped, get('http://localhost/api/a?x=1'));
    await fetchText(wrapped, get('http://localhost/api/a?x=2'));
    await fetchText(wrapped, get('http://localhost/api/b'));
    expect(state.calls).toBe(2);
  });
});

describe('logging (C-07b)', () => {
  it('cache hits are audited like misses', async () => {
    const lines: string[] = [];
    vi.spyOn(console, 'log').mockImplementation((line: string) => void lines.push(String(line)));
    const { state, handler } = countingHandler();
    const wrapped = vibeShield(handler, { cache: { enabled: true }, logging: { audit: true } });

    for (let index = 0; index < 3; index++) await fetchText(wrapped, get('http://localhost/api/users?id=1'));
    expect(state.calls).toBe(1);
    const audits = lines.filter((line) => line.startsWith('[VIBESHIELD AUDIT] GET /api/users - Status: 200'));
    expect(audits).toHaveLength(3);
  });

  it('cache hits go through the performance check', async () => {
    const warnings: string[] = [];
    vi.spyOn(console, 'warn').mockImplementation((line: string) => void warnings.push(String(line)));
    const { handler } = countingHandler();
    // Eşik ölçülebilecek her süreden küçük: isabet de eşiği aşar.
    const wrapped = vibeShield(handler, { cache: { enabled: true }, logging: { performanceThresholdMs: 1e-9 } });
    await fetchText(wrapped, get('http://localhost/api/slow'));
    await fetchText(wrapped, get('http://localhost/api/slow'));
    expect(warnings.filter((line) => line.includes('GET /api/slow'))).toHaveLength(2);
  });
});
