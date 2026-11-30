import { getEventListeners } from 'node:events';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { createBudgetTracker } from '../src/core/ai/budget.js';
import { vibeFetch, VibeShieldFetchError, MAX_REDIRECTS } from '../src/core/network/fetch.js';
import { VibeShieldSSRFError } from '../src/core/network/ssrf-security.js';
import type { VibeFetchOptions } from '../src/types/index.js';

type Handler = (req: IncomingMessage, res: ServerResponse, body: string) => void;

interface Loopback { server: Server; origin: string; requests: Array<{ method: string; url: string; headers: IncomingMessage['headers']; body: string }>; handler: Handler }

async function startLoopback(): Promise<Loopback> {
  const state: Loopback = { server: null as unknown as Server, origin: '', requests: [], handler: (_req, res) => res.end('ok') };
  state.server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      state.requests.push({ method: req.method ?? '', url: req.url ?? '', headers: req.headers, body });
      state.handler(req, res, body);
    });
  });
  await new Promise<void>(resolve => state.server.listen(0, '127.0.0.1', resolve));
  state.origin = `http://127.0.0.1:${(state.server.address() as AddressInfo).port}`;
  return state;
}

// Loopback sunucularına yalnızca bu açık izinle ulaşılır; varsayılan politika onları engeller.
const LOOPBACK: VibeFetchOptions = { ssrf: { allowHosts: ['127.0.0.1'] } };

describe('vibeFetch', () => {
  let first: Loopback;
  let second: Loopback;

  beforeAll(async () => {
    first = await startLoopback();
    second = await startLoopback();
  });

  afterAll(async () => {
    await Promise.all([first, second].map(loopback => new Promise(resolve => {
      loopback.server.close(resolve);
      loopback.server.closeAllConnections();
    })));
  });

  afterEach(() => {
    for (const loopback of [first, second]) {
      loopback.requests.length = 0;
      loopback.handler = (_req, res) => res.end('ok');
    }
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  describe('SSRF check (R37, "vibeFetch performs no SSRF check")', () => {
    it('blocks internal targets by default without calling fetch', async () => {
      const spy = vi.fn();
      vi.stubGlobal('fetch', spy);
      for (const url of [
        'http://169.254.169.254/latest/meta-data/', 'http://localhost/', `${first.origin}/`, 'http://[::1]/', 'http://metadata.google.internal/',
        'file:///etc/passwd', 'http://user:pw@example.com/', 'http://2130706433/',
      ]) {
        await expect(vibeFetch(url), url).rejects.toBeInstanceOf(VibeShieldSSRFError);
      }
      await expect(vibeFetch(new URL('http://10.0.0.1/'))).rejects.toBeInstanceOf(VibeShieldSSRFError);
      await expect(vibeFetch(new Request('http://192.168.1.1/'))).rejects.toBeInstanceOf(VibeShieldSSRFError);
      expect(spy).not.toHaveBeenCalled();
    });

    it('blocks a public-looking hostname that resolves to an internal address', async () => {
      const spy = vi.fn();
      vi.stubGlobal('fetch', spy);
      const lookup = async (hostname: string) => (hostname === 'rebind.example' ? ['93.184.216.34', '127.0.0.1'] : ['169.254.169.254']);
      await expect(vibeFetch('http://rebind.example/', undefined, { ssrf: { lookup } })).rejects.toMatchObject({ code: 'resolved_address' });
      await expect(vibeFetch('http://127.0.0.1.nip.io/', undefined, { ssrf: { lookup } })).rejects.toBeInstanceOf(VibeShieldSSRFError);
      expect(spy).not.toHaveBeenCalled();
    });

    it('fetches the canonical URL once the hostname has resolved to public addresses', async () => {
      const spy = vi.fn(async (_url: string, _init: RequestInit) => new Response('ok'));
      vi.stubGlobal('fetch', spy);
      const lookup = vi.fn(async (_hostname: string) => ['93.184.216.34']);
      const response = await vibeFetch('HTTP://Example.COM.:80/path?q=1', undefined, { ssrf: { lookup } });
      expect(await response.text()).toBe('ok');
      expect(lookup).toHaveBeenCalledWith('example.com');
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy.mock.calls[0][0]).toBe('http://example.com/path?q=1');
      expect(spy.mock.calls[0][1]).toMatchObject({ redirect: 'manual', method: 'GET' });
    });

    it('reaches a loopback server only when it is explicitly allowed', async () => {
      const response = await vibeFetch(`${first.origin}/hello`, undefined, LOOPBACK);
      expect(response.status).toBe(200);
      expect(await response.text()).toBe('ok');
      expect(first.requests.map(request => request.url)).toEqual(['/hello']);
    });

    it('ssrf: false opts out explicitly; any other falsy value is an error', async () => {
      const response = await vibeFetch(`${first.origin}/unchecked`, undefined, { ssrf: false });
      expect(response.status).toBe(200);
      for (const ssrf of [null, 0, '', 'off', true]) {
        await expect(vibeFetch(`${first.origin}/`, undefined, { ssrf } as unknown as VibeFetchOptions)).rejects.toBeInstanceOf(TypeError);
      }
      expect(first.requests).toHaveLength(1);
    });

    it('rejects unknown options and invalid timeouts', async () => {
      const invalid: unknown[] = [{ budgets: {} }, { timeout: 5 }, { timeoutMs: 0 }, { timeoutMs: -1 }, { timeoutMs: Number.NaN }, { timeoutMs: Infinity }, { timeoutMs: '5' }, 'x', []];
      for (const options of invalid) {
        await expect(vibeFetch(`${first.origin}/`, undefined, options as VibeFetchOptions), JSON.stringify(options)).rejects.toBeInstanceOf(TypeError);
      }
      expect(first.requests).toHaveLength(0);
    });

    it('does not put the blocked URL in the error message', async () => {
      const error = await vibeFetch('http://10.0.0.1/?token=SECRET').catch(caught => caught);
      expect(String(error.message)).not.toContain('SECRET');
      expect(String(error.message)).not.toContain('10.0.0.1');
    });
  });

  describe('redirects (T20)', () => {
    it('follows a same-origin redirect and keeps credentials', async () => {
      first.handler = (req, res) => {
        if (req.url === '/start') {
          res.writeHead(302, { location: '/end' });
          res.end();
        } else {
          res.end('done');
        }
      };
      const response = await vibeFetch(`${first.origin}/start`, { headers: { authorization: 'Bearer t', cookie: 'a=1' } }, LOOPBACK);
      expect(await response.text()).toBe('done');
      expect(first.requests.map(request => request.url)).toEqual(['/start', '/end']);
      expect(first.requests[1].headers.authorization).toBe('Bearer t');
      expect(first.requests[1].headers.cookie).toBe('a=1');
    });

    it('L2: only safe headers follow a redirect to another origin', async () => {
      first.handler = (_req, res) => {
        res.writeHead(307, { location: `${second.origin}/landing` });
        res.end();
      };
      const secrets = {
        authorization: 'Bearer t', cookie: 'a=1', 'proxy-authorization': 'Basic x', 'x-api-key': 'K', 'x-auth-token': 'T',
        'x-goog-api-key': 'G', 'api-key': 'A', 'x-trace': 'internal-id',
      };
      const response = await vibeFetch(
        `${first.origin}/start`,
        { method: 'POST', body: 'payload', headers: { ...secrets, accept: 'application/json', 'accept-language': 'tr', 'user-agent': 'demo/1', 'content-type': 'text/plain' } },
        LOOPBACK,
      );
      expect(response.status).toBe(200);
      // Aynı origin'e giden ilk istek her başlığı taşır.
      expect(first.requests[0].headers['x-api-key']).toBe('K');
      const landed = second.requests[0];
      expect(landed.method).toBe('POST');
      expect(landed.body).toBe('payload');
      for (const name of Object.keys(secrets)) expect(landed.headers[name], name).toBeUndefined();
      expect(landed.headers.accept).toBe('application/json');
      expect(landed.headers['accept-language']).toBe('tr');
      expect(landed.headers['user-agent']).toBe('demo/1');
      expect(landed.headers['content-type']).toBe('text/plain'); // gövde yeniden gönderildiği için
    });

    it('L2: forwardHeadersOnRedirect lets listed headers through', async () => {
      first.handler = (_req, res) => {
        res.writeHead(302, { location: `${second.origin}/landing` });
        res.end();
      };
      await vibeFetch(
        `${first.origin}/start`,
        { method: 'POST', body: 'x', headers: { 'X-Trace': 't-1', 'X-Tenant': 'acme', 'X-Api-Key': 'K', 'content-type': 'text/plain' } },
        { ...LOOPBACK, forwardHeadersOnRedirect: ['X-Trace', 'x-tenant'] },
      );
      const landed = second.requests[0];
      expect(landed.headers['x-trace']).toBe('t-1');
      expect(landed.headers['x-tenant']).toBe('acme');
      expect(landed.headers['x-api-key']).toBeUndefined();
      // POST 302 ile GET olur; gövde gitmediği için Content-Type da gitmez.
      expect(landed.method).toBe('GET');
      expect(landed.headers['content-type']).toBeUndefined();
      for (const value of ['X-Trace', [1], ['bad name'], ['x:y'], [''], 5]) {
        await expect(vibeFetch(`${first.origin}/`, undefined, { ...LOOPBACK, forwardHeadersOnRedirect: value } as unknown as VibeFetchOptions)).rejects.toBeInstanceOf(TypeError);
      }
    });

    it('L5: a Location with spaces and non-ASCII characters is followed percent-encoded', async () => {
      first.handler = (req, res) => {
        if (req.url === '/start') {
          res.writeHead(302, { location: Buffer.from(`/final?q=a b&n=${String.fromCharCode(0xe9)}`, 'utf8').toString('latin1') });
          res.end();
        } else {
          res.end('done');
        }
      };
      const response = await vibeFetch(`${first.origin}/start`, undefined, LOOPBACK);
      expect(await response.text()).toBe('done');
      expect(['/final?q=a%20b&n=%C3%A9', '/final?q=a%20b&n=%C3%83%C2%A9']).toContain(first.requests[1].url);
    });

    it('L5: control characters and backslashes in a Location stay rejected', async () => {
      for (const [location, code] of [['/a\tb', 'control_characters'], ['/a\\b', 'backslash'], ['http://127.0.0.1\\@evil.example/', 'backslash']]) {
        first.requests.length = 0;
        first.handler = (_req, res) => {
          res.writeHead(302, { location });
          res.end();
        };
        await expect(vibeFetch(`${first.origin}/start`, undefined, LOOPBACK), location).rejects.toMatchObject({ name: 'VibeShieldSSRFError', code });
        expect(first.requests).toHaveLength(1);
      }
    });

    it('validates every hop: a redirect to an internal address is blocked', async () => {
      for (const location of ['http://169.254.169.254/latest/meta-data/', 'http://127.0.0.2:1/', 'http://localhost/', 'file:///etc/passwd', 'http://[::ffff:10.0.0.1]/']) {
        first.handler = (_req, res) => {
          res.writeHead(302, { location });
          res.end();
        };
        await expect(vibeFetch(`${first.origin}/start`, undefined, LOOPBACK), location).rejects.toBeInstanceOf(VibeShieldSSRFError);
      }
      expect(second.requests).toHaveLength(0);
    });

    it('validates redirect hops through the injected resolver too', async () => {
      first.handler = (_req, res) => {
        res.writeHead(302, { location: 'http://rebind.example/' });
        res.end();
      };
      const lookup = vi.fn(async (_hostname: string) => ['10.0.0.9']);
      await expect(vibeFetch(`${first.origin}/start`, undefined, { ssrf: { allowHosts: ['127.0.0.1'], lookup } })).rejects.toMatchObject({ code: 'resolved_address' });
      expect(lookup).toHaveBeenCalledWith('rebind.example');
    });

    it(`follows at most ${MAX_REDIRECTS} redirects`, async () => {
      first.handler = (req, res) => {
        const hop = Number(new URL(req.url ?? '/', first.origin).searchParams.get('n') ?? '0');
        res.writeHead(302, { location: `/loop?n=${hop + 1}` });
        res.end();
      };
      await expect(vibeFetch(`${first.origin}/loop?n=0`, undefined, LOOPBACK)).rejects.toMatchObject({ name: 'VibeShieldFetchError', code: 'too_many_redirects' });
      expect(first.requests).toHaveLength(MAX_REDIRECTS + 1);

      first.requests.length = 0;
      first.handler = (req, res) => {
        const hop = Number(new URL(req.url ?? '/', first.origin).searchParams.get('n') ?? '0');
        if (hop < MAX_REDIRECTS) res.writeHead(302, { location: `/loop?n=${hop + 1}` });
        res.end(`hop ${hop}`);
      };
      const response = await vibeFetch(`${first.origin}/loop?n=0`, undefined, LOOPBACK);
      expect(await response.text()).toBe(`hop ${MAX_REDIRECTS}`);
    });

    it('turns POST into GET on 303 and drops the body', async () => {
      first.handler = (req, res) => {
        if (req.url === '/submit') {
          res.writeHead(303, { location: '/result' });
          res.end();
        } else {
          res.end('result');
        }
      };
      await vibeFetch(`${first.origin}/submit`, { method: 'POST', body: '{"a":1}', headers: { 'content-type': 'application/json' } }, LOOPBACK);
      expect(first.requests[1]).toMatchObject({ method: 'GET', url: '/result', body: '' });
      expect(first.requests[1].headers['content-type']).toBeUndefined();
    });

    it('respects redirect: "manual" and redirect: "error"', async () => {
      first.handler = (_req, res) => {
        res.writeHead(302, { location: '/next' });
        res.end();
      };
      const manual = await vibeFetch(`${first.origin}/start`, { redirect: 'manual' }, LOOPBACK);
      expect(manual.status).toBe(302);
      expect(first.requests).toHaveLength(1);
      await expect(vibeFetch(`${first.origin}/start`, { redirect: 'error' }, LOOPBACK)).rejects.toBeInstanceOf(VibeShieldFetchError);
    });

    it('never lets the runtime follow redirects on its own', async () => {
      const spy = vi.fn(async (_url: string, _init: RequestInit) => new Response('ok'));
      vi.stubGlobal('fetch', spy);
      await vibeFetch('https://example.com/', undefined, { ssrf: { lookup: async () => ['93.184.216.34'] } });
      await vibeFetch('https://example.com/', undefined, { ssrf: false });
      expect(spy).toHaveBeenCalledTimes(2);
      for (const call of spy.mock.calls) expect(call[1].redirect).toBe('manual');
    });
  });

  describe('timeout', () => {
    it('aborts after timeoutMs when the server never answers', async () => {
      first.handler = () => undefined; // yanıt yok
      const started = Date.now();
      await expect(vibeFetch(`${first.origin}/hang`, undefined, { ...LOOPBACK, timeoutMs: 150 })).rejects.toMatchObject({
        name: 'VibeShieldFetchError', code: 'timeout',
      });
      expect(Date.now() - started).toBeLessThan(5000);
    });

    it('honours the caller abort signal', async () => {
      first.handler = () => undefined;
      const controller = new AbortController();
      const pending = vibeFetch(`${first.origin}/hang`, { signal: controller.signal }, LOOPBACK);
      setTimeout(() => controller.abort(new Error('caller gave up')), 50);
      await expect(pending).rejects.toThrow('caller gave up');
    });

    it('M1: covers a DNS check that never answers, and frees the budget slot', async () => {
      const spy = vi.fn();
      vi.stubGlobal('fetch', spy);
      const budget = { enabled: true, dailyDollarLimit: 100, estimatedCostPerToken: 0.001 };
      const tracker = createBudgetTracker(budget);
      const hung = { budget: { ...budget, tracker }, ssrf: { lookup: () => new Promise<string[]>(() => undefined) }, timeoutMs: 100 };
      const started = Date.now();
      await expect(vibeFetch('http://slow.example/', undefined, hung)).rejects.toMatchObject({ name: 'VibeShieldFetchError', code: 'timeout' });
      expect(Date.now() - started).toBeLessThan(2000);
      expect(spy).not.toHaveBeenCalled();
      expect(tracker.getRequests()).toBe(0);
      // Takılan çağrı yerini bıraktı: sıradaki çağrı beklemeden çalışır.
      spy.mockImplementation(async () => new Response('ok'));
      const next = await vibeFetch('http://fine.example/', undefined, { budget: { ...budget, tracker }, ssrf: { lookup: async () => ['93.184.216.34'] }, timeoutMs: 500 });
      expect(next.status).toBe(200);
    });

    it('M1: the caller can abort a hung DNS check and a hung redirect check', async () => {
      const controller = new AbortController();
      const pending = vibeFetch('http://slow.example/', { signal: controller.signal }, { ssrf: { lookup: () => new Promise<string[]>(() => undefined) } });
      setTimeout(() => controller.abort(new Error('caller gave up')), 30);
      await expect(pending).rejects.toThrow('caller gave up');

      first.handler = (_req, res) => {
        res.writeHead(302, { location: 'http://hung-redirect.example/' });
        res.end();
      };
      const lookup = (): Promise<string[]> => new Promise(() => undefined);
      await expect(vibeFetch(`${first.origin}/start`, undefined, { ssrf: { allowHosts: ['127.0.0.1'], lookup }, timeoutMs: 150 })).rejects.toMatchObject({ code: 'timeout' });
    });

    it('L6: leaves no abort listener on the caller signal', async () => {
      const controller = new AbortController();
      for (let i = 0; i < 30; i++) {
        const response = await vibeFetch(`${first.origin}/ok`, { signal: controller.signal }, LOOPBACK);
        await response.text();
      }
      first.handler = (_req, res) => {
        res.writeHead(302, { location: 'http://169.254.169.254/' });
        res.end();
      };
      for (let i = 0; i < 5; i++) await vibeFetch(`${first.origin}/blocked`, { signal: controller.signal }, LOOPBACK).catch(() => undefined);
      await vibeFetch('http://10.0.0.1/', { signal: controller.signal }).catch(() => undefined);
      expect(getEventListeners(controller.signal, 'abort').length).toBeLessThanOrEqual(1);
    });

    it('L6: the caller signal still aborts the body of a returned response', async () => {
      first.handler = (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.write('partial');
      };
      const controller = new AbortController();
      const response = await vibeFetch(`${first.origin}/slow-body`, { signal: controller.signal }, LOOPBACK);
      setTimeout(() => controller.abort(new Error('stop reading')), 30);
      await expect(response.text()).rejects.toThrow();
    });

    it('L4: a refused connection is reported and does not count as a request', async () => {
      const probe = createServer();
      await new Promise<void>(resolve => probe.listen(0, '127.0.0.1', resolve));
      const closedPort = (probe.address() as AddressInfo).port;
      await new Promise(resolve => probe.close(resolve));
      const budget = { enabled: true, maxDailyRequests: 2 };
      const tracker = createBudgetTracker(budget);
      const options = { ...LOOPBACK, budget: { ...budget, tracker } };
      for (let i = 0; i < 5; i++) await expect(vibeFetch(`http://127.0.0.1:${closedPort}/`, undefined, options)).rejects.toThrow();
      expect(tracker.getRequests()).toBe(0);
      first.handler = (_req, res) => {
        res.writeHead(500);
        res.end('boom');
      };
      await vibeFetch(`${first.origin}/error`, undefined, options);
      expect(tracker.getRequests()).toBe(1);
    });

    it('applies a 30 s default', async () => {
      const timeouts: number[] = [];
      const realSetTimeout = globalThis.setTimeout;
      vi.spyOn(globalThis, 'setTimeout').mockImplementation(((callback: () => void, delay?: number) => {
        timeouts.push(delay ?? 0);
        return realSetTimeout(callback, delay);
      }) as typeof setTimeout);
      vi.stubGlobal('fetch', vi.fn(async () => new Response('ok')));
      await vibeFetch('https://example.com/', undefined, { ssrf: false });
      expect(timeouts).toContain(30_000);
    });
  });
});
