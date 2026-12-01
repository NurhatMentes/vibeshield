/**
 * İkinci inceleme turunda bulunan açıkların regresyon testleri (F1–F11, P11).
 * Hepsi gerçek `Request` nesneleriyle ve `vibeShield()` / `validateRequest()` üzerinden çalışır.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { performance } from 'node:perf_hooks';
import { vibeShield } from '../src/adapters/next/wrapper.js';
import { globalCache } from '../src/core/cache/cache.js';
import { validateSchema, MAX_VALIDATION_ERRORS, TOO_MANY_ERRORS } from '../src/core/validation/schema-validator.js';
import { validateQueryPairs } from '../src/core/validation/request-validation.js';
import { validateRequest } from '../src/adapters/http/request-validator.js';
import { processCryptoFields } from '../src/core/crypto/crypto.js';
import { VibeShieldSanitizationError } from '../src/core/sanitization/sanitizer.js';

const SECRET = 'a-test-secret-key-of-32-bytes!!!';
const JSON_HEADERS = { 'Content-Type': 'application/json' };

const jsonRequest = (body: string, init: RequestInit = {}, url = 'http://localhost/api') =>
  new Request(url, { method: 'POST', body, headers: JSON_HEADERS, ...init });

/** Next.js'in NextURL sınıfı gibi: `clone()` yeni bir örnek döner. */
class NextURL extends URL {
  clone(): NextURL {
    return new NextURL(this.href);
  }
}

class NextRequestLike extends Request {
  #nextUrl: NextURL;

  constructor(request: Request) {
    super(request);
    this.#nextUrl = new NextURL(request.url);
  }

  get nextUrl(): NextURL {
    return this.#nextUrl;
  }
}

beforeEach(() => {
  globalCache.clear();
  vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe('F1 — nextUrl.clone() stays protected', () => {
  const url = "http://localhost/api?q=<script>alert(1)</script>ok&$where=1&extra=1&page=2";

  it('sanitizes the query of a cloned nextUrl', async () => {
    const wrapped = vibeShield(async (req: any) => {
      const clone = req.nextUrl.clone();
      const twice = clone.clone();
      return Response.json({ entries: [...clone.searchParams], href: clone.href, search: twice.search, text: String(twice) });
    });
    const result = await (await wrapped(new NextRequestLike(new Request(url)))).json();
    expect(result).toEqual({
      entries: [['q', 'ok'], ['extra', '1'], ['page', '2']],
      href: 'http://localhost/api?q=ok&extra=1&page=2',
      search: '?q=ok&extra=1&page=2',
      text: 'http://localhost/api?q=ok&extra=1&page=2',
    });
  });

  it('keeps the querySchema whitelist on a cloned nextUrl', async () => {
    const wrapped = vibeShield(async (req: any) => Response.json([...req.nextUrl.clone().searchParams]), {
      querySchema: { page: { type: 'number', min: 1 } },
    });
    expect(await (await wrapped(new NextRequestLike(new Request(url)))).json()).toEqual([['page', '2']]);
  });
});

describe('F2 — field encryption never builds a prototype from input', () => {
  const body = '{"name":"a","__proto__":{"admin":true},"nested":{"constructor":{"x":1},"prototype":1,"ssn":"1"}}';

  it('req.json() with crypto and sanitizeBody: false has no injected prototype', async () => {
    const wrapped = vibeShield(
      async (req: Request) => {
        const data: any = await req.json();
        return Response.json({
          admin: data.admin === undefined ? null : data.admin,
          keys: Object.keys(data),
          nestedKeys: Object.keys(data.nested),
          plainPrototype: Object.getPrototypeOf(data) === Object.prototype,
          encrypted: String(data.nested.ssn).startsWith('vs2:'),
        });
      },
      { crypto: { secretKey: SECRET, encryptFields: ['ssn'] }, security: { sanitizeBody: false } }
    );
    expect(await (await wrapped(jsonRequest(body))).json()).toEqual({
      admin: null,
      keys: ['name', 'nested'],
      nestedKeys: ['ssn'],
      plainPrototype: true,
      encrypted: true,
    });
    expect(({} as any).admin).toBeUndefined();
  });

  it('processCryptoFields skips prototype keys in both directions and bounds the depth', () => {
    const input = JSON.parse(body);
    const encrypted = processCryptoFields(input, ['ssn'], true, SECRET);
    expect(Object.keys(encrypted)).toEqual(['name', 'nested']);
    expect(encrypted.admin).toBeUndefined();
    // Çözme (yanıt) kipinde hiçbir anahtar atılmaz; anahtarlar veri olarak korunur, prototip değişmez.
    const decrypted = processCryptoFields(input, ['ssn'], false, SECRET);
    expect(Object.keys(decrypted)).toEqual(['name', '__proto__', 'nested']);
    expect(decrypted.admin).toBeUndefined();
    expect(Object.getPrototypeOf(decrypted)).toBe(Object.prototype);
    expect(({} as any).admin).toBeUndefined();
    let deep: any = 'x';
    for (let i = 0; i < 400; i++) deep = [deep];
    expect(() => processCryptoFields(deep, ['ssn'], true, SECRET)).toThrow(VibeShieldSanitizationError);
    let fine: any = 'x';
    for (let i = 0; i < 200; i++) fine = { n: fine };
    expect(processCryptoFields(fine, ['ssn'], true, SECRET)).toEqual(fine);
  });

  it('a too deeply nested body with crypto is a 400', async () => {
    const wrapped = vibeShield(async (req: Request) => Response.json(await req.json()), {
      crypto: { secretKey: SECRET, encryptFields: ['ssn'] },
      security: { sanitizeBody: false },
    });
    const response = await wrapped(jsonRequest('['.repeat(1000) + ']'.repeat(1000)));
    expect(response.status).toBe(400);
  });
});

describe('F3 — encryptFields without a usable secretKey fails at setup', () => {
  it.each([[''], [undefined], [null], [42], [Buffer.from('k')]])('secretKey %j throws', (secretKey) => {
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: secretKey as any, encryptFields: ['ssn'] } })).toThrow(
      /crypto\.secretKey/
    );
  });

  it('does not throw when there is nothing to encrypt, or the key is usable', () => {
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: '', encryptFields: [] } })).not.toThrow();
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: '' } })).not.toThrow();
    expect(() => vibeShield(async () => new Response(''), { crypto: { secretKey: SECRET, encryptFields: ['ssn'] } })).not.toThrow();
  });
});

describe('F4 — Express mode requires a JSON content type for a parsed body', () => {
  const schema = { name: { type: 'string' as const, required: true } };
  const run = (req: any) => {
    const res = { status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() };
    const next = vi.fn();
    validateRequest(schema)(req, res, next);
    return { res, next };
  };

  it.each([
    ['form-encoded', { 'content-type': 'application/x-www-form-urlencoded' }],
    ['text/plain', { 'content-type': 'text/plain' }],
    ['multipart', { 'content-type': 'multipart/form-data; boundary=x' }],
    ['no content type', {}],
  ])('rejects a pre-parsed %s body', (_name, headers) => {
    const { res, next } = run({ method: 'POST', headers, body: { name: 'a' }, params: {}, query: {} });
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors).toEqual([{ source: 'body', field: '', message: 'Content-Type must be application/json' }]);
  });

  it('does not throw on a frozen Express request', () => {
    const frozen = Object.freeze({ method: 'POST', headers: { 'content-type': 'application/json' }, body: { name: 'a' } });
    expect(run(frozen).next).toHaveBeenCalledTimes(1);
  });

  it('accepts JSON content types through headers or req.get()', () => {
    expect(run({ method: 'POST', headers: { 'content-type': 'Application/JSON; charset=utf-8' }, body: { name: 'a' } }).next).toHaveBeenCalledTimes(1);
    const viaGet = { method: 'POST', get: (name: string) => (name.toLowerCase() === 'content-type' ? 'application/vnd.api+json' : undefined), body: { name: 'a' } };
    expect(run(viaGet).next).toHaveBeenCalledTimes(1);
  });
});

describe('F5 — validation errors are capped', () => {
  const arraySchema = { v: { type: 'array' as const, elementSchema: { type: 'number' as const } } };

  it('stops collecting and stops walking after 100 errors', () => {
    const data = { v: new Array(500_000).fill('x') };
    const start = performance.now();
    const result = validateSchema(data, arraySchema);
    const elapsed = performance.now() - start;
    expect(result.valid).toBe(false);
    expect(result.errors).toHaveLength(MAX_VALIDATION_ERRORS + 1);
    expect(result.errors[100]).toEqual({ field: '', message: TOO_MANY_ERRORS });
    expect(result.sanitizedData).toBeUndefined();
    expect(elapsed).toBeLessThan(50);
  });

  it('caps unknown keys, repeated query values and free-form values', () => {
    const unknown = Object.fromEntries(Array.from({ length: 100_000 }, (_unused, index) => [`k${index}`, 1]));
    expect(validateSchema(unknown, { a: { type: 'string' } }).errors).toHaveLength(101);

    const pairs = Array.from({ length: 100_000 }, () => ['ids', 'x'] as const);
    expect(validateQueryPairs(pairs, { ids: { type: 'array', elementSchema: { type: 'number' } } }).errors).toHaveLength(101);

    expect(validateSchema({ o: new Array(100_000).fill(Infinity) }, { o: { type: 'array' } }).errors).toHaveLength(101);
  });

  it('a megabyte of wrong-typed items gets a small 400 from vibeShield', async () => {
    const wrapped = vibeShield(async () => new Response('ran'), { validationSchema: arraySchema });
    const response = await wrapped(jsonRequest(`{"v":[${'"x",'.repeat(250_000)}"x"]}`));
    const text = await response.text();
    expect(response.status).toBe(400);
    expect(text.length).toBeLessThan(20_000);
    expect(JSON.parse(text).errors).toHaveLength(101);
  });
});

describe('F6 — more framework control-flow digests are rethrown', () => {
  it.each(['DYNAMIC_SERVER_USAGE', 'BAILOUT_TO_CLIENT_SIDE_RENDERING'])('digest %s', async (digest) => {
    const error = Object.assign(new Error('dynamic'), { digest });
    const wrapped = vibeShield(async () => {
      throw error;
    });
    await expect(wrapped(new Request('http://localhost/api'))).rejects.toBe(error);
  });

  it('look-alike digests are still masked', async () => {
    for (const digest of ['DYNAMIC_SERVER_USAGE_X', 'dynamic_server_usage', '']) {
      const wrapped = vibeShield(async () => {
        throw Object.assign(new Error('x'), { digest });
      });
      expect((await wrapped(new Request('http://localhost/api'))).status).toBe(500);
    }
  });
});

describe('F7 — deceptive characters in url / email (full table in the shared vectors)', () => {
  it.each([
    ['url', 'http://\ud800'],
    ['url', 'http://a／b.com'],
    ['url', 'http://exa​mple.com'],
    ['url', 'http://h.com/‮'],
    ['email', 'a\ud800@b.co'],
    ['email', 'a‮@b.co'],
  ])('%s rejects %j', (format, value) => {
    expect(validateSchema({ v: value }, { v: { type: 'string', format: format as any } }).valid).toBe(false);
  });

  it('well-formed astral characters are still accepted', () => {
    expect(validateSchema({ v: 'https://example.com/😀' }, { v: { type: 'string', format: 'url' } }).valid).toBe(true);
    expect(validateSchema({ v: '😀@example.com' }, { v: { type: 'string', format: 'email' } }).valid).toBe(true);
  });
});

describe('F8 — submitted keys are not echoed twice and long paths are truncated', () => {
  it('a megabyte key gives a response under 1 KB', async () => {
    const wrapped = vibeShield(async () => new Response('ran'), { validationSchema: { a: { type: 'string' } } });
    const response = await wrapped(jsonRequest(JSON.stringify({ ['k'.repeat(1_000_000)]: 1 })));
    const text = await response.text();
    expect(text.length).toBeLessThan(1_000);
    expect(JSON.parse(text).errors).toEqual([{ source: 'body', field: `${'k'.repeat(100)}…`, message: 'Unknown field is not allowed' }]);
  });

  it('truncates by code points and never splits a surrogate pair', () => {
    const [error] = validateSchema({ ['😀'.repeat(150)]: 1 }, {}).errors;
    expect(error.field).toBe(`${'😀'.repeat(100)}…`);
    expect(validateSchema({ ['k'.repeat(100)]: 1 }, {}).errors[0].field).toBe('k'.repeat(100));
  });
});

describe('F9 — every json() call returns its own copy', () => {
  it('mutating one result does not change another or the clone', async () => {
    const wrapped = vibeShield(async (req: Request) => {
      const first: any = await req.json();
      first.role = 'admin';
      first.nested.list.push('injected');
      const second: any = await req.json();
      const cloned: any = await req.clone().json();
      return Response.json({ second, cloned, distinct: first !== second && second !== cloned && first.nested !== second.nested });
    });
    const result = await (await wrapped(jsonRequest('{"role":"user","nested":{"list":["a"]}}'))).json();
    expect(result).toEqual({
      second: { role: 'user', nested: { list: ['a'] } },
      cloned: { role: 'user', nested: { list: ['a'] } },
      distinct: true,
    });
  });

  it('also holds for the validated body', async () => {
    const wrapped = vibeShield(
      async (req: Request) => {
        const first: any = await req.json();
        first.tags.push('x');
        return Response.json(await req.json());
      },
      { validationSchema: { tags: { type: 'array', elementSchema: { type: 'string' } } } }
    );
    expect(await (await wrapped(jsonRequest('{"tags":["a"]}'))).json()).toEqual({ tags: ['a'] });
  });
});

describe('F10 — non-finite numbers are rejected everywhere', () => {
  it.each([Infinity, -Infinity, NaN])('%s inside free-form values', (value) => {
    expect(validateSchema({ m: { x: value } }, { m: { type: 'object' } }).errors).toEqual([{ field: 'm.x', message: 'Number must be finite' }]);
    expect(validateSchema({ m: [1, [value]] }, { m: { type: 'array' } }).errors).toEqual([{ field: 'm[1][0]', message: 'Number must be finite' }]);
    expect(validateSchema({ m: { a: [{ b: value }] } }, { m: { type: 'object' } }).errors).toEqual([{ field: 'm.a[0].b', message: 'Number must be finite' }]);
  });

  it('1e999 and a 400-digit integer in a request body never reach the handler', async () => {
    const handler = vi.fn(async () => new Response('ran'));
    const wrapped = vibeShield(handler, { validationSchema: { n: { type: 'number' }, m: { type: 'object' } } });

    const freeform = await wrapped(jsonRequest('{"m":{"x":1e999}}'));
    expect(freeform.status).toBe(400);
    expect((await freeform.json()).errors).toEqual([{ source: 'body', field: 'm.x', message: 'Number must be finite' }]);

    const huge = await wrapped(jsonRequest(`{"n":1${'0'.repeat(400)}}`));
    expect((await huge.json()).errors).toEqual([{ source: 'body', field: 'n', message: 'Expected type number, got Infinity' }]);
    expect(handler).not.toHaveBeenCalled();
  });
});

describe('F11 — query validation runs before the cache lookup', () => {
  it('an invalid query is not answered from the cache when the key ignores the query', async () => {
    let calls = 0;
    const wrapped = vibeShield(
      async () => {
        calls++;
        return new Response('fresh');
      },
      { cache: { enabled: true, keyGenerator: () => 'fixed-key' }, querySchema: { p: { type: 'number', min: 1 } } }
    );
    const first = await wrapped(new Request('http://localhost/api?p=1'));
    expect(first.status).toBe(200);
    await first.text(); // yanıt, istemci sonuna kadar okuyunca saklanır
    await new Promise((resolve) => setTimeout(resolve, 10));
    expect(await (await wrapped(new Request('http://localhost/api?p=2'))).text()).toBe('fresh');
    expect(calls).toBe(1); // ikinci yanıt önbellekten

    const invalid = await wrapped(new Request('http://localhost/api?p=notnum'));
    expect(invalid.status).toBe(400);
    expect((await invalid.json()).errors).toEqual([{ source: 'query', field: 'p', message: 'Expected type number, got string' }]);
  });
});

describe('P11 — a schema with a required field needs a body on every method but GET / HEAD / OPTIONS', () => {
  const required = { name: { type: 'string' as const, required: true } };
  const optional = { name: { type: 'string' as const } };
  const bodiless = (method: string) => new Request('http://localhost/api', { method });

  it('vibeShield', async () => {
    const handler = vi.fn(async () => new Response('ran'));
    const strict = vibeShield(handler, { validationSchema: required });
    for (const method of ['DELETE', 'PROPFIND', 'POST', 'PUT', 'PATCH']) {
      const response = await strict(bodiless(method));
      expect(response.status).toBe(400);
      expect((await response.json()).errors).toEqual([{ source: 'body', field: '', message: 'Request body must be valid JSON' }]);
    }
    expect(handler).not.toHaveBeenCalled();
    for (const method of ['GET', 'HEAD', 'OPTIONS']) expect((await strict(bodiless(method))).status).toBe(200);

    const lenient = vibeShield(async () => new Response('ran'), { validationSchema: optional });
    expect((await lenient(bodiless('DELETE'))).status).toBe(200);
    expect((await lenient(bodiless('POST'))).status).toBe(400);
  });

  it('validateRequest (Next.js and Express)', async () => {
    const next = validateRequest(required)(async () => new Response('ran'));
    expect((await next(bodiless('DELETE'))).status).toBe(400);
    expect((await next(bodiless('GET'))).status).toBe(200);
    expect((await validateRequest(optional)(async () => new Response('ran'))(bodiless('DELETE'))).status).toBe(200);

    const express = (method: string, schema: any) => {
      const res = { status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() };
      const nextFn = vi.fn();
      validateRequest(schema)({ method, headers: {}, params: {}, query: {} }, res, nextFn);
      return nextFn.mock.calls.length === 1 ? 200 : res.status.mock.calls[0][0];
    };
    expect(express('DELETE', required)).toBe(400);
    expect(express('GET', required)).toBe(200);
    expect(express('DELETE', optional)).toBe(200);
  });
});
