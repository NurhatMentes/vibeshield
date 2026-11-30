import { describe, it, expect, vi } from 'vitest';
import { validateRequest } from '../src/adapters/http/request-validator.js';
import { VibeShieldSchemaError } from '../src/core/validation/schema-validator.js';
import { isJsonContentType, pairsToRecord } from '../src/core/validation/request-validation.js';

const post = (url: string, body: string, contentType: string | null = 'application/json', method = 'POST') =>
  new Request(url, { method, body, headers: contentType ? { 'Content-Type': contentType } : {} });

const mockRes = () => ({ status: vi.fn().mockReturnThis(), json: vi.fn().mockReturnThis() });

describe('validateRequest — Next.js wrapper fails closed (A13)', () => {
  const schema = { name: { type: 'string' as const }, role: { type: 'string' as const } };

  const run = async (req: Request, ctx?: any) => {
    const handler = vi.fn(async (_req: Request, _ctx: any) => new Response('handler-ran'));
    const response = await validateRequest(schema)(handler)(req, ctx);
    return { response, handler };
  };

  it('rejects malformed JSON instead of validating {}', async () => {
    const { response, handler } = await run(post('https://x.test/api', '{"name": "a", "role":"admin"'));
    expect(response.status).toBe(400);
    expect(handler).not.toHaveBeenCalled();
    expect(await response.json()).toEqual({
      status: 'error',
      error: 'Bad Request',
      message: 'Schema validation failed',
      errors: [{ source: 'body', field: '', message: 'Request body must be valid JSON' }],
    });
  });

  it.each([
    ['null', 'null'],
    ['an array', '[1,2]'],
    ['a string', '"x"'],
    ['a number', '5'],
  ])('rejects a body that is %s', async (_name, body) => {
    const { response, handler } = await run(post('https://x.test/api', body));
    expect(response.status).toBe(400);
    expect((await response.json()).errors[0].message).toBe('Root data must be an object');
    expect(handler).not.toHaveBeenCalled();
  });

  it('rejects an already consumed body', async () => {
    const req = post('https://x.test/api', '{"name":"a"}');
    await req.text();
    const { response, handler } = await run(req);
    expect(response.status).toBe(400);
    expect(handler).not.toHaveBeenCalled();
  });

  it('rejects a missing body on POST / PUT / PATCH', async () => {
    for (const method of ['POST', 'PUT', 'PATCH']) {
      const { response, handler } = await run(new Request('https://x.test/api', { method }));
      expect(response.status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
    }
  });

  it.each(['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data; boundary=x', null])(
    'rejects content type %s',
    async (contentType) => {
      const { response, handler } = await run(post('https://x.test/api', '{"name":"a"}', contentType));
      expect(response.status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
    }
  );

  it.each(['application/json', 'Application/JSON', 'application/json; charset=utf-8', 'application/vnd.api+json', 'APPLICATION/LD+JSON'])(
    'accepts content type %s',
    async (contentType) => {
      const { response, handler } = await run(post('https://x.test/api', '{"name":"a"}', contentType));
      expect(response.status).toBe(200);
      expect(handler).toHaveBeenCalledTimes(1);
    }
  );

  it('leaves the body readable for the handler', async () => {
    const handler = async (req: Request, ctx: any) => Response.json({ raw: await req.text(), validated: ctx.validated.body });
    const response = await validateRequest(schema)(handler)(post('https://x.test/api', '{"name":"a"}'));
    expect(await response.json()).toEqual({ raw: '{"name":"a"}', validated: { name: 'a' } });
  });

  it('never echoes submitted values in the 400 response (A15)', async () => {
    const strict = { password: { type: 'string' as const, min: 12 }, ssn: { type: 'string' as const, pattern: /^\d{9}$/ } };
    const response = await validateRequest(strict)(async () => new Response('x'))(
      post('https://x.test/api', JSON.stringify({ password: 'hunter2', ssn: '123-45-6789', token: 'tok_live_abc' }))
    );
    const text = await response.text();
    expect(response.status).toBe(400);
    for (const secret of ['hunter2', '123-45-6789', 'tok_live_abc']) expect(text).not.toContain(secret);
    expect(JSON.parse(text).errors.map((error: any) => Object.keys(error).sort())).toEqual([
      ['field', 'message', 'source'],
      ['field', 'message', 'source'],
      ['field', 'message', 'source'],
    ]);
  });
});

describe('validateRequest — sources are validated separately (A14)', () => {
  const schemas = {
    params: { id: { type: 'number' as const, required: true } },
    query: { token: { type: 'string' as const, required: true }, page: { type: 'number' as const, min: 1 } },
    body: { id: { type: 'string' as const }, title: { type: 'string' as const, required: true } },
  };

  it('Next.js: a body field cannot shadow a route param or satisfy a query rule', async () => {
    const handler = vi.fn(async (_req: Request, ctx: any) => Response.json(ctx.validated));
    const wrapped = validateRequest(schemas)(handler);

    const ok = await wrapped(post('https://x.test/items/42?token=t&page=2', '{"id":"1","title":"x"}'), { params: { id: '42' } });
    expect(ok.status).toBe(200);
    expect(await ok.json()).toEqual({
      params: { id: 42 },
      query: { token: 't', page: 2 },
      body: { id: '1', title: 'x' },
    });

    // `token` yalnızca gövdede: sorgu kuralını karşılamaz, gövdede de bilinmeyen alandır.
    const shadow = await wrapped(post('https://x.test/items/42', '{"token":"t","title":"x"}'), { params: { id: '42' } });
    expect(shadow.status).toBe(400);
    expect((await shadow.json()).errors).toEqual([
      { source: 'query', field: 'token', message: 'Field is required' },
      { source: 'body', field: 'token', message: 'Unknown field is not allowed' },
    ]);
  });

  it('Next.js: awaits Promise params (Next.js 15) and reports their errors under "params"', async () => {
    const wrapped = validateRequest(schemas)(async (_req: Request, ctx: any) => Response.json(ctx.validated.params));
    const bad = await wrapped(post('https://x.test/items/abc?token=t', '{"title":"x"}'), { params: Promise.resolve({ id: 'abc' }) });
    expect(bad.status).toBe(400);
    expect((await bad.json()).errors).toEqual([{ source: 'params', field: 'id', message: 'Expected type number, got string' }]);

    const good = await wrapped(post('https://x.test/items/7?token=t', '{"title":"x"}'), { params: Promise.resolve({ id: '7' }) });
    expect(await good.json()).toEqual({ id: 7 });
  });

  it('Next.js: a repeated query key is not silently reduced to the last value', async () => {
    const wrapped = validateRequest({ query: { a: { type: 'string' as const } } })(async () => new Response('ok'));
    const response = await wrapped(new Request('https://x.test/?a=1&a=2'));
    expect(response.status).toBe(400);
    expect((await response.json()).errors).toEqual([{ source: 'query', field: 'a', message: 'Expected type string, got array' }]);
  });

  it('Express: params, query and body stay separate', () => {
    const req: any = { method: 'POST', headers: { 'content-type': 'application/json' }, params: { id: '42' }, query: { token: 't', utm_source: 'news' }, body: { id: '1', title: ' x ' } };
    const res = mockRes();
    const next = vi.fn();
    validateRequest(schemas)(req, res, next);

    expect(next).toHaveBeenCalledTimes(1);
    expect(req.validated).toEqual({ params: { id: 42 }, query: { token: 't' }, body: { id: '1', title: ' x ' } });
    expect(req.sanitizedBody).toEqual({ id: '1', title: ' x ' });
    expect(req.body).toEqual({ id: '1', title: ' x ' });
    // rota parametresi gövdeden etkilenmez
    expect(req.params.id).toBe('42');
  });

  it('Express: required query value present only in the body is rejected', () => {
    const req: any = { method: 'POST', headers: { 'content-type': 'application/json' }, params: { id: '42' }, query: {}, body: { token: 't', title: 'x' } };
    const res = mockRes();
    const next = vi.fn();
    validateRequest(schemas)(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json.mock.calls[0][0].errors.map((error: any) => `${error.source}.${error.field}`)).toEqual(['query.token', 'body.token']);
  });

  it('plain validateRequest(schema) validates the body only and ignores params and query', () => {
    const req: any = { method: 'POST', headers: { 'content-type': 'application/json' }, params: { id: '42' }, query: { id: '7', anything: 'x' }, body: { id: 1 } };
    const res = mockRes();
    const next = vi.fn();
    validateRequest({ id: { type: 'number' as const, required: true } })(req, res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(req.body).toEqual({ id: 1 });
    expect(req.validated).toEqual({ body: { id: 1 } });
  });

  it('Express: a POST without a parsed body is rejected', () => {
    const req: any = { method: 'POST', params: {}, query: {} };
    const res = mockRes();
    const next = vi.fn();
    validateRequest({ id: { type: 'number' as const } })(req, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
  });

  it('a body schema with a field called "body" is still a body schema', async () => {
    const wrapped = validateRequest({ body: { type: 'string' as const, required: true } })(async (_req: Request, ctx: any) => Response.json(ctx.validated));
    const response = await wrapped(post('https://x.test/', '{"body":"hello"}'));
    expect(await response.json()).toEqual({ body: { body: 'hello' } });
  });

  it('throws at setup for an unenforceable schema', () => {
    expect(() => validateRequest({ v: { type: 'integer' as any } })).toThrow(VibeShieldSchemaError);
    expect(() => validateRequest({ query: { v: { type: 'string', format: 'slug' as any } } })).toThrow(VibeShieldSchemaError);
  });
});

describe('validateRequest — robustness (A32)', () => {
  const schema = { name: { type: 'string' as const, required: true, trim: true } };

  it('(a) works with a frozen request object', async () => {
    const req: any = Object.freeze({
      method: 'POST',
      url: 'https://x.test/api',
      headers: new Headers({ 'content-type': 'application/json' }),
      clone: () => ({ text: async () => '{"name":" a "}' }),
    });
    const handler = vi.fn(async (_req: any, ctx: any) => Response.json(ctx.validated.body));
    const response = await validateRequest(schema)(handler)(req);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ name: 'a' });
  });

  it('(b) reads the query of a relative URL', async () => {
    const req: any = { method: 'GET', url: '/relative?id=1', headers: new Headers(), clone: () => ({ text: async () => '' }) };
    const wrapped = validateRequest({ query: { id: { type: 'number' as const, required: true } } })(async (_req: any, ctx: any) =>
      Response.json(ctx.validated.query)
    );
    const response = await wrapped(req);
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ id: 1 });
  });

  it('(c) drops query parameters and route params that are not in the schema instead of rejecting', async () => {
    const wrapped = validateRequest({ query: { page: { type: 'number' as const } }, params: { id: { type: 'string' as const } } })(
      async (_req: Request, ctx: any) => Response.json(ctx.validated)
    );
    const response = await wrapped(new Request('https://x.test/a?utm_source=news&page=3'), { params: { id: 'a', slug: 'extra' } });
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ params: { id: 'a' }, query: { page: 3 } });
  });

  it('(d) Express: validated query values are available without a body', () => {
    const req: any = { method: 'GET', params: {}, query: { q: '  shoes  ', page: '2' } };
    const res = mockRes();
    const next = vi.fn();
    validateRequest({ query: { q: { type: 'string' as const, trim: true }, page: { type: 'number' as const } } })(req, res, next);
    expect(next).toHaveBeenCalledTimes(1);
    expect(req.validated.query).toEqual({ q: 'shoes', page: 2 });
  });

  it('passes extra handler arguments and the original context through', async () => {
    const handler = vi.fn(async (_req: Request, ctx: any) => Response.json({ keep: ctx.keep, validated: ctx.validated }));
    const response = await validateRequest(schema)(handler)(post('https://x.test/', '{"name":"n"}'), { keep: 1 });
    expect(await response.json()).toEqual({ keep: 1, validated: { body: { name: 'n' } } });
  });
});

describe('request-validation helpers', () => {
  it('isJsonContentType is case-insensitive and accepts +json', () => {
    for (const value of ['application/json', 'Application/JSON', ' application/json ;charset=UTF-8', 'application/vnd.api+json', 'application/problem+JSON',
      // çatıların JSON saydığı her alt tip (gevşek kural)
      'application/a+b+json', 'application/*+json', 'application/x y+json', 'application/+json']) {
      expect(isJsonContentType(value)).toBe(true);
    }
    for (const value of ['', null, undefined, 'text/json', 'application/jsonp', 'application/json-seq', 'text/plain; application/json', 'application/x-www-form-urlencoded', 'text/x+json', 'application/json+xml', 'application/']) {
      expect(isJsonContentType(value as any)).toBe(false);
    }
  });

  it('pairsToRecord keeps every repeated value and treats __proto__ as data', () => {
    const record = pairsToRecord([['a', '1'], ['a', '2'], ['a', '3'], ['__proto__', 'x'], ['b', '']]);
    expect(Object.keys(record)).toEqual(['a', '__proto__', 'b']);
    expect(record.a).toEqual(['1', '2', '3']);
    expect(record.b).toBe('');
    expect(({} as any).x).toBeUndefined();
  });
});
