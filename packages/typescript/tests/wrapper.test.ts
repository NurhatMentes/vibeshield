import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { vibeShield } from '../src/adapters/next/wrapper.js';
import { globalCache } from '../src/core/cache/cache.js';

describe('VibeShield Core Wrapper (Module A)', () => {
  beforeEach(() => {
    globalCache.clear();
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should pass through responses from a valid handler', async () => {
    const handler = () => new Response('ok', { status: 200 });
    const wrapped = vibeShield(handler);

    const req = new Request('http://localhost:3000/api/users');
    const response = await wrapped(req);

    expect(response.status).toBe(200);
    expect(await response.text()).toBe('ok');
  });

  it('should intercept and sanitize request JSON body', async () => {
    const handler = async (req: Request) => {
      const body = await req.json();
      return Response.json(body);
    };

    const wrapped = vibeShield(handler);

    // SQLi and XSS payloads in body
    const bodyPayload = {
      username: "<script>alert(1)</script>admin",
      query: "1' OR 1=1 --",
      $where: "malicious code" // NoSQL operator key
    };

    const req = new Request('http://localhost:3000/api/login', {
      method: 'POST',
      body: JSON.stringify(bodyPayload),
      headers: { 'Content-Type': 'application/json' }
    });

    const response = await wrapped(req);
    const result = await response.json();

    expect(result.username).toBe('admin'); // tag stripped
    expect(result.query).toBe("1' OR 1=1 --"); // text is not rewritten: SQL safety comes from parameterized queries
    expect(result.$where).toBeUndefined(); // MongoDB dollar-operator key removed
  });

  it('should intercept and sanitize request URL searchParams', async () => {
    const handler = (req: Request) => {
      const url = new URL(req.url);
      return Response.json({
        user: url.searchParams.get('user'),
        id: url.searchParams.get('id')
      });
    };

    const wrapped = vibeShield(handler);

    const req = new Request('http://localhost:3000/api/users?user=<script>alert(1)</script>john&id=1\' or 1=1');
    const response = await wrapped(req);
    const result = await response.json();

    expect(result.user).toBe('john'); // tag stripped
    expect(result.id).toBe("1' or 1=1"); // text is not rewritten
  });

  it('should sanitize Next.js 13/14 dynamic context parameters (plain object)', async () => {
    const handler = (req: Request, ctx: any) => {
      return Response.json(ctx.params);
    };

    const wrapped = vibeShield(handler);

    const req = new Request('http://localhost:3000/api/users');
    const context = {
      params: {
        userId: "<img src=x onerror=alert(1)>123",
        role: "admin"
      }
    };

    const response = await wrapped(req, context);
    const params = await response.json();

    expect(params.userId).toBe('123'); // XSS tag stripped
    expect(params.role).toBe('admin');
  });

  it('should sanitize Next.js 15 dynamic context parameters (Promise)', async () => {
    const handler = async (req: Request, ctx: any) => {
      const params = await ctx.params;
      return Response.json(params);
    };

    const wrapped = vibeShield(handler);

    const req = new Request('http://localhost:3000/api/users');
    const context = {
      params: Promise.resolve({
        userId: "5' OR '1'='1",
        $operator: "should be stripped"
      })
    };

    const response = await wrapped(req, context);
    const params = await response.json();

    expect(params.userId).toBe("5' OR '1'='1"); // text is not rewritten
    expect(params.$operator).toBeUndefined(); // Mongo operator stripped
  });

  it('should cache GET requests and serve them on cache hit', async () => {
    let callCount = 0;
    const handler = () => {
      callCount++;
      return new Response(`count: ${callCount}`, { status: 200 });
    };

    // Enable cache
    const wrapped = vibeShield(handler, { cache: { enabled: true, ttl: 10 } });

    const req1 = new Request('http://localhost:3000/api/users', { method: 'GET' });
    const response1 = await wrapped(req1);
    expect(await response1.text()).toBe('count: 1');

    // Yield control to let the non-blocking background cache serialization finish
    await new Promise(resolve => setTimeout(resolve, 10));

    // Second call should return cached response, handler is not called again
    const req2 = new Request('http://localhost:3000/api/users', { method: 'GET' });
    const response2 = await wrapped(req2);
    expect(await response2.text()).toBe('count: 1');
    expect(callCount).toBe(1);
  });

  it('should serve the same cache entry when the same query parameters arrive in another order', async () => {
    let callCount = 0;
    const handler = () => {
      callCount++;
      return new Response(`count: ${callCount}`, { status: 200 });
    };

    const wrapped = vibeShield(handler, { cache: { enabled: true, ttl: 10 } });

    const req1 = new Request('http://localhost:3000/api/users?b=2&a=1', { method: 'GET' });
    const response1 = await wrapped(req1);
    expect(await response1.text()).toBe('count: 1');

    await new Promise(resolve => setTimeout(resolve, 10));

    const req2 = new Request('http://localhost:3000/api/users?a=1&b=2', { method: 'GET' });
    const response2 = await wrapped(req2);
    expect(await response2.text()).toBe('count: 1');
    expect(callCount).toBe(1);
  });

  it('should not cache POST requests', async () => {
    let callCount = 0;
    const handler = () => {
      callCount++;
      return new Response(`count: ${callCount}`, { status: 200 });
    };

    const wrapped = vibeShield(handler, { cache: { enabled: true, ttl: 10 } });

    const req1 = new Request('http://localhost:3000/api/users', { method: 'POST' });
    const response1 = await wrapped(req1);
    expect(await response1.text()).toBe('count: 1');

    const req2 = new Request('http://localhost:3000/api/users', { method: 'POST' });
    const response2 = await wrapped(req2);
    expect(await response2.text()).toBe('count: 2');
    expect(callCount).toBe(2);
  });

  it('should intercept unhandled errors and return a masked error response', async () => {
    const handler = () => {
      throw new Error('Fatal DB crash!');
    };

    const wrapped = vibeShield(handler);

    const req = new Request('http://localhost:3000/api/users');
    const response = await wrapped(req);

    expect(response.status).toBe(500);
    const body = await response.json();
    expect(body.error).toBe('Internal Server Error');
    expect(body.message).toContain('VS-');
    expect(body.message).not.toContain('Fatal DB crash!');
  });

  // ---------------------------------------------------------------------------
  // Validation engine (W-02, W-10, A10, R1, R2, R3)
  // ---------------------------------------------------------------------------
  describe('validationSchema — one strict engine, fail closed', () => {
    const json = (body: unknown, init: RequestInit = {}) =>
      new Request('http://localhost/api/users', {
        method: 'POST',
        body: typeof body === 'string' ? body : JSON.stringify(body),
        headers: { 'Content-Type': 'application/json' },
        ...init,
      });

    const guarded = (schema: any, extra: any = {}) => {
      const handler = vi.fn(async (req: Request) => Response.json({ received: await req.json() }));
      return { handler, wrapped: vibeShield(handler, { validationSchema: schema, ...extra }) };
    };

    it('enforces every declared rule (W-10 / A10 / R2)', async () => {
      const { handler, wrapped } = guarded({
        role: { type: 'string', enum: ['user'] },
        id: { type: 'string', format: 'uuid' },
        code: { type: 'string', pattern: /^\d+$/ },
        note: { type: 'string', allowNull: false },
        name: { type: 'string', trim: true, min: 3 },
      });
      const response = await wrapped(json({ role: 'admin', id: 'not-a-uuid', code: 'abc', note: null, name: '        ' }));
      expect(response.status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
      expect(await response.json()).toEqual({
        status: 'error',
        error: 'Bad Request',
        message: 'Schema validation failed',
        errors: [
          { source: 'body', field: 'role', message: 'Value must be one of: [user]' },
          { source: 'body', field: 'id', message: 'Invalid uuid format' },
          { source: 'body', field: 'code', message: 'Value does not match pattern' },
          { source: 'body', field: 'note', message: 'Value cannot be null' },
          { source: 'body', field: 'name', message: 'Length must be at least 3' },
        ],
      });
    });

    it('rejects unknown fields and never passes them to the handler (R2)', async () => {
      const { handler, wrapped } = guarded({ email: { type: 'string', format: 'email', required: true } });
      const response = await wrapped(json({ email: 'a@b.co', isAdmin: true }));
      expect(response.status).toBe(400);
      expect((await response.json()).errors).toEqual([{ source: 'body', field: 'isAdmin', message: 'Unknown field is not allowed' }]);
      expect(handler).not.toHaveBeenCalled();
    });

    it('hands the validated, trimmed data to req.json()', async () => {
      const { wrapped } = guarded({ name: { type: 'string', trim: true }, tags: { type: 'array', elementSchema: { type: 'string' } } });
      const response = await wrapped(json({ name: '  <b>Ada</b>  ', tags: ['a'] }));
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ received: { name: 'Ada', tags: ['a'] } });
    });

    it.each([
      ['a form body', 'age=notnum', { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } }],
      ['malformed JSON', '{"age":"notnum",}', {}],
      ['plain text', 'not json', { headers: { 'Content-Type': 'text/plain' } }],
      ['JSON sent as text/plain', '{"age":5}', { headers: { 'Content-Type': 'text/plain' } }],
      ['an invalid body on DELETE', '{"age":"notnum"}', { method: 'DELETE' }],
      ['a JSON array', '[1]', {}],
      ['a JSON null', 'null', {}],
    ])('answers 400 for %s and does not run the handler (W-02 / R3)', async (_name, body, init) => {
      const { handler, wrapped } = guarded({ age: { type: 'number', required: true } });
      const response = await wrapped(json(body, init as RequestInit));
      expect(response.status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
    });

    it('answers 400 for a missing body on POST and for an already consumed body', async () => {
      const { handler, wrapped } = guarded({ age: { type: 'number' } });
      expect((await wrapped(new Request('http://localhost/api', { method: 'POST' }))).status).toBe(400);

      const consumed = json({ age: 5 });
      await consumed.text();
      expect((await wrapped(consumed)).status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
    });

    it('validates any method that carries a body and skips bodiless GET', async () => {
      const { handler, wrapped } = guarded({ age: { type: 'number', required: true } });
      expect((await wrapped(json({ age: 5 }, { method: 'DELETE' }))).status).toBe(200);
      expect((await wrapped(json({ age: 5 }, { method: 'PUT' }))).status).toBe(200);
      expect(handler).toHaveBeenCalledTimes(2);

      const bodiless = vibeShield(async () => new Response('ok'), { validationSchema: { age: { type: 'number', required: true } } });
      expect((await bodiless(new Request('http://localhost/api'))).status).toBe(200);
      // zorunlu alanı olmayan şema gövdesiz DELETE'i engellemez (zorunlu alan varsa 400: aşağıdaki P11 testi)
      const optional = vibeShield(async () => new Response('ok'), { validationSchema: { age: { type: 'number' } } });
      expect((await optional(new Request('http://localhost/api', { method: 'DELETE' }))).status).toBe(200);
    });

    it.each(['Application/JSON', 'application/vnd.api+json', 'application/json; charset=utf-8'])('accepts content type %s', async (contentType) => {
      const { wrapped } = guarded({ age: { type: 'number', required: true } });
      expect((await wrapped(json({ age: 5 }, { headers: { 'Content-Type': contentType } }))).status).toBe(200);
      expect((await wrapped(json({ age: 'x' }, { headers: { 'Content-Type': contentType } }))).status).toBe(400);
    });

    it('validates after sanitizing (G-07) and before encrypting', async () => {
      const seen: any[] = [];
      const wrapped = vibeShield(
        async (req: Request) => {
          const body = await req.json();
          seen.push(body);
          return Response.json(body);
        },
        {
          validationSchema: { name: { type: 'string', max: 5 }, ssn: { type: 'string', max: 11 } },
          crypto: { secretKey: 'a-test-secret-key-of-32-bytes!!!', encryptFields: ['ssn'] },
        }
      );
      const response = await wrapped(json({ name: "a'b'c", ssn: '123-45-6789' }));
      expect(response.status).toBe(200);
      // işleyici şifreli değeri görür (11 karakterden uzun), şema ise düz metne uygulanmıştır
      expect(seen[0].name).toBe("a'b'c");
      expect(seen[0].ssn).not.toBe('123-45-6789');
      expect(seen[0].ssn.length).toBeGreaterThan(11);
      expect(await response.json()).toEqual({ name: "a'b'c", ssn: '123-45-6789' });
    });

    it('the email check is linear on hostile input (A11)', async () => {
      const { wrapped } = guarded({ email: { type: 'string', format: 'email' } });
      const hostile = json({ email: `a@${'.'.repeat(100_000)}@` });
      const start = performance.now();
      const response = await wrapped(hostile);
      expect(performance.now() - start).toBeLessThan(250);
      expect(response.status).toBe(400);
    });

    it('never echoes submitted values (A15)', async () => {
      const { wrapped } = guarded({ password: { type: 'string', min: 12 } });
      const text = await (await wrapped(json({ password: 'hunter2', apiKey: 'sk_live_123' }))).text();
      expect(text).not.toContain('hunter2');
      expect(text).not.toContain('sk_live_123');
    });

    it('throws at setup for a schema that cannot be enforced (A23)', () => {
      expect(() => vibeShield(async () => new Response(''), { validationSchema: { n: { type: 'integer' as any } } })).toThrow(/unknown type/);
      expect(() => vibeShield(async () => new Response(''), { querySchema: { n: { type: 'string', format: 'slug' as any } } })).toThrow(/unknown format/);
    });

    it('works with sanitizeBody: false and leaves the body readable (W-09)', async () => {
      const handler = async (req: Request) => Response.json({ json: await req.json(), text: await req.text() });
      const wrapped = vibeShield(handler, { validationSchema: { age: { type: 'number', required: true } }, security: { sanitizeBody: false } });
      const response = await wrapped(json({ age: 5 }));
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ json: { age: 5 }, text: '{"age":5}' });
    });

    it('logs the 400 in the audit log', async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      const { wrapped } = guarded({ age: { type: 'number' } }, { logging: { audit: true } });
      await wrapped(json({ age: 'x' }));
      expect(log.mock.calls[0][0]).toContain('Status: 400');
    });
  });

  describe('querySchema — query validation for every method (R1)', () => {
    const querySchema = { page: { type: 'number', min: 1 }, limit: { type: 'number', min: 1, max: 100 }, active: { type: 'boolean' } } as const;
    // vi.fn kullanılmaz: dosyadaki `restoreAllMocks` gövdesini sıfırlardı.
    let calls = 0;
    const wrapped = vibeShield(
      async (req: Request) => {
        calls++;
        return Response.json({ url: req.url, page: new URL(req.url).searchParams.get('page') });
      },
      { querySchema: querySchema as any }
    );

    beforeEach(() => {
      calls = 0;
    });

    it('rejects out-of-range and non-numeric values on GET', async () => {
      const response = await wrapped(new Request('http://localhost/api/users?page=-5&limit=99999'));
      expect(response.status).toBe(400);
      expect((await response.json()).errors).toEqual([
        { source: 'query', field: 'page', message: 'Value must be at least 1' },
        { source: 'query', field: 'limit', message: 'Value must be at most 100' },
      ]);
      expect((await wrapped(new Request('http://localhost/api/users?page=abc'))).status).toBe(400);
      expect((await wrapped(new Request('http://localhost/api/users?active=yes'))).status).toBe(400);
      expect(calls).toBe(0);
    });

    it('coerces string values and removes parameters that are not in the schema', async () => {
      const response = await wrapped(new Request('http://localhost/api/users?utm_source=news&page=2&limit=10&active=true'));
      expect(response.status).toBe(200);
      expect(await response.json()).toEqual({ url: 'http://localhost/api/users?page=2&limit=10&active=true', page: '2' });
    });

    it('applies to every method and is independent of validationSchema', async () => {
      for (const method of ['POST', 'DELETE', 'PUT']) {
        expect((await wrapped(new Request('http://localhost/api/users?page=0', { method }))).status).toBe(400);
      }
      const both = vibeShield(async (req: Request) => Response.json(await req.json()), {
        querySchema: querySchema as any,
        validationSchema: { page: { type: 'string' } },
      });
      const request = (query: string) =>
        new Request(`http://localhost/api/users${query}`, { method: 'POST', body: '{"page":"body-value"}', headers: { 'Content-Type': 'application/json' } });
      // gövdedeki `page`, sorgudaki `page` kuralını karşılamaz ya da gölgelemez
      expect((await both(request('?page=0'))).status).toBe(400);
      const ok = await both(request('?page=3'));
      expect(await ok.json()).toEqual({ page: 'body-value' });
    });

    it('validationSchema alone does not validate the query', async () => {
      const bodyOnly = vibeShield(async () => new Response('handler-ran'), { validationSchema: { page: { type: 'number', min: 1 } } });
      const response = await bodyOnly(new Request('http://localhost/api/users?page=-5'));
      expect(await response.text()).toBe('handler-ran');
    });

    it('a repeated key for a scalar parameter is rejected', async () => {
      expect((await wrapped(new Request('http://localhost/api/users?page=1&page=2'))).status).toBe(400);
    });

    it('exposes the same validated query through nextUrl', async () => {
      const req = withNextUrl(new Request('http://localhost/api/users?x=1&page=2'));
      const seen = vibeShield(async (r: any) => Response.json({ search: r.nextUrl.search, all: [...r.nextUrl.searchParams] }), { querySchema: querySchema as any });
      expect(await (await seen(req)).json()).toEqual({ search: '?page=2', all: [['page', '2']] });
    });
  });

  // ---------------------------------------------------------------------------
  // Request proxy (W-03, W-06, W-07, W-09, W-12)
  // ---------------------------------------------------------------------------
  describe('request proxy', () => {
    const hostileJson = '{"name":"O\'Brien <b>x</b>","n":1,"$where":"x","q":"<script>alert(1)</script>\' OR 1=1 --"}';
    const hostile = () =>
      new Request('http://localhost/api', { method: 'POST', body: hostileJson, headers: { 'Content-Type': 'application/json' } });

    it('req.text() returns the raw body unmodified, for every sanitizer mode (W-03)', async () => {
      for (const security of [undefined, { xss: 'escape' as const, sql: 'escape' as const }]) {
        const wrapped = vibeShield(async (req: Request) => new Response(await req.text()), { security });
        const text = await (await wrapped(hostile())).text();
        expect(text).toBe(hostileJson);
        expect(JSON.parse(text).name).toBe("O'Brien <b>x</b>");
      }
    });

    it('a webhook signature over the raw body verifies', async () => {
      const { createHmac } = await import('node:crypto');
      const secret = 'whsec_test';
      const payload = '{"id":"evt_1","amount":10.50,"name":"Zoë <3"}';
      const signature = createHmac('sha256', secret).update(payload).digest('hex');
      const wrapped = vibeShield(async (req: Request) => {
        const raw = await req.text();
        const expected = createHmac('sha256', secret).update(raw).digest('hex');
        return Response.json({ verified: expected === req.headers.get('x-signature'), parsed: await req.json() });
      });
      const response = await wrapped(
        new Request('http://localhost/webhook', { method: 'POST', body: payload, headers: { 'Content-Type': 'application/json', 'x-signature': signature } })
      );
      expect(await response.json()).toEqual({ verified: true, parsed: { id: 'evt_1', amount: 10.5, name: 'Zoë <3' } });
    });

    it('json() and text() can be read in any order and repeatedly', async () => {
      const wrapped = vibeShield(async (req: Request) => {
        const first = await req.json();
        const text = await req.text();
        const second = await req.json();
        return Response.json({ same: JSON.stringify(first) === JSON.stringify(second), text, bodyUsed: req.bodyUsed });
      });
      expect(await (await wrapped(hostile())).json()).toEqual({ same: true, text: hostileJson, bodyUsed: false });
    });

    it('req.clone() returns an equally protected request (W-06)', async () => {
      const wrapped = vibeShield(async (req: Request) => {
        const clone = req.clone();
        const nested = clone.clone();
        return Response.json({ clone: await clone.json(), nested: await nested.json(), url: clone.url, original: await req.json() });
      });
      const response = await wrapped(
        new Request('http://localhost/api?q=<script>x</script>ok&$where=1', { method: 'POST', body: hostileJson, headers: { 'Content-Type': 'application/json' } })
      );
      const clean = { name: "O'Brien x", n: 1, q: "' OR 1=1 --" };
      expect(await response.json()).toEqual({ clone: clean, nested: clean, url: 'http://localhost/api?q=ok', original: clean });
    });

    it('a clone also returns the validated body and keeps instanceof Request', async () => {
      const wrapped = vibeShield(
        async (req: Request) => {
          const clone = req.clone();
          return Response.json({ body: await clone.json(), isRequest: clone instanceof Request, method: clone.method });
        },
        { validationSchema: { name: { type: 'string', trim: true } } }
      );
      const response = await wrapped(new Request('http://localhost/api', { method: 'POST', body: '{"name":"  a  "}', headers: { 'Content-Type': 'application/json' } }));
      expect(await response.json()).toEqual({ body: { name: 'a' }, isRequest: true, method: 'POST' });
    });

    it('arrayBuffer() exposes the raw bytes (documented raw accessor)', async () => {
      const wrapped = vibeShield(async (req: Request) => new Response(new TextDecoder().decode(await req.arrayBuffer())));
      expect(await (await wrapped(hostile())).text()).toBe(hostileJson);
    });

    it('formData() filters keys like JSON keys and sanitizes values and file names (W-12)', async () => {
      const form = new FormData();
      form.append('name', "<b>Ada</b> O'Brien");
      form.append('$where', 'x');
      form.append('user[$ne]', 'x');
      form.append('__proto__', 'x');
      form.append("<b>k'--", 'x');
      form.append('password', '<b>p@ss</b>');
      form.append('multi', 'a');
      form.append('multi', '<i>b</i>');
      form.append('file', new File(['<b>raw bytes</b>'], "<img src=x onerror=1>'.txt", { type: 'text/plain' }));
      form.append('$file', new File(['x'], 'x.txt'));

      const wrapped = vibeShield(async (req: Request) => {
        const data = await req.formData();
        const file = data.get('file') as File;
        return Response.json({
          keys: [...data.keys()],
          name: data.get('name'),
          password: data.get('password'),
          multi: data.getAll('multi'),
          fileName: file.name,
          fileType: file.type,
          fileContent: await file.text(),
        });
      });
      const response = await wrapped(new Request('http://localhost/upload', { method: 'POST', body: form }));
      expect(await response.json()).toEqual({
        keys: ['name', 'password', 'multi', 'multi', 'file'],
        name: "Ada O'Brien",
        password: '<b>p@ss</b>',
        multi: ['a', 'b'],
        fileName: "'.txt",
        fileType: 'text/plain',
        fileContent: '<b>raw bytes</b>',
      });
    });

    it('formData() is raw when sanitizeBody is false, and still readable twice', async () => {
      const form = new FormData();
      form.append('$where', '<b>x</b>');
      const wrapped = vibeShield(
        async (req: Request) => Response.json({ first: [...(await req.formData()).entries()], second: [...(await req.formData()).entries()] }),
        { security: { sanitizeBody: false } }
      );
      const result = await (await wrapped(new Request('http://localhost/upload', { method: 'POST', body: form }))).json();
      expect(result.first).toEqual([['$where', '<b>x</b>']]);
      expect(result.second).toEqual(result.first);
    });

    it('nextUrl.searchParams is sanitized consistently through every accessor (W-07)', async () => {
      const req = withNextUrl(new Request("http://localhost/api?empty=&q=<script>alert(1)</script>'--&$where=1&user[$ne]=x&tag=a&tag=<b>b</b>#frag"));
      const wrapped = vibeShield(async (r: any) => {
        const sp = r.nextUrl.searchParams;
        const each: [string, string][] = [];
        sp.forEach((value: string, key: string) => each.push([key, value]));
        return Response.json({
          get: sp.get('q'),
          getEmpty: sp.get('empty'),
          getMissing: sp.get('missing'),
          getOperator: sp.get('$where'),
          getAll: sp.getAll('tag'),
          has: [sp.has('q'), sp.has('$where'), sp.has('empty')],
          entries: [...sp.entries()],
          spread: [...sp],
          each,
          keys: [...sp.keys()],
          values: [...sp.values()],
          string: sp.toString(),
          size: sp.size,
          search: r.nextUrl.search,
          href: r.nextUrl.href,
          asString: String(r.nextUrl),
          pathname: r.nextUrl.pathname,
          url: r.url,
        });
      });
      const result = await (await wrapped(req)).json();
      const pairs = [['empty', ''], ['q', "'--"], ['tag', 'a'], ['tag', 'b']];
      expect(result).toEqual({
        get: "'--",
        getEmpty: '',
        getMissing: null,
        getOperator: null,
        getAll: ['a', 'b'],
        has: [true, false, true],
        entries: pairs,
        spread: pairs,
        each: pairs,
        keys: ['empty', 'q', 'tag', 'tag'],
        values: ['', "'--", 'a', 'b'],
        string: 'empty=&q=%27--&tag=a&tag=b',
        size: 4,
        search: '?empty=&q=%27--&tag=a&tag=b',
        href: 'http://localhost/api?empty=&q=%27--&tag=a&tag=b#frag',
        asString: 'http://localhost/api?empty=&q=%27--&tag=a&tag=b#frag',
        pathname: '/api',
        url: 'http://localhost/api?empty=&q=%27--&tag=a&tag=b#frag',
      });
    });

    it('nextUrl is untouched when sanitizeQuery is false', async () => {
      const req = withNextUrl(new Request('http://localhost/api?q=<b>x</b>'));
      const wrapped = vibeShield(async (r: any) => new Response(r.nextUrl.searchParams.get('q')), { security: { sanitizeQuery: false } });
      expect(await (await wrapped(req)).text()).toBe('<b>x</b>');
    });
  });

  // ---------------------------------------------------------------------------
  // Error mapping (W-08, sanitization errors)
  // ---------------------------------------------------------------------------
  describe('error mapping', () => {
    it.each(['NEXT_REDIRECT;replace;/login;307;', 'NEXT_NOT_FOUND', 'NEXT_HTTP_ERROR_FALLBACK;404'])(
      'rethrows framework control-flow errors (digest %s) (W-08)',
      async (digest) => {
        const controlFlow = Object.assign(new Error('NEXT_REDIRECT'), { digest });
        const wrapped = vibeShield(async () => {
          throw controlFlow;
        });
        await expect(wrapped(new Request('http://localhost/api'))).rejects.toBe(controlFlow);
        expect(console.error).not.toHaveBeenCalled();
      }
    );

    it('still masks ordinary errors, including ones with an unrelated digest', async () => {
      for (const error of [Object.assign(new Error('boom'), { digest: 'abc123' }), Object.assign(new Error('boom'), { digest: 42 }), 'NEXT_REDIRECT', null]) {
        const wrapped = vibeShield(async () => {
          throw error;
        });
        expect((await wrapped(new Request('http://localhost/api'))).status).toBe(500);
      }
    });

    it('answers 400, not 500, when the input cannot be sanitized', async () => {
      let deep: any = 'x';
      for (let i = 0; i < 200; i++) deep = { n: deep };
      const request = () => new Request('http://localhost/api', { method: 'POST', body: JSON.stringify(deep), headers: { 'Content-Type': 'application/json' } });

      const lazy = await vibeShield(async (req: Request) => Response.json(await req.json()))(request());
      expect(lazy.status).toBe(400);
      expect(await lazy.json()).toEqual({
        status: 'error',
        error: 'Bad Request',
        message: '[VibeShield] Sanitization: Input nesting exceeds the maximum depth of 64',
        errors: [],
      });

      const handler = vi.fn(async () => new Response('ran'));
      const validated = await vibeShield(handler, { validationSchema: { n: { type: 'object' } } })(request());
      expect(validated.status).toBe(400);
      expect(handler).not.toHaveBeenCalled();
      expect(console.error).not.toHaveBeenCalled();
    });
  });
});

/** NextRequest gibi: `nextUrl` erişimcisi prototipte duran gerçek bir Request alt sınıfı. */
class NextRequestLike extends Request {
  #nextUrl: URL;

  constructor(request: Request) {
    super(request);
    this.#nextUrl = new URL(request.url);
  }

  get nextUrl(): URL {
    return this.#nextUrl;
  }
}

function withNextUrl(request: Request): Request {
  return new NextRequestLike(request);
}
