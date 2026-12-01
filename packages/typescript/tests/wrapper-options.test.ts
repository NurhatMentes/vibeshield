import { afterEach, describe, expect, it, vi } from 'vitest';
import { vibeShield } from '../src/index.js';

// Options of vibeShield() that switch a protection off or change what the client sees (audit T3).
afterEach(() => {
  vi.restoreAllMocks();
});

describe('vibeShield: security options', () => {
  const XSS = '<script>alert(1)</script>Hello';

  it('sanitizeParams: true (default) cleans route parameters, false leaves them as they are', async () => {
    const seen: string[] = [];
    const handler = async (_req: Request, context?: any) => {
      seen.push((await context.params).name);
      return new Response('ok');
    };
    await vibeShield(handler)(new Request('http://localhost/api/x'), { params: Promise.resolve({ name: XSS }) });
    await vibeShield(handler, { security: { sanitizeParams: false } })(new Request('http://localhost/api/x'), {
      params: Promise.resolve({ name: XSS }),
    });
    expect(seen[0]).toBe('Hello');
    expect(seen[1]).toBe(XSS);
  });

  it('sanitizeQuery: false leaves the query string as it is', async () => {
    const seen: Array<string | null> = [];
    const handler = async (req: Request) => {
      seen.push(new URL(req.url).searchParams.get('q'));
      return new Response('ok');
    };
    const url = `http://localhost/api/x?q=${encodeURIComponent(XSS)}`;
    await vibeShield(handler)(new Request(url));
    await vibeShield(handler, { security: { sanitizeQuery: false } })(new Request(url));
    expect(seen[0]).toBe('Hello');
    expect(seen[1]).toBe(XSS);
  });

  it('sanitizeBody: false leaves the parsed body as it is', async () => {
    const seen: unknown[] = [];
    const handler = async (req: Request) => {
      seen.push(await req.json());
      return new Response('ok');
    };
    const post = () => new Request('http://localhost/api/x', { method: 'POST', body: JSON.stringify({ note: XSS }) });
    await vibeShield(handler)(post());
    await vibeShield(handler, { security: { sanitizeBody: false } })(post());
    expect(seen[0]).toEqual({ note: 'Hello' });
    expect(seen[1]).toEqual({ note: XSS });
  });
});

describe('vibeShield: error options', () => {
  const failing = async (): Promise<Response> => {
    throw new Error('lookup failed for postgres://admin:s3cret@10.0.0.5/app');
  };

  it('maskErrors (default) hides the message behind a tracking ID', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await vibeShield(failing)(new Request('http://localhost/api/x'));
    const body = await response.json();
    expect(response.status).toBe(500);
    expect(body.error).toBe('Internal Server Error');
    expect(JSON.stringify(body)).not.toContain('postgres');
  });

  it('maskErrors: false returns the message, but only after the stack sanitizer redacted it', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await vibeShield(failing, { errors: { maskErrors: false } })(new Request('http://localhost/api/x'));
    const body = await response.json();
    expect(response.status).toBe(500);
    expect(body.message).toContain('lookup failed');
    expect(JSON.stringify(body)).not.toContain('s3cret');
    expect(JSON.stringify(body)).not.toContain('10.0.0.5');
  });

  it('logErrors: false writes nothing to the server log', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    await vibeShield(failing, { errors: { logErrors: false } })(new Request('http://localhost/api/x'));
    expect(log).not.toHaveBeenCalled();
  });

  it('logErrors (default) writes one sanitized line that carries the tracking ID', async () => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => {});
    const response = await vibeShield(failing)(new Request('http://localhost/api/x'));
    const { trackingId } = await response.json();
    const lines = log.mock.calls.map((call) => String(call[0]));
    expect(lines.some((line) => line.includes(trackingId))).toBe(true);
    expect(lines.join('\n')).not.toContain('s3cret');
  });
});

describe('vibeShield: unknown options fail at setup (the Python middleware raises TypeError for them too)', () => {
  const handler = async () => new Response('ok');

  it.each([
    ['at the top level', { cach: { enabled: true } }, 'vibeShield option'],
    ['in security', { security: { sanitizeBdy: true } }, 'security option'],
    ['in errors', { errors: { maskError: false } }, 'errors option'],
    ['in logging', { logging: { auditt: true } }, 'logging option'],
    ['in crypto', { crypto: { secretKey: 'k'.repeat(40), encryptFeilds: ['a'] } }, 'crypto option'],
    ['in cache', { cache: { enabled: true, tll: 5 } }, 'cache has an unknown option'],
  ])('%s', (_label, options, message) => {
    expect(() => vibeShield(handler, options as never)).toThrow(TypeError);
    expect(() => vibeShield(handler, options as never)).toThrow(message);
  });

  it('the removed `budget` option is refused instead of silently ignored', () => {
    expect(() => vibeShield(handler, { budget: { enabled: true, maxDailyRequests: 1 } } as never)).toThrow(TypeError);
  });

  it('the documented options are all accepted', () => {
    expect(() =>
      vibeShield(handler, {
        security: { sanitizeBody: true, sanitizeQuery: true, sanitizeParams: true, xss: 'strip', sql: 'off', skipFields: ['pw'], maxDepth: 10 },
        errors: { maskErrors: true, logErrors: true },
        logging: { audit: true, performanceThresholdMs: 5 },
        cache: { enabled: true, ttl: 1 },
        validationSchema: { a: { type: 'string' } },
        querySchema: { b: { type: 'number' } },
      })
    ).not.toThrow();
  });
});
