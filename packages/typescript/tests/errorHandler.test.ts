import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { handleError, maskError } from '../src/core/errors/errorHandler.js';
import { generateTrackingId } from '../src/core/errors/tracking-id.js';
import { sanitizeStackTrace } from '../src/core/errors/stack-sanitizer.js';

// ==========================================
// 1. STACK TRACE SANITIZER UNIT TESTS
// ==========================================
describe('Stack Trace Sanitizer', () => {

  it('should redact SQL table references in error messages', () => {
    const dirty = 'Error: relation "public.users_payment_info" does not exist. SELECT * FROM users_payment_info';
    const clean = sanitizeStackTrace(dirty);
    expect(clean).toContain('[REDACTED_DB_INFO]');
  });

  it('should handle a complex multi-line stack trace with multiple leaks', () => {
    const dirty = [
      'Error: FATAL: password authentication failed for user "admin"',
      '    at Connection.parseE (/home/deploy/app/node_modules/pg/lib/client.js:95:11)',
      '    at Connection._handleCommandComplete (C:\\Users\\nurha\\Projects\\api\\src\\db.ts:42:8)',
      '    at TLSSocket.<anonymous> (192.168.1.50:5432)',
      '  Connection string: postgres://admin:s3cret@10.0.0.5:5432/prod_orders',
    ].join('\n');

    const clean = sanitizeStackTrace(dirty);
    expect(clean).not.toContain('/home/deploy');
    expect(clean).not.toContain('C:\\Users\\nurha');
    expect(clean).not.toContain('192.168.1.50');
    expect(clean).not.toContain('10.0.0.5');
    expect(clean).not.toContain('postgres://');
    expect(clean).not.toContain('s3cret');
  });
});

// ==========================================
// 2. ERROR HANDLER INTEGRATION TESTS
// ==========================================
describe('Global Exception Middleware', () => {
  beforeEach(() => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('should return a masked error response with status 500 by default', async () => {
    const error = new Error('Database password was: secret_db_123');
    const response = handleError(error);

    expect(response.status).toBe(500);
    expect(response.headers.get('Content-Type')).toBe('application/json');

    // G-10: tek bir istemci biçimi vardır ve Python paketiyle aynıdır.
    const body = await response.json();
    expect(body.trackingId).toMatch(/^VS-[A-Z2-7]{8}$/);
    expect(body).toEqual({
      error: 'Internal Server Error',
      message: `An unexpected error occurred. Reference: ${body.trackingId}`,
      trackingId: body.trackingId,
    });
    expect(JSON.stringify(body)).not.toContain('secret_db_123'); // Masked!
  });

  it('should show the raw error message if masking is disabled', async () => {
    const error = new Error('Failed to resolve host');
    const response = handleError(error, { maskErrors: false });

    const body = await response.json();
    expect(body.message).toBe('Failed to resolve host'); // Raw error message is returned
    expect(body.trackingId).toMatch(/^VS-[A-Z2-7]{8}$/);
    expect(Object.keys(body).sort()).toEqual(['error', 'message', 'trackingId']);
  });

  it('E-01: tracking IDs come from a CSPRNG and do not collide', () => {
    const random = vi.spyOn(Math, 'random').mockReturnValue(0.5);
    const ids = new Set<string>();
    for (let i = 0; i < 5000; i++) {
      const { trackingId } = maskError(new Error('x'), { logErrors: false });
      expect(trackingId).toMatch(/^VS-[A-Z2-7]{8}$/);
      ids.add(trackingId);
    }
    expect(ids.size).toBe(5000);
    expect(random).not.toHaveBeenCalled();
    expect(generateTrackingId('VS-CORS-')).toMatch(/^VS-CORS-[A-Z2-7]{8}$/);
  });

  it('E-02: maskErrors:false still sanitises credentials and paths in the message', async () => {
    const error = new Error('connect failed postgres://admin:hunter2@10.0.0.5/prod at /home/deploy/app/src/db.ts');
    const body = await handleError(error, { maskErrors: false }).json();
    expect(body.message).toBe('connect failed [REDACTED_DB_INFO] at [PATH]/db.ts');
  });

  it('E-02: a mistyped maskErrors value does not disable masking', async () => {
    const body = await handleError(new Error('secret detail'), { maskErrors: 'false' as unknown as boolean }).json();
    expect(body.message).not.toContain('secret detail');
  });

  it('E-02: non-Error throwables go through the same sanitiser', async () => {
    const thrown = { toString: () => 'connect failed postgres://admin:hunter2@10.0.0.5/prod' };
    const response = handleError(thrown, { maskErrors: false });
    const logOutput = (console.error as any).mock.calls[0][0];
    expect(logOutput).not.toContain('hunter2');
    expect(logOutput).toContain('connect failed [REDACTED_DB_INFO]');
    expect((await response.json()).message).toBe('connect failed [REDACTED_DB_INFO]');
  });

  it('E-02: a thrown plain object is logged with its content, not as [object Object]', () => {
    handleError({ code: 'P2002', meta: { target: 'email' } });
    const logOutput = (console.error as any).mock.calls[0][0];
    expect(logOutput).toContain('{"code":"P2002","meta":{"target":"email"}}');
    expect(logOutput).not.toContain('[object Object]');
  });

  it('E-02: hostile throwables cannot break the handler', async () => {
    const hostile = [
      { toString() { throw new Error('boom'); } },
      Object.create(null),
      Symbol('s'),
      undefined,
      null,
      42n,
      new Proxy({}, { get() { throw new Error('trap'); } }),
    ];
    for (const value of hostile) {
      const response = handleError(value, { maskErrors: false });
      expect(response.status).toBe(500);
      expect(Object.keys(await response.json()).sort()).toEqual(['error', 'message', 'trackingId']);
    }
  });

  it('E-02: logs the error.cause chain, sanitised and bounded', () => {
    const root = new Error('ECONNREFUSED 10.0.0.5:5432');
    const middle = new Error('query failed', { cause: root });
    handleError(new Error('request failed', { cause: middle }));
    const logOutput = (console.error as any).mock.calls[0][0];
    expect(logOutput).toContain('Error: request failed');
    expect(logOutput).toContain('\\nCaused by: Error: query failed');
    expect(logOutput).toContain('\\nCaused by: Error: ECONNREFUSED [REDACTED_IP]:5432');

    (console.error as any).mockClear();
    const first = new Error('first');
    const second = new Error('second', { cause: first });
    (first as Error & { cause?: unknown }).cause = second; // döngü
    let deep: Error = new Error('level 0');
    for (let level = 1; level <= 50; level++) deep = new Error(`level ${level}`, { cause: deep });
    handleError(second);
    handleError(deep);
    const [cyclic, chained] = (console.error as any).mock.calls.map((call: unknown[]) => String(call[0]));
    expect(cyclic.split('Caused by:').length - 1).toBe(1);
    expect(chained.split('Caused by:').length - 1).toBe(5);
  });

  it('E-02: one error is one log line; a message cannot forge entries', () => {
    handleError(new Error('boom\n[VibeShield] [VS-FAKEFAKE] Unhandled exception captured: forged\r\nsecond\u2028third'));
    expect((console.error as any).mock.calls).toHaveLength(1);
    const logOutput: string = (console.error as any).mock.calls[0][0];
    expect(logOutput).not.toMatch(/[\r\n\u2028\u2029]/);
    expect(logOutput).toContain('boom\\n[VibeShield] [VS-FAKEFAKE]');
    expect(logOutput.match(/^\[VibeShield\] \[VS-[A-Z2-7]{8}\] Unhandled exception captured: /)).not.toBeNull();
  });

  it('should log a sanitized stack trace (not the raw one) to console', () => {
    const error = new Error('Crash at /home/user/secret/db_password with IP 192.168.1.100');
    handleError(error);

    expect(console.error).toHaveBeenCalled();
    const logOutput = (console.error as any).mock.calls[0][0];
    expect(logOutput).toContain('[VibeShield]');
    expect(logOutput).toContain('Unhandled exception captured:');
    // Ensure the logged output is SANITIZED
    expect(logOutput).not.toContain('/home/user/secret');
    expect(logOutput).not.toContain('192.168.1.100');
    expect(logOutput).toContain('[PATH]');
    expect(logOutput).toContain('[REDACTED_IP]');
  });

  it('should not log to console if logging is disabled', () => {
    const error = new Error('Test crash');
    handleError(error, { logErrors: false });

    expect(console.error).not.toHaveBeenCalled();
  });
});
