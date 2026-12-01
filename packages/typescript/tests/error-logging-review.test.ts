import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleError, maskError } from '../src/core/errors/errorHandler.js';
import { logAudit, logPerformanceWarning } from '../src/core/errors/logging.js';
import { toSingleLine } from '../src/core/errors/log-format.js';
import { MAX_SANITIZED_LENGTH } from '../src/core/errors/stack-sanitizer.js';

/** Review findings F19, F21, F22 and F14 for error masking and logging. */
describe('error masking and logging (review findings)', () => {
  let errors: any;
  let logs: any;
  let warnings: any;

  beforeEach(() => {
    errors = vi.spyOn(console, 'error').mockImplementation(() => {});
    logs = vi.spyOn(console, 'log').mockImplementation(() => {});
    warnings = vi.spyOn(console, 'warn').mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('F19: a typed "\\n" is distinguishable from a real line break', () => {
    expect(toSingleLine('typed \\n and real \n')).toBe('typed \\\\n and real \\n');
    handleError(new Error('typed \\n[VibeShield] forged\nreal'));
    const line: string = errors.mock.calls[0][0];
    expect(line).toContain('typed \\\\n[VibeShield] forged\\nreal');
  });

  it('F19: C1 controls, bidi overrides and other invisible format characters are escaped', () => {
    const hostile = 'a\u0085b\u009bc\u202ed\u2066e\u200ef\ufeffg\u2028h';
    expect(toSingleLine(hostile)).toBe('a\\x85b\\x9bc\\u202ed\\u2066e\\u200ef\\ufeffg\\u2028h');
    handleError(new Error(hostile));
    logAudit(`GET${hostile}`, `/x${hostile}`, 200, 1);
    for (const line of [errors.mock.calls[0][0], logs.mock.calls[0][0]] as string[]) {
      expect(line).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]/);
    }
  });

  it('F21: logging never throws and prints "?" for values of the wrong type', () => {
    const hostile: unknown[] = [
      undefined,
      null,
      Symbol('x'),
      10n,
      {},
      [],
      { toString() { throw new Error('boom'); } },
      new Proxy({}, { get() { throw new Error('trap'); } }),
      Number.NaN,
      Number.POSITIVE_INFINITY,
      -5,
      '200\nforged',
      200.7,
      1e300,
    ];
    for (const value of hostile) {
      expect(() => logAudit(value as never, value as never, value as never, value as never)).not.toThrow();
      expect(() => logPerformanceWarning(value as never, value as never, value as never, value as never)).not.toThrow();
    }
    logs.mockClear();
    logAudit({} as never, null as never, '200\nx' as never, Number.NaN);
    logAudit('GET', '/x', 200.7, -1);
    logAudit('GET', '/x', 204, 0.0005);
    expect(logs.mock.calls.map((call: unknown[]) => call[0])).toEqual([
      '[VIBESHIELD AUDIT] ? ? - Status: ? - Duration: ?ms',
      '[VIBESHIELD AUDIT] GET /x - Status: ? - Duration: ?ms',
      '[VIBESHIELD AUDIT] GET /x - Status: 204 - Duration: 0.001ms',
    ]);
    warnings.mockClear();
    logPerformanceWarning('POST', '/a b', Number.POSITIVE_INFINITY, -5);
    expect(warnings.mock.calls[0][0]).toBe('[VIBESHIELD PERFORMANCE WARNING] POST /a b - Duration: ?ms - Threshold: ?ms');
  });

  it('F22: an unmasked message is cut to the log limit, after redaction', () => {
    const long = maskError(new Error('B'.repeat(50_000)), { maskErrors: false, logErrors: false });
    expect(long.message.length).toBe(MAX_SANITIZED_LENGTH + '…[truncated]'.length);

    for (const padding of [MAX_SANITIZED_LENGTH - 25, MAX_SANITIZED_LENGTH - 12, MAX_SANITIZED_LENGTH - 3]) {
      const error = new Error(`${'x'.repeat(padding)} https://user:Zq9hunterZq9@host.example.com/db`);
      const { message } = maskError(error, { maskErrors: false });
      expect(message).not.toMatch(/Zq9|hunter/);
      expect(String(errors.mock.calls.at(-1)?.[0])).not.toMatch(/Zq9|hunter/);
    }
  });

  it('F22: unmasked non-Error values are written as compact JSON and sanitized', async () => {
    const body = await handleError({ secret: 'x', a: 1, nested: [true, null] }, { maskErrors: false, logErrors: false }).json();
    expect(body.message).toBe('{"secret":[REDACTED],"a":1,"nested":[true,null]}');
    expect(maskError(42, { maskErrors: false, logErrors: false }).message).toBe('42');
    expect(maskError(null, { maskErrors: false, logErrors: false }).message).toBe('null');
    expect(maskError(['a', 1.5], { maskErrors: false, logErrors: false }).message).toBe('["a",1.5]');
  });

  it('F22: a message that is not a string is described, not trusted', () => {
    const error = Object.assign(new Error('x'), { message: { password: 'objmsg' } });
    expect(maskError(error, { maskErrors: false, logErrors: false }).message).toBe('{"password":[REDACTED]}');
    const throwing = Object.defineProperty(new Error('x'), 'message', { get() { throw new Error('y'); } });
    expect(() => maskError(throwing, { maskErrors: false, logErrors: false })).not.toThrow();
  });
});
