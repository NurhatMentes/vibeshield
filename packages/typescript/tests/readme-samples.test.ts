import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { logAudit, logPerformanceWarning } from '../src/core/errors/logging.js';
import { sanitizeStackTrace } from '../src/core/errors/stack-sanitizer.js';
import { handleError } from '../src/core/errors/errorHandler.js';
import { enforceCorsPolicy, resolveCorsHeaders } from '../src/core/network/cors-security.js';
import { validateCorsConfig } from '../src/core/network/cors-validator.js';

/** The README samples for this area must be what the code really prints (audit R4, R5, R10, R24, R40). */
const README = readFileSync(new URL('../../../README.md', import.meta.url), 'utf8');

function captured(pattern: RegExp): string {
  const match = pattern.exec(README);
  if (match === null) throw new Error(`README no longer contains ${pattern}`);
  return match[1];
}

describe('README samples', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('R10: the stack-sanitizer before/after is the real output', () => {
    const before = captured(/^Before: (.+)$/m);
    const after = captured(/^After: {2}(.+)$/m);
    expect(sanitizeStackTrace(before)).toBe(after);
  });

  it('R24: the audit and performance lines are the real output', () => {
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    logAudit('POST', '/api/heavy-calculation', 200, 558.214);
    logPerformanceWarning('POST', '/api/heavy-calculation', 558.214, 200);
    expect(log.mock.calls[0][0]).toBe(captured(/^\/\/ (\[VIBESHIELD AUDIT\].+)$/m));
    expect(warn.mock.calls[0][0]).toBe(captured(/^\/\/ (\[VIBESHIELD PERFORMANCE WARNING\].+)$/m));
  });

  it('R25: does not claim nanosecond precision of the reported value', () => {
    expect(README).not.toMatch(/nanosecond precision/i);
    expect(README).toContain('time.perf_counter_ns()');
  });

  it('R40 / G-10: the documented error body is the real one', async () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    const documented = JSON.parse(captured(/Answer unhandled exceptions with `(\{[^`]+\})`/));
    const body = await handleError(new Error('x')).json();
    expect(Object.keys(body)).toEqual(Object.keys(documented));
    expect(body.error).toBe(documented.error);
    expect(body.message.replace(body.trackingId, 'VS-XXXXXXXX')).toBe(documented.message);
    expect(README).not.toMatch(/Log full stack traces/);
  });

  it('R4 / R5: the CORS example uses real option names and really blocks', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {});
    vi.spyOn(console, 'warn').mockImplementation(() => {});
    const source = captured(/const corsConfig = (\{[\s\S]+?\n\});/);
    const corsConfig = new Function(`return (${source});`)();
    expect(validateCorsConfig(corsConfig, { production: true })).toEqual({ valid: true, errors: [], warnings: [] });
    expect(enforceCorsPolicy(corsConfig, { production: true }).allowed).toBe(true);
    expect(resolveCorsHeaders('https://app.example.com', corsConfig, { production: true })).toEqual({
      'Access-Control-Allow-Origin': 'https://app.example.com',
      Vary: 'Origin',
    });
    expect(resolveCorsHeaders('https://acme.customers.example.com', corsConfig, { production: true })).not.toBeNull();
    expect(resolveCorsHeaders('https://app.example.com.evil.com', corsConfig, { production: true })).toEqual({ Vary: 'Origin' });
    expect(README).toContain('curated heuristic, not the full Public Suffix List');
    expect(README).not.toMatch(/cors: \{\s*origins:/);
  });
});
