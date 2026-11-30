import { describe, it, expect, vi } from 'vitest';
import { validatePayload } from '../src/core/validation/validation.js';
import { startAuditTimer, endAuditTimer, logAudit, logPerformanceWarning } from '../src/core/errors/logging.js';
import { formatMilliseconds } from '../src/core/errors/log-format.js';
import { vibeShield } from '../src/adapters/next/wrapper.js';

describe('VibeShield Phase 3.5: Recursive Validation & Logging Engine', () => {
  describe('Deep Recursive Validation Engine (validatePayload compatibility wrapper)', () => {
    const schema = {
      user: {
        type: 'object',
        required: true,
        schema: {
          profile: {
            type: 'object',
            required: true,
            schema: {
              email: { type: 'string', required: true, format: 'email' },
              age: { type: 'number', min: 18 }
            }
          }
        }
      },
      cart: {
        type: 'object',
        schema: {
          items: {
            type: 'array',
            min: 1,
            elementSchema: {
              type: 'object',
              schema: {
                productId: { type: 'string', required: true },
                quantity: { type: 'number', min: 1 }
              }
            }
          }
        }
      },
      tags: {
        type: 'array',
        elementSchema: { type: 'string', min: 2 }
      }
    } as any;

    it('should pass fully valid deep nested payloads', () => {
      const payload = {
        user: { profile: { email: 'test@example.com', age: 25 } },
        cart: { items: [{ productId: 'abc', quantity: 2 }] },
        tags: ['premium', 'vip']
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(true);
      expect(result.errors).toBeNull();
    });

    it('should fail and generate dot-notation paths for missing nested fields', () => {
      const payload = {
        user: { profile: { age: 25 } } // missing email
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(false);
      expect(result.errors?.['user.profile.email']).toContain('required');
    });

    it('should fail and generate bracket-notation paths for invalid array elements', () => {
      const payload = {
        user: { profile: { email: 'test@example.com', age: 25 } },
        cart: { items: [{ productId: 'abc', quantity: 2 }, { productId: 'def', quantity: 0 }] } // 0 is invalid
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(false);
      expect(result.errors?.['cart.items[1].quantity']).toBe('Value must be at least 1');
    });

    it('should fail and generate bracket-notation paths for arrays of primitives', () => {
      const payload = {
        user: { profile: { email: 'test@example.com', age: 25 } },
        tags: ['ok', 'a'] // 'a' is too short
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(false);
      expect(result.errors?.['tags[1]']).toBe('Length must be at least 2');
    });

    it('should fail on type mismatches in deep objects', () => {
      const payload = {
        user: { profile: { email: 123, age: 25 } } // email should be string
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(false);
      expect(result.errors?.['user.profile.email']).toBe('Expected type string, got number');
    });

    it('should enforce array length constraints on root arrays', () => {
      const payload = {
        user: { profile: { email: 'test@example.com', age: 25 } },
        cart: { items: [] } // requires at least 1
      };
      const result = validatePayload(payload, schema);
      expect(result.isValid).toBe(false);
      expect(result.errors?.['cart.items']).toContain('at least 1 items');
    });
  });

  describe('Performance Logging', () => {
    it('should measure execution duration using hrtime', () => {
      const start = startAuditTimer();
      expect(typeof start).toBe('bigint');
      const duration = endAuditTimer(start);
      expect(typeof duration).toBe('number');
      expect(duration).toBeGreaterThanOrEqual(0);
    });

    it('should trigger console warnings via the logger interface', () => {
      const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      logPerformanceWarning('POST', '/api/checkout', 600, 500);
      expect(consoleWarnSpy).toHaveBeenCalled();
      expect(consoleWarnSpy.mock.calls[0][0]).toContain('PERFORMANCE WARNING');
      consoleWarnSpy.mockRestore();
    });

    // T11: testler yalnızca türleri değil, yazılan metni doğrular (README'deki örneklerle aynı).
    it('measures real elapsed time in milliseconds', async () => {
      const start = startAuditTimer();
      await new Promise((resolve) => setTimeout(resolve, 25));
      const duration = endAuditTimer(start);
      expect(duration).toBeGreaterThanOrEqual(20);
      expect(duration).toBeLessThan(2000);
    });

    it('emits the documented audit line', () => {
      const consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
      logAudit('GET', '/api/users', 200, 12.3456);
      expect(consoleLogSpy.mock.calls).toEqual([['[VIBESHIELD AUDIT] GET /api/users - Status: 200 - Duration: 12.346ms']]);
      consoleLogSpy.mockRestore();
    });

    it('emits the documented performance warning line', () => {
      const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      logPerformanceWarning('POST', '/api/checkout', 600, 500);
      expect(consoleWarnSpy.mock.calls).toEqual([
        ['[VIBESHIELD PERFORMANCE WARNING] POST /api/checkout - Duration: 600.000ms - Threshold: 500.000ms'],
      ]);
      consoleWarnSpy.mockRestore();
    });

    it.each([
      [0, '0.000'],
      [0.0004, '0.000'],
      [0.0005, '0.001'],
      [0.0625, '0.063'],
      [1.0005, '1.001'],
      [12.3456, '12.346'],
      [999.9996, '1000.000'],
      [1234567.891, '1234567.891'],
      [-1, '0.000'],
      [Number.NaN, '0.000'],
      [Number.POSITIVE_INFINITY, '0.000'],
    ])('formats %s ms as %s (same text as Python)', (duration, expected) => {
      expect(formatMilliseconds(duration)).toBe(expected);
    });

    it('keeps a forged line break in the path on one line', () => {
      const consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
      logAudit('GET', '/a\n[VIBESHIELD AUDIT] DELETE /admin - Status: 200 - Duration: 1.000ms', 404, 1);
      const line: string = consoleLogSpy.mock.calls[0][0];
      expect(line).not.toContain('\n');
      expect(line).toBe('[VIBESHIELD AUDIT] GET /a\\n[VIBESHIELD AUDIT] DELETE /admin - Status: 200 - Duration: 1.000ms - Status: 404 - Duration: 1.000ms');
      consoleLogSpy.mockRestore();
    });

    it('the wrapper writes the audit line and the warning for a real request', async () => {
      const consoleLogSpy = vi.spyOn(console, 'log').mockImplementation(() => {});
      const consoleWarnSpy = vi.spyOn(console, 'warn').mockImplementation(() => {});
      const wrapped = vibeShield(
        async () => {
          await new Promise((resolve) => setTimeout(resolve, 15));
          return Response.json({ ok: true }, { status: 201 });
        },
        { logging: { audit: true, performanceThresholdMs: 5 } },
      );
      const response = await wrapped(new Request('http://localhost:3000/api/orders?x=1', { method: 'POST', body: '{}', headers: { 'content-type': 'application/json' } }));
      expect(response.status).toBe(201);
      expect(consoleLogSpy.mock.calls).toHaveLength(1);
      expect(consoleLogSpy.mock.calls[0][0]).toMatch(/^\[VIBESHIELD AUDIT\] POST \/api\/orders - Status: 201 - Duration: \d+\.\d{3}ms$/);
      expect(consoleWarnSpy.mock.calls).toHaveLength(1);
      expect(consoleWarnSpy.mock.calls[0][0]).toMatch(
        /^\[VIBESHIELD PERFORMANCE WARNING\] POST \/api\/orders - Duration: \d+\.\d{3}ms - Threshold: 5\.000ms$/,
      );
      consoleLogSpy.mockRestore();
      consoleWarnSpy.mockRestore();
    });
  });
});
