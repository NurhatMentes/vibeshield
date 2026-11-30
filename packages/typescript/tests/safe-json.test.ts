import { describe, it, expect } from 'vitest';
import { readFileSync } from 'fs';
import { safeJsonParse, VibeShieldDeserializationError } from '../src/core/exec/deserialization-protector.js';
import { enforceSafeJson } from '../src/core/exec/safe-parser.js';

const PREFIX = '[VibeShield] Deserialization Protection: ';

interface Expectation {
  value?: unknown;
  valueDepth?: number;
  error?: string;
}

interface VectorCase {
  name: string;
  text?: string;
  nested?: { open: string; close: string; count: number; inner: string };
  options?: Record<string, unknown>;
  parse: Expectation;
  enforce: Expectation;
}

const { cases } = JSON.parse(readFileSync(new URL('../../../test-vectors/safe-json.json', import.meta.url), 'utf8')) as {
  cases: VectorCase[];
};

function inputOf(c: VectorCase): string {
  if (c.nested) return c.nested.open.repeat(c.nested.count) + c.nested.inner + c.nested.close.repeat(c.nested.count);
  return c.text as string;
}

function arrayDepth(value: unknown): number {
  let depth = 0;
  let current = value;
  while (Array.isArray(current)) {
    depth++;
    current = current[0];
  }
  return depth;
}

function check(run: () => unknown, expected: Expectation): void {
  if (expected.error !== undefined) {
    let caught: unknown;
    try {
      run();
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(VibeShieldDeserializationError);
    expect((caught as Error).message).toBe(PREFIX + expected.error);
  } else if (expected.valueDepth !== undefined) {
    expect(arrayDepth(run())).toBe(expected.valueDepth);
  } else {
    expect(run()).toEqual(expected.value);
  }
}

describe('Runtime JSON guard', () => {
  describe('shared vectors (test-vectors/safe-json.json)', () => {
    for (const c of cases) {
      it(`safeJsonParse: ${c.name}`, () => {
        check(() => safeJsonParse(inputOf(c), c.options as never), c.parse);
      });
      it(`enforceSafeJson: ${c.name}`, () => {
        check(() => enforceSafeJson(inputOf(c), c.options as never), c.enforce);
      });
    }
  });

  describe('input type (A17, A28b)', () => {
    it('rejects a Buffer instead of parsing it without the depth check', () => {
      const buffer = Buffer.from('{"a":{"b":{"c":{"d":1}}}}');
      expect(() => safeJsonParse(buffer as never, { maxDepth: 1 })).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse(buffer as never)).toThrow(PREFIX + 'Input must be a string.');
      expect(() => enforceSafeJson(buffer as never)).toThrow(PREFIX + 'Input must be a string.');
    });

    it('rejects every non-string with the typed error, never a TypeError', () => {
      const deep = '['.repeat(200) + ']'.repeat(200);
      const inputs: unknown[] = [undefined, null, 42, true, { a: 1 }, [deep], new String('{}'), new Uint8Array([123, 125]), { toString: () => '{}' }];
      for (const input of inputs) {
        expect(() => safeJsonParse(input as never)).toThrow(VibeShieldDeserializationError);
        expect(() => enforceSafeJson(input as never)).toThrow(VibeShieldDeserializationError);
      }
    });
  });

  describe('options (A17, A28e)', () => {
    it('NaN, Infinity and non-numbers do not disable the depth limit', () => {
      const deep = '['.repeat(200) + ']'.repeat(200);
      for (const maxDepth of [Number.NaN, Infinity, -Infinity, 'abc', '5', {}, [], 2 ** 53]) {
        expect(() => safeJsonParse(deep, { maxDepth } as never), String(maxDepth)).toThrow(PREFIX + 'maxDepth must be a positive integer.');
        expect(() => enforceSafeJson(deep, maxDepth as never), String(maxDepth)).toThrow(VibeShieldDeserializationError);
      }
    });

    it('enforceSafeJson accepts a number or an options object', () => {
      expect(() => enforceSafeJson('{"a":{"b":{"c":1}}}', 2)).toThrow(PREFIX + 'Maximum JSON depth of 2 exceeded.');
      expect(() => enforceSafeJson('{"a":{"b":{"c":1}}}', { maxDepth: 2 })).toThrow(PREFIX + 'Maximum JSON depth of 2 exceeded.');
      expect(() => enforceSafeJson('{"a":1}', { maxBytes: 3 })).toThrow(PREFIX + 'Payload exceeds the maximum size of 3 bytes.');
      expect(enforceSafeJson('{"a":{"b":1}}', { maxDepth: 2, maxBytes: 100 })).toEqual({ a: { b: 1 } });
    });

    it('rejects unknown options and non-object options', () => {
      expect(() => safeJsonParse('{}', { maxdepth: 1 } as never)).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse('{}', 5 as never)).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse('{}', 'x' as never)).toThrow(VibeShieldDeserializationError);
      // L5: null means "use the defaults", as in Python.
      expect(safeJsonParse('{"a":1}', null)).toEqual({ a: 1 });
      expect(enforceSafeJson('{"a":1}', null)).toEqual({ a: 1 });
      expect(enforceSafeJson('{"a":1}', { maxDepth: null, maxBytes: null })).toEqual({ a: 1 });
    });
  });

  describe('keys (A28a)', () => {
    it('keeps constructor / prototype as own data properties and leaves prototypes alone', () => {
      const parsed = safeJsonParse<Record<string, unknown>>('{"constructor":"Acme Builders Ltd","prototype":"v2","name":"x"}');
      expect(Object.keys(parsed)).toEqual(['constructor', 'prototype', 'name']);
      expect(Object.getOwnPropertyDescriptor(parsed, 'constructor')).toEqual({
        value: 'Acme Builders Ltd',
        writable: true,
        enumerable: true,
        configurable: true
      });
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect(Object.prototype.constructor).toBe(Object);
      expect(JSON.stringify(parsed)).toBe('{"constructor":"Acme Builders Ltd","prototype":"v2","name":"x"}');
    });

    it('never lets __proto__ become a prototype or an own key', () => {
      const parsed = safeJsonParse<Record<string, unknown>>('{"__proto__": {"isAdmin": true}, "nested": {"__proto__": {"isAdmin": true}}}');
      expect(Object.keys(parsed)).toEqual(['nested']);
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect(Object.getPrototypeOf(parsed.nested)).toBe(Object.prototype);
      expect((parsed as { isAdmin?: boolean }).isAdmin).toBeUndefined();
      expect((parsed.nested as { isAdmin?: boolean }).isAdmin).toBeUndefined();
      expect(({} as { isAdmin?: boolean }).isAdmin).toBeUndefined();
    });
  });

  describe('errors and limits', () => {
    it('does not echo the payload in the malformed-JSON error', () => {
      const secret = 'hunter2-secret-token';
      let message = '';
      try {
        safeJsonParse(`{"password": "${secret}" oops}`);
      } catch (err) {
        message = (err as Error).message;
      }
      expect(message).toBe(PREFIX + 'Malformed JSON payload.');
    });

    it('A28d: rejects a 50 MB body by size without parsing it', () => {
      const big = '[' + '1,'.repeat(25_000_000) + '1]';
      const started = Date.now();
      expect(() => safeJsonParse(big)).toThrow(PREFIX + 'Payload exceeds the maximum size of 1048576 bytes.');
      expect(() => enforceSafeJson(big)).toThrow(VibeShieldDeserializationError);
      expect(Date.now() - started).toBeLessThan(500);
    });

    it('handles 1 MB of hostile nesting characters in linear time', () => {
      const inputs = ['"' + '\\'.repeat(1_000_000), '['.repeat(1_000_000), '{"a":'.repeat(200_000), '"' + '['.repeat(1_000_000)];
      const started = Date.now();
      for (const input of inputs) {
        expect(() => safeJsonParse(input, { maxBytes: 2_000_000 })).toThrow(VibeShieldDeserializationError);
      }
      expect(Date.now() - started).toBeLessThan(1000);
    });

    it('returns an object from enforceSafeJson, as its type says (A28c)', () => {
      const body: Record<string, unknown> = enforceSafeJson('{"user": "alice"}');
      expect(body).toEqual({ user: 'alice' });
      for (const text of ['null', '[]', '1', '"x"', 'true']) {
        expect(() => enforceSafeJson(text)).toThrow(PREFIX + 'JSON body must be an object.');
      }
    });
  });
});
