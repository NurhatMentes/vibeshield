import { describe, it, expect } from 'vitest';
import {
  safeJsonParse,
  detectUnsafeDeserialization,
  VibeShieldDeserializationError
} from '../src/core/exec/deserialization-protector.js';
import { enforceSafeJson } from '../src/core/exec/safe-parser.js';

describe('Deserialization & Prototype Pollution Protector', () => {
  describe('VibeShieldDeserializationError', () => {
    it('1. should inherit from Error and format message correctly', () => {
      const err = new VibeShieldDeserializationError('Test error');
      expect(err).toBeInstanceOf(Error);
      expect(err.name).toBe('VibeShieldDeserializationError');
      expect(err.message).toBe('[VibeShield] Deserialization Protection: Test error');
    });
  });

  describe('safeJsonParse', () => {
    it('2. should parse a simple flat JSON object', () => {
      const payload = '{"name":"VibeShield","version":1}';
      const parsed = safeJsonParse<{ name: string; version: number }>(payload);
      expect(parsed).toEqual({ name: 'VibeShield', version: 1 });
    });

    it('3. should parse a nested JSON object within depth limits', () => {
      const payload = '{"a":{"b":{"c":123}}}';
      const parsed = safeJsonParse<any>(payload);
      expect(parsed.a.b.c).toBe(123);
    });

    it('4. should strip __proto__ properties', () => {
      const payload = '{"a": 1, "__proto__": {"polluted": true}}';
      const parsed = safeJsonParse<any>(payload);
      expect(parsed.a).toBe(1);
      expect(Object.prototype.hasOwnProperty.call(parsed, '__proto__')).toBe(false);
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect((parsed as any).polluted).toBeUndefined();
      expect((Object.prototype as any).polluted).toBeUndefined();
    });

    // A28a: `constructor` / `prototype` are ordinary data keys. They used to be dropped silently;
    // they are now kept as own data properties and no prototype is touched.
    it('5. should keep a constructor key as plain own data without touching any prototype', () => {
      const payload = '{"constructor": {"prototype": {"polluted": true}}}';
      const parsed = safeJsonParse<any>(payload);
      expect(Object.prototype.hasOwnProperty.call(parsed, 'constructor')).toBe(true);
      expect(parsed.constructor).toEqual({ prototype: { polluted: true } });
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect(Object.prototype.constructor).toBe(Object);
      expect((Object.prototype as any).polluted).toBeUndefined();
      expect(({} as any).polluted).toBeUndefined();
    });

    it('6. should keep a prototype key as plain own data', () => {
      const payload = '{"prototype": {"polluted": true}}';
      const parsed = safeJsonParse<any>(payload);
      expect(Object.getOwnPropertyDescriptor(parsed, 'prototype')).toEqual({
        value: { polluted: true },
        writable: true,
        enumerable: true,
        configurable: true
      });
      expect((Object.prototype as any).polluted).toBeUndefined();
    });

    it('7. should strip __proto__ nested inside arrays and keep constructor as data', () => {
      const payload = '[{"__proto__": {"polluted": true}}, {"constructor": {"prototype": {"polluted": true}}}]';
      const parsed = safeJsonParse<any[]>(payload);
      expect(Object.prototype.hasOwnProperty.call(parsed[0], '__proto__')).toBe(false);
      expect(Object.getPrototypeOf(parsed[0])).toBe(Object.prototype);
      expect(Object.prototype.hasOwnProperty.call(parsed[1], 'constructor')).toBe(true);
      expect(Object.getPrototypeOf(parsed[1])).toBe(Object.prototype);
      expect((Object.prototype as any).polluted).toBeUndefined();
    });

    it('8. should strip prototype pollution inside deeply nested properties', () => {
      const payload = '{"level1": {"level2": {"__proto__": {"polluted": true}}}}';
      const parsed = safeJsonParse<any>(payload);
      expect(Object.prototype.hasOwnProperty.call(parsed.level1.level2, '__proto__')).toBe(false);
      expect(Object.getPrototypeOf(parsed.level1.level2)).toBe(Object.prototype);
      expect((Object.prototype as any).polluted).toBeUndefined();
    });

    it('9. should throw error for malformed JSON payloads', () => {
      const payload = '{"name": "VibeShield",';
      expect(() => safeJsonParse(payload)).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse(payload)).toThrow(/Malformed JSON payload/);
    });

    it('10. should allow custom maxDepth setting and succeed if depth is within limit', () => {
      const payload = '{"a":{"b":1}}'; // depth 2
      const parsed = safeJsonParse<any>(payload, { maxDepth: 2 });
      expect(parsed.a.b).toBe(1);
    });

    it('11. should throw if depth exceeds custom maxDepth limit', () => {
      const payload = '{"a":{"b":1}}'; // depth 2
      expect(() => safeJsonParse(payload, { maxDepth: 1 })).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse(payload, { maxDepth: 1 })).toThrow(/Maximum JSON depth of 1 exceeded/);
    });

    it('12. should throw if depth exceeds default maxDepth limit of 64', () => {
      // Create depth of 65
      let payload = '1';
      for (let i = 0; i < 65; i++) {
        payload = `{"a":${payload}}`;
      }
      expect(() => safeJsonParse(payload)).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse(payload)).toThrow(/Maximum JSON depth of 64 exceeded/);
    });

    it('13. should handle depth tracking correctly inside strings', () => {
      // Braces inside strings shouldn't count as depth
      const payload = '{"a": "[[[[[[[[[", "b": "}}}}}}}}" }';
      const parsed = safeJsonParse<any>(payload, { maxDepth: 2 });
      expect(parsed.a).toBe('[[[[[[[[[');
      expect(parsed.b).toBe('}}}}}}}}');
    });

    it('14. should handle escaped characters in strings correctly without getting confused about depth', () => {
      const payload = '{"a": "escape \\\" { [ quote", "b": 1}';
      const parsed = safeJsonParse<any>(payload, { maxDepth: 1 });
      expect(parsed.a).toBe('escape " { [ quote');
      expect(parsed.b).toBe(1);
    });

    it('15. should clean objects that are recursively nested in arrays', () => {
      const payload = '{"items": [[{"__proto__": {"test": 1}}]]}';
      const parsed = safeJsonParse<any>(payload);
      expect(Object.prototype.hasOwnProperty.call(parsed.items[0][0], '__proto__')).toBe(false);
      expect(Object.getPrototypeOf(parsed.items[0][0])).toBe(Object.prototype);
    });

    it('16. should handle empty or null values gracefully by throwing malformed JSON', () => {
      expect(() => safeJsonParse('')).toThrow(VibeShieldDeserializationError);
      expect(() => safeJsonParse('   ')).toThrow(VibeShieldDeserializationError);
    });
  });

  describe('enforceSafeJson Middleware helper', () => {
    it('17. should return empty object for empty or whitespace-only inputs', () => {
      expect(enforceSafeJson('')).toEqual({});
      expect(enforceSafeJson('   ')).toEqual({});
    });

    // A28b: null / undefined used to be treated as an empty body; only strings are accepted now.
    it('17b. should reject null and undefined with the typed error', () => {
      expect(() => enforceSafeJson(null as any)).toThrow(VibeShieldDeserializationError);
      expect(() => enforceSafeJson(undefined as any)).toThrow(VibeShieldDeserializationError);
    });

    it('18. should parse valid JSON text', () => {
      const text = '{"user": "alice"}';
      expect(enforceSafeJson(text)).toEqual({ user: 'alice' });
    });

    it('19. should strip prototype pollution keys', () => {
      const text = '{"__proto__": {"admin": true}, "user": "bob"}';
      const parsed = enforceSafeJson(text);
      expect(parsed.user).toBe('bob');
      expect(Object.prototype.hasOwnProperty.call(parsed, '__proto__')).toBe(false);
      expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
      expect((Object.prototype as any).admin).toBeUndefined();
    });

    it('20. should obey the custom maxDepth parameter', () => {
      const text = '{"a":{"b":{"c":1}}}'; // depth 3
      expect(() => enforceSafeJson(text, 2)).toThrow(VibeShieldDeserializationError);
    });
  });

  describe('detectUnsafeDeserialization static scanner', () => {
    const scan = (code: string): Array<[string, number]> =>
      detectUnsafeDeserialization(code).findings.map((finding) => [finding.rule, finding.line]);

    it('21. should return safe=true for code with no security issues', () => {
      const code = `
        const x = JSON.parse('{"a":1}');
        console.log(x);
      `;
      const result = detectUnsafeDeserialization(code);
      expect(result.safe).toBe(true);
      expect(result.findings).toHaveLength(0);
    });

    it('22. should detect "node-serialize" imports/requires and the unserialize call', () => {
      const code = `
        const serialize = require('node-serialize');
        serialize.unserialize(payload);
      `;
      const result = detectUnsafeDeserialization(code);
      expect(result.safe).toBe(false);
      expect(result.findings.map((finding) => [finding.rule, finding.line, finding.severity])).toEqual([
        ['js-unsafe-deserializer-import', 2, 'high'],
        ['js-unsafe-deserializer-call', 3, 'critical']
      ]);
    });

    it('23. should detect "serialize-to-js" library usage', () => {
      const code = `
        import serialize from 'serialize-to-js';
        const obj = serialize.deserialize(payload);
      `;
      expect(scan(code)).toEqual([['js-unsafe-deserializer-import', 2], ['js-unsafe-deserializer-call', 3]]);
    });

    it('24. should detect "funcserialize" library usage', () => {
      expect(scan("const funcserialize = require('funcserialize');")).toEqual([['js-unsafe-deserializer-import', 1]]);
    });

    it('25. should detect eval() executing serialized data', () => {
      const code = `
        const payload = getPayload();
        eval("unserialize(" + payload + ")");
      `;
      const result = detectUnsafeDeserialization(code);
      expect(result.findings).toHaveLength(1);
      expect(result.findings[0].rule).toBe('js-eval');
      expect(result.findings[0].line).toBe(3);
    });

    it('26. should return multiple findings sorted by line number and skip comments and literal-only eval', () => {
      const code = `
        const serialize = require('node-serialize');
        // some comment about serialize-to-js
        eval("unserialize(data)");
        const fs = require('funcserialize');
        eval('(' + body + ')');
      `;
      expect(scan(code)).toEqual([
        ['js-unsafe-deserializer-import', 2],
        ['js-unsafe-deserializer-import', 5],
        ['js-eval', 6]
      ]);
    });

    it('27. should return safe=true for empty code and reject input that is not a string', () => {
      expect(detectUnsafeDeserialization('')).toEqual({ safe: true, heuristic: true, complete: true, findings: [] });
      expect(() => detectUnsafeDeserialization(null as any)).toThrow(new TypeError('code must be a string'));
    });

    it('28. should return a bounded excerpt that does not repeat string contents', () => {
      const code = "const serialize = require('node-serialize'); // secret-note";
      const result = detectUnsafeDeserialization(code);
      expect(result.findings[0].excerpt).toBe("const serialize = require('…');");
    });

    it('29. reports what the README says: eval(json) and new Function(json) (R14)', () => {
      expect(scan('const a = eval(json);')).toEqual([['js-eval', 1]]);
      expect(scan("const b = eval('(' + json + ')');")).toEqual([['js-eval', 1]]);
      expect(scan('const c = new Function(json)();')).toEqual([['js-function-constructor', 1]]);
    });

    it('30. ignores comments and strings and follows import aliases (E6, T21)', () => {
      expect(scan('// Dangerous: using serialize-to-js directly\nconst s = "node-serialize";')).toEqual([]);
      expect(scan("import { unserialize as load } from 'node-serialize';\nload(cookie);")).toEqual([
        ['js-unsafe-deserializer-import', 1],
        ['js-unsafe-deserializer-call', 2]
      ]);
    });
  });
});
