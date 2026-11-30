import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { performance } from 'node:perf_hooks';
import { validateSchema, assertValidSchema, VibeShieldSchemaError } from '../src/core/validation/schema-validator.js';
import { validateQueryPairs } from '../src/core/validation/request-validation.js';
import { validatePayload } from '../src/core/validation/validation.js';
import { isEmail, isUrl, isDate, isIpv6, isIpv4, isUuid, isPhone } from '../src/core/validation/formats.js';

const elapsed = (fn: () => unknown): number => {
  const start = performance.now();
  fn();
  return performance.now() - start;
};

describe('Schema validator — shared vectors (parity with the Python implementation)', () => {
  const { cases } = JSON.parse(readFileSync(new URL('../../../test-vectors/schema-validator.json', import.meta.url), 'utf8'));

  it.each(cases as any[])('$kind: $name', (testCase) => {
    const result =
      testCase.kind === 'schema'
        ? validateSchema(testCase.data, testCase.schema, testCase.options)
        : validateQueryPairs(testCase.pairs, testCase.schema);
    // JSON'a çevrilerek karşılaştırılır: dosyada `undefined` alanlar yoktur.
    expect(JSON.parse(JSON.stringify(result))).toEqual(testCase.expected);
  });

  it('covers every format with accepted and rejected values', () => {
    for (const format of ['email', 'uuid', 'url', 'ipv4', 'ipv6', 'date', 'phone']) {
      const names = (cases as any[]).map((c) => c.name as string);
      expect(names.some((name) => name.startsWith(`${format} accepts`))).toBe(true);
      expect(names.some((name) => name.startsWith(`${format} rejects`))).toBe(true);
    }
  });
});

describe('Schema validator — declared rules are enforced (A10 / W-10)', () => {
  it('enforces format, pattern, enum, allowNull and trim', () => {
    const check = (rule: any, value: unknown) => validateSchema({ v: value }, { v: rule }).valid;
    expect(check({ type: 'string', format: 'uuid' }, 'not-a-uuid')).toBe(false);
    expect(check({ type: 'string', format: 'url' }, 'javascript:alert(1)')).toBe(false);
    expect(check({ type: 'string', pattern: /^[a-z]+$/ }, '<script>')).toBe(false);
    expect(check({ type: 'string', enum: ['user', 'admin'] }, 'superadmin')).toBe(false);
    expect(check({ type: 'string', allowNull: false }, null)).toBe(false);
    expect(check({ type: 'string', trim: true, min: 3 }, '        ')).toBe(false);
  });

  it('the compatibility wrapper validatePayload uses the same engine (A25)', () => {
    expect(validatePayload({ v: 'a', isAdmin: true, $where: '1' }, { v: { type: 'string' } }).isValid).toBe(false);
    expect(validatePayload({ v: NaN }, { v: { type: 'number', min: 1, max: 5 } }).isValid).toBe(false);
    expect(validatePayload({ v: [null, null] }, { v: { type: 'array', elementSchema: { type: 'string' } } }).isValid).toBe(false);
    expect(validatePayload({}, { constructor: { type: 'string', required: true } } as any).isValid).toBe(false);
    expect(validatePayload({ id: 'nope' }, { id: { type: 'string', format: 'uuid' } }).errors).toEqual({ id: 'Invalid uuid format' });
    expect(validatePayload('x', {}).errors).toEqual({ _root: 'Root data must be an object' });
    expect(validatePayload({ v: 'ok' }, { v: { type: 'string' } })).toEqual({ isValid: true, errors: null });
  });
});

describe('Schema validator — fail closed on an unenforceable schema (A23)', () => {
  const invalidSchemas: Record<string, any> = {
    'unknown type': { v: { type: 'integer' } },
    'missing type': { v: { required: true } },
    'unknown format': { v: { type: 'string', format: 'hostname' } },
    'format inherited from Object.prototype': { v: { type: 'string', format: 'constructor' } },
    'type inherited from Object.prototype': { v: { type: 'toString' } },
    'misspelled rule': { v: { type: 'string', requried: true } },
    'min on object (was silently ignored)': { v: { type: 'object', min: 1 } },
    'format on number': { v: { type: 'number', format: 'email' } },
    'pattern on number': { v: { type: 'number', pattern: /1/ } },
    'schema on string': { v: { type: 'string', schema: {} } },
    'elementSchema on object': { v: { type: 'object', elementSchema: { type: 'string' } } },
    'non-numeric min': { v: { type: 'string', min: '3' } },
    'NaN max': { v: { type: 'number', max: NaN } },
    'enum that is not an array': { v: { type: 'string', enum: 'admin' } },
    'enum with an object': { v: { type: 'string', enum: [{}] } },
    'invalid pattern source': { v: { type: 'string', pattern: '(' } },
    'pattern that is not a RegExp': { v: { type: 'string', pattern: 5 } },
    'non-boolean required': { v: { type: 'string', required: 'yes' } },
    'nested unknown type': { o: { type: 'object', schema: { v: { type: 'int' } } } },
    'unknown element type': { a: { type: 'array', elementSchema: { type: 'any' } } },
    'rule that is not an object': { v: 'string' },
    '__proto__ field': JSON.parse('{"__proto__": {"type": "string"}}'),
  };

  it.each(Object.entries(invalidSchemas))('%s throws VibeShieldSchemaError', (_name, schema) => {
    expect(() => validateSchema({ v: { $ne: 1 } }, schema)).toThrow(VibeShieldSchemaError);
    expect(() => assertValidSchema(schema)).toThrow(VibeShieldSchemaError);
  });

  it('rejects a schema that is not an object', () => {
    expect(() => validateSchema({}, null as any)).toThrow(VibeShieldSchemaError);
    expect(() => validateSchema({}, [] as any)).toThrow(VibeShieldSchemaError);
  });

  it('accepts every documented rule', () => {
    expect(() =>
      assertValidSchema({
        s: { type: 'string', required: true, allowNull: true, trim: true, min: 1, max: 5, format: 'email', pattern: /a/, enum: ['a'] },
        n: { type: 'number', min: 0, max: 1, enum: [0, 1] },
        b: { type: 'boolean', enum: [true] },
        o: { type: 'object', schema: { x: { type: 'string' } } },
        a: { type: 'array', min: 0, max: 2, elementSchema: { type: 'number' } },
        optionalRule: { type: 'string', min: undefined },
      })
    ).not.toThrow();
  });
});

describe('Schema validator — errors never echo submitted values (A15)', () => {
  it('reports field path and message only', () => {
    const result = validateSchema(
      { password: 'hunter2', ssn: '123-45-6789', role: 'root', extra: 'top-secret-token', n: 'card-4111111111111111' },
      {
        password: { type: 'string', min: 12 },
        ssn: { type: 'string', pattern: /^\d{9}$/ },
        role: { type: 'string', enum: ['user'] },
        n: { type: 'number' },
      }
    );
    expect(result.valid).toBe(false);
    expect(result.errors).toHaveLength(5);
    for (const error of result.errors) {
      expect(Object.keys(error).filter((key) => !['field', 'message', 'expected'].includes(key))).toEqual([]);
    }
    const serialized = JSON.stringify(result);
    for (const secret of ['hunter2', '123-45-6789', 'root', 'top-secret-token', '4111111111111111']) {
      expect(serialized).not.toContain(secret);
    }
  });

  it('does not reveal the pattern source either', () => {
    const result = validateSchema({ v: 'x' }, { v: { type: 'string', pattern: /^internal-[0-9]+$/ } });
    expect(result.errors).toEqual([{ field: 'v', message: 'Value does not match pattern' }]);
  });
});

describe('Schema validator — stateful RegExp flags (A16)', () => {
  it.each([/^[a-z]+$/g, /^[a-z]+$/y, /^[a-z]+$/gy])('%s gives the same answer on every call', (pattern) => {
    const schema = { v: { type: 'string' as const, pattern } };
    const answers = Array.from({ length: 6 }, () => validateSchema({ v: 'hello' }, schema).valid);
    expect(answers).toEqual([true, true, true, true, true, true]);
    expect(pattern.lastIndex).toBe(0);
    expect(validateSchema({ v: 'HELLO' }, schema).valid).toBe(false);
  });

  it('keeps the other flags', () => {
    expect(validateSchema({ v: 'HELLO' }, { v: { type: 'string', pattern: /^[a-z]+$/gi } }).valid).toBe(true);
  });

  it('accepts a pattern source string', () => {
    const schema = { v: { type: 'string' as const, pattern: '^[0-9]{3}$' } };
    expect(validateSchema({ v: '123' }, schema).valid).toBe(true);
    expect(validateSchema({ v: '1234' }, schema).valid).toBe(false);
  });
});

describe('Schema validator — own properties only (A24 / G-14)', () => {
  it('rejects prototype-chain names as unknown fields', () => {
    const data = JSON.parse('{"v":"a","toString":"x","constructor":{"a":1},"hasOwnProperty":1,"__proto__":{"x":1}}');
    const result = validateSchema(data, { v: { type: 'string' } });
    expect(result.valid).toBe(false);
    expect(result.errors.map((error) => error.field)).toEqual(['toString', 'constructor', 'hasOwnProperty', '__proto__']);
  });

  it('does not let an inherited property satisfy required', () => {
    const inherited = Object.create({ v: 'inherited' });
    expect(validateSchema(inherited, { v: { type: 'string', required: true } }).valid).toBe(false);
    expect(validateSchema({}, { constructor: { type: 'object', required: true } } as any).valid).toBe(false);
    expect(validateSchema({}, { toString: { type: 'string', required: true } } as any).valid).toBe(false);
  });

  it('never returns a polluted or shared object', () => {
    const data = JSON.parse('{"o":{"a":{"b":1},"__proto__":{"polluted":true}},"list":[{"x":1}]}');
    const result = validateSchema(data, { o: { type: 'object' }, list: { type: 'array' } });
    expect(result.valid).toBe(true);
    expect(Object.keys(result.sanitizedData.o)).toEqual(['a']);
    expect(result.sanitizedData.o.polluted).toBeUndefined();
    expect(Object.getPrototypeOf(result.sanitizedData.o)).toBe(Object.prototype);
    // derin kopya: çıktıyı değiştirmek girdiyi etkilemez
    result.sanitizedData.o.a.b = 2;
    result.sanitizedData.list[0].x = 2;
    expect(data.o.a.b).toBe(1);
    expect(data.list[0].x).toBe(1);
    expect(({} as any).polluted).toBeUndefined();
  });

  it('rejects class instances where a plain object is expected (A26)', () => {
    for (const value of [new Map([['a', 1]]), new Date(), new (class Custom {})(), /x/]) {
      const result = validateSchema({ v: value }, { v: { type: 'object' } });
      expect(result.valid).toBe(false);
      expect(result.errors[0].message).toMatch(/^Expected type object, got /);
    }
    expect(validateSchema(new Map(), {}).errors[0].message).toBe('Root data must be an object');
  });
});

describe('Schema validator — value edge cases (A25 / A26)', () => {
  it('rejects NaN and Infinity as numbers', () => {
    const schema = { v: { type: 'number' as const, min: 1, max: 5 } };
    expect(validateSchema({ v: NaN }, schema).errors[0].message).toBe('Expected type number, got NaN');
    expect(validateSchema({ v: Infinity }, schema).errors[0].message).toBe('Expected type number, got Infinity');
    expect(validateSchema({ v: -Infinity }, schema).errors[0].message).toBe('Expected type number, got -Infinity');
  });

  it('rejects an empty required string, also after trim', () => {
    expect(validateSchema({ v: '' }, { v: { type: 'string', required: true } }).valid).toBe(false);
    expect(validateSchema({ v: '   ' }, { v: { type: 'string', required: true, trim: true } }).valid).toBe(false);
    expect(validateSchema({ v: '' }, { v: { type: 'string' } }).valid).toBe(true);
  });

  it('rejects undefined array elements and holes', () => {
    const typed = { v: { type: 'array' as const, elementSchema: { type: 'number' as const } } };
    expect(validateSchema({ v: [1, undefined, 3] }, typed).errors).toEqual([
      { field: 'v[1]', message: 'Field is required', expected: 'number' },
    ]);
    // eslint-disable-next-line no-sparse-arrays
    expect(validateSchema({ v: [1, , 3] }, typed).valid).toBe(false);
    expect(validateSchema({ v: [1, undefined, 3] }, { v: { type: 'array' } }).valid).toBe(false);
  });

  it('rejects null array elements unless allowNull is set', () => {
    expect(validateSchema({ v: [null, null] }, { v: { type: 'array', elementSchema: { type: 'string' } } }).valid).toBe(false);
  });

  it('treats an explicit undefined value as missing', () => {
    expect(validateSchema({ v: undefined }, { v: { type: 'string' } })).toEqual({ valid: true, errors: [], sanitizedData: {} });
    expect(validateSchema({ v: undefined }, { v: { type: 'string', required: true } }).valid).toBe(false);
  });

  it('measures string length in code points, like Python', () => {
    expect(validateSchema({ v: '😀😀' }, { v: { type: 'string', max: 3 } }).valid).toBe(true);
    expect(validateSchema({ v: '😀😀😀😀' }, { v: { type: 'string', max: 3 } }).valid).toBe(false);
  });

  it('strip mode drops unknown fields instead of rejecting them', () => {
    const result = validateSchema({ a: 'x', utm_source: 'news' }, { a: { type: 'string' } }, { unknownFields: 'strip' });
    expect(result).toEqual({ valid: true, errors: [], sanitizedData: { a: 'x' } });
  });
});

describe('Format checks — correctness (A23)', () => {
  it('ipv6 accepts compressed forms', () => {
    for (const value of ['::1', '2001:db8::1', 'fe80::1ff:fe23:4567:890a', '::', '::ffff:10.0.0.1']) expect(isIpv6(value)).toBe(true);
    for (const value of ['1::2::3', '1:2:3', ':::', 'fe80::1%eth0']) expect(isIpv6(value)).toBe(false);
  });

  it('uuid accepts nil and v7', () => {
    expect(isUuid('00000000-0000-0000-0000-000000000000')).toBe(true);
    expect(isUuid('018f4b3c-7b1a-7c3e-8f2a-1b2c3d4e5f60')).toBe(true);
    expect(isUuid('018f4b3c-7b1a-7c3e-8f2a-1b2c3d4e5f6')).toBe(false);
  });

  it('date rejects impossible calendar days and accepts minutes-only times', () => {
    for (const value of ['2023-02-30', '2023-02-31T00:00:00Z', '2023-06-31', '0000-01-01', '2023-01-01T24:00:00']) expect(isDate(value)).toBe(false);
    for (const value of ['2023-01-01T10:00Z', '2024-02-29', '2023-12-31T23:59:59.5+03:00']) expect(isDate(value)).toBe(true);
  });

  it('url is limited to http/https without whitespace, control characters or markup', () => {
    for (const value of ['http://a', 'https://example.com/a?b=c#d', 'http://[::1]:3000/']) expect(isUrl(value)).toBe(true);
    for (const value of ['http://a b', 'http://ex\u0000ample.com', 'https://x.y/"><script>alert(1)</script>', 'javascript:alert(1)', 'ftp://a', 'https://user@host/']) {
      expect(isUrl(value)).toBe(false);
    }
  });

  it('ipv4 rejects leading zeros', () => {
    expect(isIpv4('010.010.010.010')).toBe(false);
    expect(isIpv4('10.10.10.10')).toBe(true);
  });

  it('email follows one sane rule', () => {
    for (const value of ['a@b..com', '.@..aa', 'a@-.-.cc', 'a@b.co\n']) expect(isEmail(value)).toBe(false);
    for (const value of ["o'brien@example.com", 'üser@example.com']) expect(isEmail(value)).toBe(true);
  });

  it('phone needs at least 7 digits', () => {
    expect(isPhone('12')).toBe(false);
    expect(isPhone('+905551234567')).toBe(true);
  });
});

describe('Format checks — linear time on hostile input (A11)', () => {
  const size = 100_000;
  const hostile: Record<string, string[]> = {
    email: [`a@${'.'.repeat(size)}@`, `${'a'.repeat(size)}@`, `a@${'a.'.repeat(size / 2)}`, `${'a@'.repeat(size / 2)}`, `a@${'-'.repeat(size)}.com`],
    url: [`http://${'a.'.repeat(size / 2)}`, `http://a/${'%'.repeat(size)}`, `http://${'['.repeat(size)}`, `http://${':'.repeat(size)}`, `https://a/${' '.repeat(size)}`],
    ipv4: ['1.'.repeat(size / 2), '1'.repeat(size)],
    ipv6: [':'.repeat(size), '1:'.repeat(size / 2), `::${'f'.repeat(size)}`],
    uuid: ['0'.repeat(size), '-'.repeat(size)],
    date: ['2023-01-01T' + '1'.repeat(size), `2023-01-01T10:00:00.${'9'.repeat(size)}`],
    phone: ['+' + '1'.repeat(size), '1'.repeat(size) + 'x'],
  };

  for (const [format, inputs] of Object.entries(hostile)) {
    it.each(inputs.map((input, index) => [index, input] as const))(`${format} input #%i finishes within 100 ms`, (_index, input) => {
      const schema = { v: { type: 'string' as const, format: format as any } };
      validateSchema({ v: 'warm-up' }, schema);
      let valid = true;
      const ms = elapsed(() => {
        valid = validateSchema({ v: input }, schema).valid;
      });
      expect(valid).toBe(false);
      expect(ms).toBeLessThan(100);
    });
  }

  it('the legacy validatePayload email path is linear too', () => {
    const input = `a@${'.'.repeat(80_000)}@`;
    const ms = elapsed(() => validatePayload({ v: input }, { v: { type: 'string', format: 'email' } }));
    expect(ms).toBeLessThan(100);
  });

  it('trim and length checks are linear', () => {
    const ms = elapsed(() => validateSchema({ v: ' '.repeat(size) + '😀'.repeat(size) }, { v: { type: 'string', trim: true, max: 10 } }));
    expect(ms).toBeLessThan(100);
  });
});
