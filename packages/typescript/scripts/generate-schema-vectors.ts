/**
 * Regenerates `test-vectors/schema-validator.json` from the TypeScript implementation.
 * Both test suites (vitest and pytest) assert every case, so the Python implementation
 * must produce byte-identical results and messages.
 *
 * Run with: npx vite-node scripts/generate-schema-vectors.ts
 */

import { writeFileSync } from 'node:fs';
import { validateSchema } from '../src/core/validation/schema-validator.js';
import { validateQueryPairs } from '../src/core/validation/request-validation.js';

type Json = any;

interface SchemaCase {
  kind: 'schema';
  name: string;
  schema: Json;
  data: Json;
  options?: Json;
}

interface QueryCase {
  kind: 'query';
  name: string;
  schema: Json;
  pairs: [string, string][];
}

const cases: Array<SchemaCase | QueryCase> = [];
const schemaCase = (name: string, schema: Json, data: Json, options?: Json) =>
  cases.push(options ? { kind: 'schema', name, schema, data, options } : { kind: 'schema', name, schema, data });
const queryCase = (name: string, schema: Json, pairs: [string, string][]) =>
  cases.push({ kind: 'query', name, schema, pairs });

// --- Root -------------------------------------------------------------------
for (const root of ['text', 42, true, null, [1, 2], []]) {
  schemaCase(`root ${JSON.stringify(root)} is rejected`, { a: { type: 'string' } }, root);
}
schemaCase('empty object, empty schema', {}, {});
schemaCase('optional field may be missing', { a: { type: 'string' } }, {});

// --- Types (no coercion) ------------------------------------------------------
const samples: Json[] = ['x', '', '12', 0, 1, -1.5, true, false, null, {}, { k: 1 }, [], [1]];
for (const type of ['string', 'number', 'boolean', 'object', 'array']) {
  for (const sample of samples) {
    schemaCase(`type ${type} with ${JSON.stringify(sample)}`, { v: { type } }, { v: sample });
  }
}

// --- required / allowNull / trim ----------------------------------------------
schemaCase('required missing', { v: { type: 'string', required: true } }, {});
schemaCase('required empty string', { v: { type: 'string', required: true } }, { v: '' });
schemaCase('required whitespace without trim is kept', { v: { type: 'string', required: true } }, { v: '   ' });
schemaCase('required whitespace with trim', { v: { type: 'string', required: true, trim: true } }, { v: '   ' });
schemaCase('optional empty string', { v: { type: 'string' } }, { v: '' });
schemaCase('trim', { v: { type: 'string', trim: true } }, { v: '\t  Bob  \n' });
schemaCase('trim then min', { v: { type: 'string', trim: true, min: 3 } }, { v: '        ' });
schemaCase('trim then max', { v: { type: 'string', trim: true, max: 3 } }, { v: '  abc  ' });
schemaCase('null not allowed', { v: { type: 'number' } }, { v: null });
schemaCase('null not allowed (explicit)', { v: { type: 'number', allowNull: false } }, { v: null });
schemaCase('null allowed', { v: { type: 'number', allowNull: true } }, { v: null });
schemaCase('null allowed and required', { v: { type: 'string', allowNull: true, required: true } }, { v: null });
schemaCase('required number zero', { v: { type: 'number', required: true } }, { v: 0 });
schemaCase('required boolean false', { v: { type: 'boolean', required: true } }, { v: false });
schemaCase('required empty array', { v: { type: 'array', required: true } }, { v: [] });

// --- min / max ------------------------------------------------------------------
for (const value of ['', 'a', 'ab', 'abc', 'abcd']) {
  schemaCase(`string length ${value.length} in [2,3]`, { v: { type: 'string', min: 2, max: 3 } }, { v: value });
}
schemaCase('length counts code points (emoji)', { v: { type: 'string', max: 3 } }, { v: '😀😀' });
schemaCase('length counts code points (4 emoji)', { v: { type: 'string', max: 3 } }, { v: '😀😀😀😀' });
schemaCase('length counts code points (min)', { v: { type: 'string', min: 3 } }, { v: '😀😀' });
for (const value of [0, 1, 1.5, 5, 5.01, -3, 100]) {
  schemaCase(`number ${value} in [1,5]`, { v: { type: 'number', min: 1, max: 5 } }, { v: value });
}
schemaCase('fractional bounds', { v: { type: 'number', min: 0.5, max: 2.5 } }, { v: 0.25 });
schemaCase('fractional bounds upper', { v: { type: 'number', min: 0.5, max: 2.5 } }, { v: 3 });
for (const value of [[], [1], [1, 2], [1, 2, 3]]) {
  schemaCase(`array of ${value.length} in [1,2]`, { v: { type: 'array', min: 1, max: 2 } }, { v: value });
}
schemaCase('both bounds violated at once', { v: { type: 'string', min: 5, max: 2 } }, { v: 'abc' });

// --- enum / pattern ---------------------------------------------------------------
schemaCase('enum match', { v: { type: 'string', enum: ['user', 'admin'] } }, { v: 'admin' });
schemaCase('enum miss', { v: { type: 'string', enum: ['user', 'admin'] } }, { v: 'superadmin' });
schemaCase('enum is strict: true is not 1', { v: { type: 'boolean', enum: [1] } }, { v: true });
schemaCase('enum is strict: 1 is not true', { v: { type: 'number', enum: [true, 2.5] } }, { v: 1 });
schemaCase('enum is strict: "1" is not 1', { v: { type: 'string', enum: [1, 2] } }, { v: '1' });
schemaCase('numeric enum match', { v: { type: 'number', enum: [1, 2.5] } }, { v: 2.5 });
schemaCase('numeric enum integer match', { v: { type: 'number', enum: [1, 2.5] } }, { v: 1 });
schemaCase('boolean enum', { v: { type: 'boolean', enum: [true] } }, { v: false });
schemaCase('enum applies after trim', { v: { type: 'string', trim: true, enum: ['a'] } }, { v: ' a ' });
schemaCase('pattern match', { v: { type: 'string', pattern: '^[A-Z]{3}-[0-9]{3}$' } }, { v: 'ABC-123' });
schemaCase('pattern miss', { v: { type: 'string', pattern: '^[A-Z]{3}-[0-9]{3}$' } }, { v: 'abc-123' });
schemaCase('pattern: $ does not accept a trailing newline', { v: { type: 'string', pattern: '^[a-z]+$' } }, { v: 'abc\n' });
schemaCase('pattern: escaped \\$ stays literal', { v: { type: 'string', pattern: '^\\$[0-9]+$' } }, { v: '$15' });
schemaCase('pattern: $ inside a class stays literal', { v: { type: 'string', pattern: '^[$a]+$' } }, { v: '$a$' });
schemaCase('pattern is unanchored unless written so', { v: { type: 'string', pattern: '[0-9]' } }, { v: 'ab1cd' });
schemaCase('pattern hostile input', { v: { type: 'string', pattern: '^[a-z]+$' } }, { v: '<script>' });

// --- formats ------------------------------------------------------------------------
const formats: Record<string, { valid: string[]; invalid: string[] }> = {
  email: {
    valid: [
      'test@example.com', 'a@b.co', "o'brien@example.com", 'üser@example.com', 'first.last+tag@sub.example.org',
      'x_y%z@ex-ample.com', 'user@xn--mnchen-3ya.de', 'A@B.CO',
    ],
    invalid: [
      '', 'invalid-email', '@example.com', 'a@', 'a@b', 'a@b..com', '.@..aa', 'a@-.-.cc', 'a@b.c', 'a@b.co\n',
      'a b@example.com', 'a@exa mple.com', 'a@@example.com', 'a@b@example.com', '.a@example.com', 'a.@example.com',
      'a..b@example.com', 'a@example.com.', 'a@.example.com', 'a@-example.com', 'a@example-.com', 'a@example.123',
      'a@example.c-', '<script>@example.com', 'a"b@example.com', 'a@exa_mple.com', 'a@b.co ', ' a@b.co',
      'a\u0000@b.co', 'a b@example.com', `${'a'.repeat(65)}@example.com`, `a@${'b'.repeat(64)}.com`,
      `a@${'b.'.repeat(126)}com`,
    ],
  },
  uuid: {
    valid: [
      '123e4567-e89b-12d3-a456-426614174000', '00000000-0000-0000-0000-000000000000',
      '018f4b3c-7b1a-7c3e-8f2a-1b2c3d4e5f60', 'FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF',
      '550e8400-e29b-41d4-a716-446655440000',
    ],
    invalid: [
      '', 'not-a-uuid', '123e4567-e89b', '123e4567e89b12d3a456426614174000', '123e4567-e89b-12d3-a456-42661417400g',
      '123e4567-e89b-12d3-a456-426614174000\n', '{123e4567-e89b-12d3-a456-426614174000}',
      ' 123e4567-e89b-12d3-a456-426614174000', '123e4567-e89b-12d3-a456-4266141740000',
    ],
  },
  url: {
    valid: [
      'https://example.com/path', 'http://a', 'http://localhost:3000/x?y=1#z', 'HTTPS://EXAMPLE.COM', 'https://example.com',
      'http://192.168.1.1:8080/', 'http://[::1]:8080/a', 'http://[2001:db8::1]/', 'https://example.com/a%20b?q=%C3%BC',
      'https://münchen.de/çay', "https://example.com/a'b(c)!*;,~", 'https://example.com:65535/', 'https://a.b-c.d/?x[]=1&y=1',
    ],
    invalid: [
      '', 'invalid-url', 'ftp://example.com', 'javascript:alert(1)', 'http://', 'http:///path', 'https://?x=1', 'http://a b',
      'http://ex\u0000ample.com', 'https://x.y/"><script>alert(1)</script>', 'https://example.com\n', ' https://example.com',
      'https://user:pass@example.com/', 'https://example.com@evil.com/', 'https://example.com:99999/', 'https://example.com:/',
      'https://example.com:80a/', 'http://[::1', 'http://[zz::1]/', 'http://[::1]x/', 'https://exa_mple.com/', 'https://-a.com/',
      'https://a..b/', 'https://example.com./', 'https://example.com/%zz', 'https://example.com/a%2', 'https://example.com/a\\b',
      'https://example.com/a\tb', 'https://example.com/`x`', 'https://example.com/{x}', '//example.com', 'https:/example.com',
      'https://example.com/ ', `https://example.com/${'a'.repeat(2048)}`,
    ],
  },
  ipv4: {
    valid: ['192.168.1.1', '0.0.0.0', '255.255.255.255', '1.2.3.4', '10.0.0.200'],
    invalid: [
      '', '256.0.0.1', '999.999.999.999', '1.2.3', '1.2.3.4.5', '010.010.010.010', '1.2.3.04', '1.2.3.4\n', ' 1.2.3.4',
      '1.2.3.4 ', '1.2.3.-4', '1..3.4', 'a.b.c.d', '0x7f.0.0.1', '1.2.3.４',
    ],
  },
  ipv6: {
    valid: [
      '2001:0db8:85a3:0000:0000:8a2e:0370:7334', '::1', '::', '2001:db8::1', 'fe80::1ff:fe23:4567:890a', '1::',
      '::ffff:192.168.1.1', '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:1.2.3.4', '2001:DB8::A', '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8',
    ],
    invalid: [
      '', 'invalid-ipv6', '2001:xyz', ':', ':::', '1:::2', '1::2::3', '1:2:3:4:5:6:7', '1:2:3:4:5:6:7:8:9', '12345::1',
      '::1\n', '::g', 'fe80::1%eth0', '1:2:3:4:5:6:7:8::', '::1.2.3', '::1.2.3.256', '1.2.3.4::', '1:2:3:4:5:6:7:1.2.3.4',
      ' ::1', '[::1]', '1:2:3:4::5:6:7:8',
    ],
  },
  phone: {
    valid: ['+12345678901', '+1234567890', '1234567', '+905551234567', '123456789012345'],
    invalid: [
      '', '12', '+12345', '0', '+0123456789', 'invalid-phone', '+1 234 567 8901', '+1-234-567-8901', '1234567890123456',
      '+12345678901\n', '++12345678901', '+1234567890١',
    ],
  },
  date: {
    valid: [
      '2026-06-17', '2026-06-17T12:00:00Z', '2026-06-17T19:53:25Z', '2023-01-01T10:00Z', '2023-01-01T10:00',
      '2024-02-29', '2000-02-29', '2023-12-31T23:59:59.999Z', '2023-06-30T00:00:00+03:00', '2023-06-30T00:00:00-0530',
      '2023-06-30T00:00:00', '0001-01-01', '9999-12-31', '2023-06-30T00:00:00.123456789+14:00',
    ],
    invalid: [
      '', 'not-a-date', '2026/06/17', '2023-02-30', '2023-02-31T00:00:00Z', '2023-02-29', '1900-02-29', '2023-06-31',
      '2023-13-01', '2023-00-10', '2023-01-00', '2023-01-32', '0000-01-01', '2023-01-01T24:00:00', '2023-01-01T23:60:00',
      '2023-01-01T23:59:60', '2023-01-01T10', '2023-01-01T10:00:00+24:00', '2023-01-01T10:00:00+10:60', '2023-01-01\n',
      '2023-1-1', '23-01-01', '2023-01-01 10:00:00', '2023-01-01t10:00:00z', '2023-01-01T10:00:00.Z', '2023-01-01Z',
      ' 2023-01-01', '２０２３-01-01',
    ],
  },
};
for (const [format, { valid, invalid }] of Object.entries(formats)) {
  for (const value of valid) schemaCase(`${format} accepts ${JSON.stringify(value)}`, { v: { type: 'string', format } }, { v: value });
  for (const value of invalid) schemaCase(`${format} rejects ${JSON.stringify(value)}`, { v: { type: 'string', format } }, { v: value });
}
schemaCase('format with max: both reported', { v: { type: 'string', format: 'email', max: 5 } }, { v: 'not an email' });

// --- whitelist / own properties -----------------------------------------------------
schemaCase('unknown root field', { name: { type: 'string' } }, { name: 'Alice', age: 30 });
schemaCase('several unknown fields keep input order', { name: { type: 'string' } }, { zeta: 1, name: 'A', isAdmin: true, $where: '1' });
schemaCase('prototype-chain names are unknown fields', { v: { type: 'string' } }, { v: 'a', toString: 'x', constructor: { a: 1 }, hasOwnProperty: 1 });
schemaCase('schema key "constructor" is not satisfied by inheritance', { constructor: { type: 'string', required: true } }, {});
schemaCase('schema key "toString" accepts an own value', { toString: { type: 'string', required: true } }, { toString: 'own' });
schemaCase('strip mode drops unknown fields', { name: { type: 'string' } }, { name: 'Alice', age: 30, nested: { a: 1 } }, { unknownFields: 'strip' });
schemaCase('strip mode still validates known fields', { name: { type: 'string', required: true } }, { age: 30 }, { unknownFields: 'strip' });

// --- nested objects and arrays -------------------------------------------------------
const deepSchema = {
  user: {
    type: 'object',
    required: true,
    schema: {
      profile: {
        type: 'object',
        required: true,
        schema: {
          email: { type: 'string', required: true, format: 'email' },
          age: { type: 'number', min: 18 },
        },
      },
    },
  },
  cart: {
    type: 'object',
    schema: {
      items: {
        type: 'array',
        min: 1,
        elementSchema: {
          type: 'object',
          schema: { productId: { type: 'string', required: true }, quantity: { type: 'number', min: 1 } },
        },
      },
    },
  },
  tags: { type: 'array', elementSchema: { type: 'string', min: 2, trim: true } },
};
schemaCase('deep valid', deepSchema, {
  user: { profile: { email: 'test@example.com', age: 25 } },
  cart: { items: [{ productId: 'abc', quantity: 2 }] },
  tags: [' premium ', 'vip'],
});
schemaCase('deep missing required', deepSchema, { user: { profile: { age: 25 } } });
schemaCase('deep missing object', deepSchema, {});
schemaCase('deep array element errors', deepSchema, {
  user: { profile: { email: 'test@example.com', age: 25 } },
  cart: { items: [{ productId: 'abc', quantity: 2 }, { productId: 'def', quantity: 0 }, { quantity: 1, extra: true }] },
});
schemaCase('deep primitive array errors', deepSchema, { user: { profile: { email: 'test@example.com' } }, tags: ['ok', 'a', 3, null] });
schemaCase('deep type mismatch', deepSchema, { user: { profile: { email: 123, age: '25' } } });
schemaCase('deep unknown nested field', deepSchema, { user: { profile: { email: 'a@b.co', role: 'admin' }, isAdmin: true } });
schemaCase('deep empty array violates min', deepSchema, { user: { profile: { email: 'a@b.co' } }, cart: { items: [] } });
schemaCase('object where array expected', deepSchema, { user: { profile: { email: 'a@b.co' } }, cart: { items: { 0: 'x' } } });
schemaCase('strip mode applies to nested objects', deepSchema, { user: { profile: { email: 'a@b.co', role: 'admin' }, isAdmin: true }, x: 1 }, { unknownFields: 'strip' });
schemaCase('null array element', { v: { type: 'array', elementSchema: { type: 'number' } } }, { v: [1, null, 3] });
schemaCase('null array element allowed', { v: { type: 'array', elementSchema: { type: 'number', allowNull: true } } }, { v: [1, null, 3] });
schemaCase('array of arrays', { v: { type: 'array', elementSchema: { type: 'array', max: 2, elementSchema: { type: 'boolean' } } } }, { v: [[true], [true, false, true], [1]] });
schemaCase('free-form object is copied', { o: { type: 'object' } }, { o: { a: [1, { b: null }], c: 'x' } });
schemaCase('free-form array is copied', { a: { type: 'array' } }, { a: [1, 'two', [3], { four: 4 }, null] });

let tooDeep: Json = 'leaf';
for (let i = 0; i < 70; i++) tooDeep = { n: tooDeep };
schemaCase('free-form object deeper than 64 levels', { o: { type: 'object' } }, { o: tooDeep });
let deepEnough: Json = 'leaf';
for (let i = 0; i < 64; i++) deepEnough = [deepEnough];
schemaCase('free-form array exactly 64 levels', { a: { type: 'array' } }, { a: deepEnough });

// --- secrets never appear in errors ---------------------------------------------------
schemaCase('errors never echo submitted values', { password: { type: 'string', min: 12 }, ssn: { type: 'string', pattern: '^[0-9]{9}$' }, pin: { type: 'number', max: 9999 } }, { password: 'hunter2', ssn: '123-45-6789', pin: 123456 });

// --- query strings (string sources are coerced to the schema's number / boolean) -----
const listSchema = {
  page: { type: 'number', min: 1 },
  limit: { type: 'number', min: 1, max: 100 },
  active: { type: 'boolean' },
  q: { type: 'string', trim: true, max: 10 },
  tags: { type: 'array', max: 3, elementSchema: { type: 'string' } },
  ids: { type: 'array', elementSchema: { type: 'number' } },
};
queryCase('typical list query', listSchema, [['page', '2'], ['limit', '10'], ['active', 'true'], ['q', ' shoes ']]);
queryCase('empty query', listSchema, []);
queryCase('out of range numbers', listSchema, [['page', '-5'], ['limit', '99999']]);
queryCase('not a number', listSchema, [['page', 'abc']]);
queryCase('number formats that are not coerced', listSchema, [['page', '1e3'], ['limit', '0x10']]);
queryCase('padded number is not coerced', listSchema, [['page', ' 2']]);
queryCase('leading zero is not coerced', listSchema, [['page', '02']]);
queryCase('empty value is not a number', listSchema, [['page', '']]);
queryCase('decimal number', { ratio: { type: 'number', min: 0, max: 1 } }, [['ratio', '0.25']]);
queryCase('negative decimal', { delta: { type: 'number' } }, [['delta', '-12.5']]);
queryCase('very long digit string is not coerced', { n: { type: 'number' } }, [['n', '12345678901234567890']]);
queryCase('boolean false', listSchema, [['active', 'false']]);
queryCase('boolean spelled differently is rejected', listSchema, [['active', '1']]);
queryCase('boolean is case sensitive', listSchema, [['active', 'True']]);
queryCase('unknown parameters are dropped, not rejected', listSchema, [['utm_source', 'news'], ['page', '1'], ['$where', '1']]);
queryCase('repeated key for a scalar is rejected', listSchema, [['page', '1'], ['page', '2']]);
queryCase('repeated key becomes an array', listSchema, [['tags', 'a'], ['tags', 'b']]);
queryCase('single value becomes a one-item array', listSchema, [['tags', 'a']]);
queryCase('array max applies', listSchema, [['tags', 'a'], ['tags', 'b'], ['tags', 'c'], ['tags', 'd']]);
queryCase('array elements are coerced', listSchema, [['ids', '1'], ['ids', '2'], ['ids', 'x']]);
queryCase('required parameter missing', { token: { type: 'string', required: true } }, [['other', '1']]);
queryCase('required parameter empty', { token: { type: 'string', required: true } }, [['token', '']]);
queryCase('prototype names are plain keys', { constructor: { type: 'string' }, v: { type: 'string' } }, [['__proto__', 'x'], ['constructor', 'c'], ['toString', 't']]);
queryCase('format in query', { id: { type: 'string', format: 'uuid', required: true } }, [['id', 'not-a-uuid']]);
queryCase('enum in query', { sort: { type: 'string', enum: ['asc', 'desc'] } }, [['sort', 'desc']]);
queryCase('numeric enum in query', { size: { type: 'number', enum: [10, 20] } }, [['size', '20']]);
queryCase('object type cannot come from a query', { filter: { type: 'object' } }, [['filter', '{"a":1}']]);

// --- error cap: at most 100 errors, then one "Too many validation errors" entry ------------
const many = (count: number, make: (index: number) => Json): Json[] => Array.from({ length: count }, (_unused, index) => make(index));
schemaCase('exactly 100 errors are all reported', { v: { type: 'array', elementSchema: { type: 'number' } } }, { v: many(100, () => 'x') });
schemaCase('101 errors are capped', { v: { type: 'array', elementSchema: { type: 'number' } } }, { v: many(101, () => 'x') });
schemaCase('wrong-typed array items are capped', { v: { type: 'array', elementSchema: { type: 'number' } } }, { v: many(150, () => 'x') });
schemaCase('unknown fields are capped', { a: { type: 'string' } }, Object.fromEntries(many(150, (index) => [`k${index}`, index])));
schemaCase('nested errors count towards the same cap', { rows: { type: 'array', elementSchema: { type: 'object', schema: { n: { type: 'number', required: true } } } } }, { rows: many(80, () => ({ n: 'x', extra: 1 })) });
queryCase('repeated query values are capped', { ids: { type: 'array', elementSchema: { type: 'number' } } }, many(150, () => ['ids', 'x']) as [string, string][]);

// --- reported field paths are truncated to 100 code points -----------------------------
schemaCase('long unknown key is truncated in the field path', { a: { type: 'string' } }, { ['k'.repeat(300)]: 1 });
schemaCase('field of exactly 100 characters is not truncated', { a: { type: 'string' } }, { ['k'.repeat(100)]: 1 });
schemaCase('field of 101 characters is truncated', { a: { type: 'string' } }, { ['k'.repeat(101)]: 1 });
schemaCase('truncation counts code points, not UTF-16 units', { a: { type: 'string' } }, { ['😀'.repeat(120)]: 1 });
schemaCase('long nested path is truncated', { o: { type: 'object', schema: { a: { type: 'string' } } } }, { o: { ['n'.repeat(300)]: 1 } });

// --- numbers in messages are written like JavaScript writes them ----------------------
schemaCase('large bound in a message', { v: { type: 'number', min: 1e21 } }, { v: 5 });
schemaCase('small bound in a message', { v: { type: 'number', max: 1e-7 } }, { v: 5 });
schemaCase('integer-valued float bound', { v: { type: 'number', min: 1e20 } }, { v: 5 });
schemaCase('fractional bound with many digits', { v: { type: 'number', max: 0.1 + 0.2 } }, { v: 5 });
schemaCase('numbers in an enum message', { v: { type: 'number', enum: [1e21, 1.5e-7, 2.5, 100] } }, { v: 5 });
schemaCase('length bound written as a float', { v: { type: 'string', min: 3.0 } }, { v: 'ab' });

// --- string patterns use ASCII classes in both languages -------------------------------
schemaCase('\\d does not match fullwidth digits', { v: { type: 'string', pattern: '^\\d{4}$' } }, { v: '１２３４' });
schemaCase('\\d matches ASCII digits', { v: { type: 'string', pattern: '^\\d{4}$' } }, { v: '1234' });
schemaCase('\\w does not match accented letters', { v: { type: 'string', pattern: '^\\w+$' } }, { v: 'café' });
schemaCase('\\s does not match U+001F', { v: { type: 'string', pattern: '^a\\sb$' } }, { v: 'a\u001fb' });
schemaCase('\\b uses ASCII word characters', { v: { type: 'string', pattern: '\\bé\\b' } }, { v: 'é' });

// --- deceptive characters in url / email -------------------------------------------------
const deceptive: Record<string, string[]> = {
  url: [
    'http://\ud800', 'http://a.com/\udfff', 'http://a／b.com', 'http://exa​mple.com', 'http://h.com/‮', 'http://a­b.com',
    'http://a.com/⁠', 'http://a.com/﻿', 'http://a.com/‏', 'http://ａ.com', 'http://a.com/⁤', 'http://a.com/‪',
  ],
  email: ['a\ud800@b.co', 'a‮@b.co', 'a​b@c.co', 'a﻿b@c.co', 'a­b@c.co', 'ａ@b.co', 'a⁠@b.co', '\udc00@b.co'],
};
for (const [format, values] of Object.entries(deceptive)) {
  for (const value of values) schemaCase(`${format} rejects deceptive ${JSON.stringify(value)}`, { v: { type: 'string', format } }, { v: value });
}
schemaCase('url accepts astral characters in the path', { v: { type: 'string', format: 'url' } }, { v: 'https://example.com/😀' });
schemaCase('email accepts astral characters in the local part', { v: { type: 'string', format: 'email' } }, { v: '😀@example.com' });

const vectors = cases.map((testCase) => {
  const result =
    testCase.kind === 'schema'
      ? validateSchema(testCase.data, testCase.schema, testCase.options)
      : validateQueryPairs(testCase.pairs, testCase.schema);
  return { ...testCase, expected: result };
});

const output = {
  description:
    'Shared schema-validator vectors, generated by packages/typescript/scripts/generate-schema-vectors.ts. ' +
    'kind "schema": validateSchema(data, schema, options); kind "query": validateQueryPairs(pairs, schema). ' +
    'Both the TypeScript and the Python implementation must return `expected` (Python: sanitized_data is None when sanitizedData is absent).',
  cases: vectors,
};

const target = new URL('../../../test-vectors/schema-validator.json', import.meta.url);
writeFileSync(target, `${JSON.stringify(output, null, 2)}\n`);
console.log(`Wrote ${vectors.length} cases to ${target.pathname}`);
