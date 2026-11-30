import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import { describeThrowable, redactSensitiveText, sanitizeStackTrace } from '../src/core/errors/stack-sanitizer.js';

const VECTORS: Array<{ name: string; input: string; expected: string }> = JSON.parse(
  readFileSync(new URL('../../../test-vectors/stack-sanitizer.json', import.meta.url), 'utf8'),
).cases;

describe('Stack sanitizer shared vectors (test-vectors/stack-sanitizer.json)', () => {
  it.each(VECTORS)('$name', ({ input, expected }) => {
    expect(redactSensitiveText(input)).toBe(expected);
  });

  it('is idempotent on every vector', () => {
    for (const { expected } of VECTORS) {
      expect(redactSensitiveText(expected)).toBe(expected);
    }
  });
});

describe('Stack sanitizer audit findings', () => {
  it('S-01: paths with spaces leave no partial user directory behind', () => {
    const clean = sanitizeStackTrace('at load (/Users/John Smith/Secret Project/src/db.ts:42:10)');
    expect(clean).toBe('at load ([PROJECT_ROOT]/.../src/db.ts:42:10)');
    expect(clean).not.toMatch(/Smith|Secret Project|John/);
  });

  it('S-01: a password with punctuation is redacted up to the @', () => {
    for (const url of [
      'postgres://admin:pa,ssw0rd@db.internal:5432/prod',
      'postgresql+psycopg2://admin:s3cret@db.internal:5432/prod',
      'amqp://guest:gu)est@mq/',
      'sqlserver://sa:P@ss;w0rd@sql01:1433',
      'clickhouse://default:hun"ter2@ch.internal:9000/metrics',
    ]) {
      const clean = sanitizeStackTrace(`connect failed: ${url}`);
      expect(clean, url).toBe('connect failed: [REDACTED_DB_INFO]');
    }
    const https = sanitizeStackTrace('GET https://svc-user:S3cr3t,P%40ss@billing.internal/v1 failed');
    expect(https).toBe('GET https://[REDACTED_CREDENTIALS]@billing.internal/v1 failed');
  });

  it('S-01: paths under any root and Windows/UNC forms are redacted', () => {
    for (const path of [
      'c:\\inetpub\\wwwroot\\acme\\App.dll',
      'D:/deploy/acme-prod/settings.json',
      '\\\\fileserver01\\finance$\\payroll.xlsx',
      '/workspaces/acme/app/config.yaml',
      '/mnt/secrets/key.pem',
      '/usr/local/acme/bin/tool',
      '../../acme-internal/auth.js',
    ]) {
      expect(sanitizeStackTrace(`open ${path} failed`), path).toBe('open [PROJECT_ROOT]/... failed');
    }
  });

  it('S-02: compressed IPv6 is redacted whole and "::" in code is left alone', () => {
    expect(sanitizeStackTrace('2001:db8::8a2e:370:7334')).toBe('[REDACTED_IP]');
    expect(sanitizeStackTrace('fe80::1')).toBe('[REDACTED_IP]');
    expect(sanitizeStackTrace('Foo::bar')).toBe('Foo::bar');
  });

  it('S-02: English sentences with SQL keywords are not mangled', () => {
    const sentence = 'please update your dependencies and join us';
    expect(sanitizeStackTrace(sentence)).toBe(sentence);
  });

  it('S-02: a recognised statement loses its identifiers and literals', () => {
    const clean = sanitizeStackTrace(`SELECT * FROM "public"."users" u WHERE email='bob@corp.com' AND api_key='sk_live_123'`);
    expect(clean).toBe('SELECT [REDACTED_DB_INFO]');
  });

  it('describes hostile values without throwing', () => {
    expect(describeThrowable({ toString() { throw new Error('x'); } })).toBe('[unprintable object]');
    expect(describeThrowable(undefined)).toBe('undefined');
    expect(describeThrowable({ a: 1 })).toBe('{"a":1}');
    const circular: Record<string, unknown> = {};
    circular.self = circular;
    expect(describeThrowable(circular)).toBe('[unprintable object]');
    expect(describeThrowable('x'.repeat(50_000)).length).toBeLessThan(17_000);
  });
});

describe('Stack sanitizer runs in linear time', () => {
  const SIZE = 300_000;
  const hostile: Array<[string, string]> = [
    ['letters', 'a'.repeat(SIZE)],
    ['scheme starts', 'a://'.repeat(SIZE / 4)],
    ['scheme run without separator', 'ab+'.repeat(SIZE / 3)],
    ['slashes', '/'.repeat(SIZE)],
    ['path starts with spaces', ' /a'.repeat(SIZE / 3)],
    ['spaced directories', '/a b'.repeat(SIZE / 4)],
    ['directory run without end', `/${'a '.repeat(SIZE / 2)}`],
    ['drive starts', ' C:\\a b'.repeat(SIZE / 7)],
    ['backslashes', '\\'.repeat(SIZE)],
    ['dots and slashes', '../'.repeat(SIZE / 3)],
    ['colons', ':'.repeat(SIZE)],
    ['hex and colons', 'a:'.repeat(SIZE / 2)],
    ['spaced hex groups', ' a:b::'.repeat(SIZE / 6)],
    ['digits and dots', '1.'.repeat(SIZE / 2)],
    ['spaced quads', ' 1.1.1'.repeat(SIZE / 6)],
    ['password keys', 'password'.repeat(SIZE / 8)],
    ['password with spaces', `password${' '.repeat(SIZE)}`],
    ['unterminated quoted secrets', 'password="a '.repeat(SIZE / 12)],
    ['select keywords', 'SELECT '.repeat(SIZE / 7)],
    ['select with long gap', `SELECT ${'a, '.repeat(SIZE / 3)}`],
    ['from keywords', 'FROM a '.repeat(SIZE / 7)],
    ['from quoted', 'FROM "a '.repeat(SIZE / 8)],
    ['update keywords', 'UPDATE a SET '.repeat(SIZE / 13)],
    ['sql continuation lines', `SELECT *${'\n AND'.repeat(SIZE / 5)}`],
    ['object names', 'user "a '.repeat(SIZE / 8)],
    ['bearer', 'Bearer '.repeat(SIZE / 7)],
    ['jwt-like run', 'eyJ'.repeat(SIZE / 3)],
    ['key prefixes', 'sk-a '.repeat(SIZE / 5)],
    ['at signs', '@'.repeat(SIZE)],
    ['url with many at signs', `https://${'a@'.repeat(SIZE / 2)}`],
    ['brackets', '['.repeat(SIZE)],
    ['newlines', '\n'.repeat(SIZE)],
  ];

  it.each(hostile)('%s', (_name, input) => {
    const started = performance.now();
    const output = redactSensitiveText(input);
    const elapsed = performance.now() - started;
    expect(typeof output).toBe('string');
    expect(elapsed).toBeLessThan(1500);
  });
});
