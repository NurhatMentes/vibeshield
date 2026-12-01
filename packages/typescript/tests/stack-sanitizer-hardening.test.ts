import { readFileSync } from 'node:fs';
import { describe, it, expect } from 'vitest';
import {
  describeThrowable,
  MAX_SANITIZED_LENGTH,
  redactSensitiveText,
  sanitizeStackTrace,
  sanitizeText,
} from '../src/core/errors/stack-sanitizer.js';
import { formatLogInteger, formatLogText, formatMilliseconds, toSingleLine } from '../src/core/errors/log-format.js';
import { decodeVectorValue } from '../scripts/vector-codec.js';

const VECTORS = JSON.parse(readFileSync(new URL('../../../test-vectors/stack-sanitizer.json', import.meta.url), 'utf8'));
const CASES: Array<{ name: string; input: string; expected: string }> = VECTORS.cases;

describe('Stack sanitizer shared vectors (test-vectors/stack-sanitizer.json)', () => {
  it.each(CASES)('$name', ({ input, expected }) => {
    expect(redactSensitiveText(input)).toBe(expected);
  });

  it('F22: plain thrown values are described as the same compact JSON as in Python', () => {
    for (const { value, expected } of VECTORS.describe) {
      expect(describeThrowable(value), JSON.stringify(value)).toBe(expected);
    }
  });

  it('F19: single-line escaping matches Python', () => {
    for (const { input, expected } of VECTORS.singleLine) {
      expect(toSingleLine(input), JSON.stringify(input)).toBe(expected);
    }
  });

  it('F21: log values are formatted by one rule in both languages', () => {
    for (const entry of VECTORS.logValues) {
      const value = decodeVectorValue(entry.value);
      expect([formatLogText(value), formatLogInteger(value), formatMilliseconds(value)], JSON.stringify(entry.value)).toEqual([
        entry.text,
        entry.integer,
        entry.milliseconds,
      ]);
    }
  });
});

/** Deterministic generator (mulberry32) so a failure can be reproduced. */
function generator(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let mixed = state;
    mixed = Math.imul(mixed ^ (mixed >>> 15), mixed | 1);
    mixed ^= mixed + Math.imul(mixed ^ (mixed >>> 7), mixed | 61);
    return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296;
  };
}

const FRAGMENTS = [
  '/', '\\', ':', '::', '.', '..', ' ', '  ', '\n', '\r\n', '\t', '"', "'", '`', '(', ')', '[', ']', '{', '}', ',', ';', '=', '@', '?', '&', '*', '<', '>', '|', '~', '$', '%', '+', '-', '_',
  'a', 'b', 'f', 'C', 'home', 'Users', 'var', 'src', 'lib', 'node_modules', 'app', 'db.ts', 'x.py', 'notes.txt', '42', '10', '0', '1', '255', '256', '127', '192', '168', 'fe80', 'ffff', '2001', 'db8',
  'postgres', 'postgresql+psycopg2', 'https', 'http', 'file', 'amqp', '://', 'user', 'pass', 'password', 'pwd', 'token', 'secret', 'api_key', 'Bearer', 'Basic', 'Authorization', 'Cookie', 'Set-Cookie',
  'sk-', 'sk_live_', 'ghp_', 'AKIA', 'eyJ', 'whsec_', 'abcdefghijklmnopqrstuvwxyz0123', 'ABCDEFGHIJKLMNOP', '-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----',
  'SELECT', 'select', 'FROM', 'from', 'WHERE', 'UPDATE', 'SET', 'INSERT', 'INTO', 'DELETE', 'VALUES', 'JOIN', 'AND', 'ON', 'TABLE', 'DROP', 'AS', 'LIKE', 'IN', 'IS', 'NULL', 'CALL', 'EXEC', 'IDENTIFIED', 'BY',
  'relation', 'table', 'key', 'users', 'u', 'id', 'email', 'the', 'server', 'at', 'Error', 'version', '[parameters:', 'ş', 'İ', 'é', '😀',
  '[PATH]', '[REDACTED]', '[REDACTED_IP]', '[REDACTED_DB_INFO]', '[REDACTED_SECRET]', '[REDACTED_CREDENTIALS]',
];

describe('F25: the sanitizer is idempotent', () => {
  it('redacting a redacted text changes nothing (generated strings)', () => {
    const random = generator(20261130);
    for (let index = 0; index < 4000; index++) {
      let text = '';
      const length = 1 + Math.floor(random() * 30);
      for (let piece = 0; piece < length; piece++) text += FRAGMENTS[Math.floor(random() * FRAGMENTS.length)];
      const once = redactSensitiveText(text);
      expect(redactSensitiveText(once), JSON.stringify(text)).toBe(once);
    }
  });

  it('redacting a redacted text changes nothing (shared vectors and their concatenations)', () => {
    const random = generator(7);
    for (const { input, expected } of CASES) expect(redactSensitiveText(expected), input).toBe(expected);
    for (let index = 0; index < 1500; index++) {
      const joined = [0, 1, 2].map(() => CASES[Math.floor(random() * CASES.length)].input).join([' ', '\n', ': ', ' at '][index % 4]);
      const once = redactSensitiveText(joined);
      expect(redactSensitiveText(once), JSON.stringify(joined)).toBe(once);
    }
  });
});

describe('Stack sanitizer findings', () => {
  it('S-01 / F7 / F8: no directory name survives, the file name and position do', () => {
    expect(sanitizeStackTrace('at load (/Users/John Smith/Secret Project/src/db.ts:42:7)')).toBe('at load ([PATH]/db.ts:42:7)');
    expect(sanitizeStackTrace('/Users/John Smith/Secret Project/src/db.ts:42:7')).toBe('[PATH]/db.ts:42:7');
    expect(sanitizeStackTrace('/var/lib/secrets/prod-db-password.txt')).toBe('[PATH]/prod-db-password.txt');
    expect(sanitizeStackTrace('C:\\Users\\John Smith\\Documents\\secret.txt not found')).toBe('[PATH]/secret.txt not found');
    expect(sanitizeStackTrace('  File "/home/alice/app/src/x.py", line 5, in f')).toBe('  File "[PATH]/x.py", line 5, in f');
    for (const fragment of ['John', 'Smith', 'Secret', 'Project', 'src', 'Documents', 'alice', 'secrets']) {
      const all = ['/Users/John Smith/Secret Project/src/db.ts', 'C:\\Users\\John Smith\\Documents\\secret.txt', '/home/alice/app/src/x.py', '/var/lib/secrets/a.txt']
        .map((path) => sanitizeStackTrace(path))
        .join(' ');
      expect(all, fragment).not.toContain(fragment);
    }
  });

  it('S-01: paths under any listed root and Windows/UNC forms are redacted', () => {
    for (const path of [
      'c:\\inetpub\\wwwroot\\acme\\App.dll',
      'D:/deploy/acme-prod/settings.json',
      '\\\\fileserver01\\finance$\\payroll.xlsx',
      '/workspaces/acme/app/config.yaml',
      '/mnt/secrets/key.pem',
      '/usr/local/acme/bin/tool.sh',
      '../../acme-internal/auth.js',
    ]) {
      expect(sanitizeStackTrace(`open ${path} failed`), path).toMatch(/^open \[PATH\]\/[A-Za-z.]+ failed$/);
    }
    expect(sanitizeStackTrace('cd /opt/app && npm start')).toBe('cd [PATH] && npm start');
  });

  it('F11: routes and other slash-separated text are not file paths', () => {
    for (const text of ['GET /api/users/42 failed', 'Cannot GET /api/users/42', 'text/html and application/json', 'on 11/30/2026 3/4 passed', 'and/or']) {
      expect(sanitizeStackTrace(text)).toBe(text);
    }
  });

  it('S-01 / F10: URL credentials come from the authority only', () => {
    for (const url of [
      'postgres://admin:pa,ssw0rd@db.internal:5432/prod',
      'postgresql+psycopg2://admin:s3cret@db.internal:5432/prod',
      'amqp://guest:gu)est@mq/',
      'sqlserver://sa:P@ss;w0rd@sql01:1433',
      'clickhouse://default:hun"ter2@ch.internal:9000/metrics',
    ]) {
      expect(sanitizeStackTrace(`connect failed: ${url}`), url).toBe('connect failed: [REDACTED_DB_INFO]');
    }
    expect(sanitizeStackTrace('GET https://svc-user:S3cr3t,P%40ss@billing.internal/v1 failed')).toBe(
      'GET https://[REDACTED_CREDENTIALS]@billing.internal/v1 failed',
    );
    for (const url of ['https://registry.npmjs.org/@types/node', 'https://api.example.com/users/@me', 'https://example.com/path?email=a@b.com']) {
      expect(sanitizeStackTrace(url)).toBe(url);
    }
  });

  it('F9 / F13: secrets with spaces and escaped quotes are redacted whole, prose is not', () => {
    expect(sanitizeStackTrace('password="abc def" x')).toBe('password=[REDACTED] x');
    expect(sanitizeStackTrace('{"password": "a\\"bc"}')).toBe('{"password": [REDACTED]}');
    expect(sanitizeStackTrace('password="abc def')).toBe('password=[REDACTED]');
    expect(sanitizeStackTrace('Authorization: Bearer abc')).toBe('Authorization: Bearer [REDACTED]');
    expect(sanitizeStackTrace('authorization: token 0123456789')).toBe('authorization: token [REDACTED]');
    for (const prose of [
      'Bearer authentication is required',
      'Basic authentication failed for request',
      'Invalid token: signature mismatch for user',
      'password: must be at least 8 characters',
    ]) {
      expect(sanitizeStackTrace(prose)).toBe(prose);
    }
  });

  it('S-02 / F6 / F12: SQL is recognised by upper-case structure only, across lines', () => {
    expect(sanitizeStackTrace(`SELECT * FROM "public"."users" u WHERE email='bob@corp.com' AND api_key='sk_live_123'`)).toBe('SELECT [REDACTED_DB_INFO]');
    expect(sanitizeStackTrace("UPDATE users\nSET ssn = '078-05-1120'\nWHERE id = 5\nafter")).toBe('UPDATE [REDACTED_DB_INFO]\nafter');
    expect(sanitizeStackTrace("[SQL: INSERT INTO users (ssn) VALUES (?)]\n[parameters: ('078-05-1120',)]")).toBe('[SQL: INSERT [REDACTED_DB_INFO]');
    expect(sanitizeStackTrace("ALTER USER app WITH PASSWORD 'hunter2'")).toBe('ALTER [REDACTED_DB_INFO]');
    for (const prose of [
      'please update your dependencies and join us',
      'select one from the list',
      'Failed to delete from cache: key missing',
      'Expected values (1, 2) but got (3)',
      'in the case where n = 0 the loop ends',
      'could not create index for search',
      'insert into the queue failed',
    ]) {
      expect(sanitizeStackTrace(prose)).toBe(prose);
    }
  });

  it('S-02 / F13: addresses, identifiers, times and versions', () => {
    expect(sanitizeStackTrace('2001:db8::8a2e:370:7334')).toBe('[REDACTED_IP]');
    expect(sanitizeStackTrace('fe80::1')).toBe('[REDACTED_IP]');
    for (const text of ['Foo::bar', 'abc::def', 'dead::beef', 'at 12:30:45', 'version 1.2.3.4', '1.2.3.4.5']) {
      expect(sanitizeStackTrace(text)).toBe(text);
    }
  });

  it('F14: the result is cut after redaction, never through a secret', () => {
    for (const padding of [MAX_SANITIZED_LENGTH - 30, MAX_SANITIZED_LENGTH - 20, MAX_SANITIZED_LENGTH - 14, MAX_SANITIZED_LENGTH - 5]) {
      for (const secret of [
        'https://user:Zq9hunterZq9@host.example.com/db',
        'Bearer Zq9hunterZq9abcdefghijklmnopqrstuvwxyz0123456789',
        'sk-Zq9hunterZq9abcdefghijklmnopqrstuvwxyz0123456789',
        'password=Zq9hunterZq9-and-more',
      ]) {
        const output = sanitizeStackTrace(`${'x'.repeat(padding)} ${secret}`);
        expect(output, `${padding} ${secret}`).not.toMatch(/Zq9|hunter/);
        expect(output.length).toBeLessThanOrEqual(MAX_SANITIZED_LENGTH + 20);
      }
    }
  });

  it('F14: oversized input is cut at a whitespace boundary before it is scanned', () => {
    const head = 'word '.repeat(52_000); // 260 000 characters
    const output = sanitizeText(`${head}${'y'.repeat(2_100)}sk-Zq9hunterabcdefghijklmnopqrstuvwxyz0123456789`);
    expect(output).not.toMatch(/Zq9|hunter/);
    expect(output.endsWith('…[truncated]')).toBe(true);
    expect(sanitizeText('z'.repeat(400_000))).toBe('…[truncated]');
  });

  it('describes hostile values without throwing', () => {
    expect(describeThrowable({ toString() { throw new Error('x'); } })).toBe('[unprintable object]');
    expect(describeThrowable(undefined)).toBe('undefined');
    expect(describeThrowable(null)).toBe('null');
    expect(describeThrowable({ a: 1 })).toBe('{"a":1}');
    expect(describeThrowable({ toString: () => 'custom text' })).toBe('custom text');
    expect(describeThrowable(Symbol('s'))).toBe('Symbol(s)');
    expect(describeThrowable(10n)).toBe('10');
    const circular: Record<string, unknown> = { name: 'loop' };
    circular.self = circular;
    expect(describeThrowable(circular).length).toBeLessThan(400);
    const wide = Array.from({ length: 100_000 }, (_, index) => index);
    expect(describeThrowable(wide).length).toBeLessThan(10_000);
    expect(describeThrowable(new Proxy({}, { ownKeys() { throw new Error('trap'); } }))).toBe('[unprintable object]');
  });
});

describe('Stack sanitizer runs in linear time', () => {
  const SIZE = 300_000;
  const hostile: Array<[string, string]> = [
    ['letters', 'a'],
    ['scheme starts', 'a://'],
    ['scheme run without separator', 'ab+'],
    ['slashes', '/'],
    ['path starts with spaces', ' /a'],
    ['rooted pieces', '/home/a '],
    ['rooted spaced directories', '/home/a b/'],
    ['rooted words', ' /var/x y z w'],
    ['drive starts', ' C:\\a b'],
    ['generic tokens', ' a/b'],
    ['generic files', ' a/b.c'],
    ['backslashes', '\\'],
    ['dots and slashes', '../'],
    ['colons', ':'],
    ['hex and colons', 'a:'],
    ['spaced hex groups', ' a:b::'],
    ['digits and dots', '1.'],
    ['spaced quads', ' 1.1.1'],
    ['password keys', 'password'],
    ['unterminated quoted secrets', 'password="a '],
    ['escaped quotes', 'password="a\\"'],
    ['authorization headers', 'Authorization: '],
    ['cookie headers', 'Cookie: a '],
    ['private key starts', '-----BEGIN PRIVATE KEY-----'],
    ['select keywords', 'SELECT '],
    ['select lines', 'SELECT\n'],
    ['select open lines', 'SELECT a,\n'],
    ['from keywords', 'FROM a '],
    ['from quoted', 'FROM "a '],
    ['update keywords', 'UPDATE a SET '],
    ['update lines', 'UPDATE a\nSET '],
    ['sql continuation lines', 'AND a\n'],
    ['open line ends', 'a,\n'],
    ['object names', 'user "a '],
    ['bearer', 'Bearer '],
    ['jwt-like run', 'eyJ'],
    ['key prefixes', 'sk-a '],
    ['at signs', '@'],
    ['url at signs', 'a@'],
    ['brackets', '['],
    ['newlines', '\n'],
  ];

  it.each(hostile)('%s', (_name, unit) => {
    const input = unit.repeat(Math.ceil(SIZE / unit.length));
    const started = performance.now();
    const output = redactSensitiveText(input);
    const elapsed = performance.now() - started;
    expect(typeof output).toBe('string');
    expect(elapsed).toBeLessThan(1500);
  });

  it('single prefixes followed by a long run', () => {
    for (const text of [`SELECT ${'a, '.repeat(SIZE / 3)}`, `password${' '.repeat(SIZE)}`, `https://${'a@'.repeat(SIZE / 2)}`, `/home/${'a '.repeat(SIZE / 2)}`, `SELECT *${'\n AND'.repeat(SIZE / 5)}`]) {
      const started = performance.now();
      redactSensitiveText(text);
      expect(performance.now() - started).toBeLessThan(1500);
    }
  });
});
