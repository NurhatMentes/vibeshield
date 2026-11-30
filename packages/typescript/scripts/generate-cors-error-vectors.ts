/**
 * Regenerates `test-vectors/cors.json` and `test-vectors/stack-sanitizer.json` from the
 * TypeScript implementation. The inputs below are written by hand (most come from the audit's
 * proof-of-concept cases); the expected outputs are produced here and must be reviewed in the
 * diff. Both test suites (vitest and pytest) assert every case, so the Python implementation
 * must produce byte-identical verdicts, messages and redactions.
 *
 * Run with: npx vite-node scripts/generate-cors-error-vectors.ts
 */

import { writeFileSync } from 'node:fs';
import { redactSensitiveText } from '../src/core/errors/stack-sanitizer.js';
import { PUBLIC_SUFFIXES } from '../src/core/network/cors-origin.js';
import { UNRELATED_ORIGIN_PROBES } from '../src/core/network/cors-pattern.js';
import { resolveCorsHeaders } from '../src/core/network/cors-security.js';
import { validateCorsConfig } from '../src/core/network/cors-validator.js';
import { decodeVectorValue } from './vector-codec.js';

type Json = any;

// ---------------------------------------------------------------------------
// CORS validation
// ---------------------------------------------------------------------------

const validation: Json[] = [];
const check = (name: string, production: boolean, config: Json) => {
  const expected = validateCorsConfig(decodeVectorValue(config) as never, { production });
  validation.push({ name, production, config, expected });
};
const both = (name: string, config: Json) => {
  check(`${name} (production)`, true, config);
  check(`${name} (development)`, false, config);
};
const regex = (source: string, flags = '') => ({ $regex: source, flags });

both('secure explicit configuration', {
  allowedOrigins: ['https://app.example.com', 'https://admin.example.com:8443'],
  allowedMethods: ['GET', 'POST'],
  allowedHeaders: ['Content-Type', 'Authorization'],
  exposedHeaders: ['X-Request-Id'],
  allowCredentials: true,
  maxAge: 600,
});
both('missing configuration', null);
both('configuration is a string', 'https://app.example.com');
both('configuration is a list', ['https://app.example.com']);
both('empty configuration', {});

// Wildcards
both('wildcard origin without credentials', { allowedOrigins: ['*'] });
both('wildcard origin with credentials', { allowedOrigins: ['*'], allowCredentials: true });
both('wildcard origin mixed with explicit origins', { allowedOrigins: ['https://app.example.com', '*'] });

// CORS-1: subdomain wildcards
both('CORS-1 wildcard over a TLD with credentials', { allowedOrigins: ['*.com'], allowCredentials: true });
both('CORS-1 wildcard over a TLD', { allowedOrigins: ['*.com'] });
both('CORS-1 wildcard over co.uk', { allowedOrigins: ['*.co.uk'] });
both('CORS-1 wildcard over com.tr with scheme', { allowedOrigins: ['https://*.com.tr'] });
both('CORS-1 wildcard over a hosting suffix', { allowedOrigins: ['https://*.github.io', 'https://*.vercel.app', '*.herokuapp.com'] });
both('CORS-1 wildcard over a shared cloud namespace', { allowedOrigins: ['https://*.s3.eu-west-1.amazonaws.com'] });
both('subdomain wildcard without credentials', { allowedOrigins: ['*.example.com'] });
both('subdomain wildcard with scheme and port', { allowedOrigins: ['https://*.example.co.uk:8443'] });
both('subdomain wildcard with credentials', { allowedOrigins: ['https://*.example.com'], allowCredentials: true });
both('wildcard in the wrong position', { allowedOrigins: ['https://*example.com', 'https://app.*.com', 'https://*.*.example.com'] });
both('CORS-7 malformed wildcards', { allowedOrigins: ['*..', '*.-', '*.', '*.127.0.0.1'] });

// CORS-3: cors-package shape
both('CORS-3 origin star with credentials', { origin: '*', credentials: true });
both('CORS-3 origin true with credentials', { origin: true, credentials: true });
both('CORS-3 origin true', { origin: true });
both('origin false disables CORS', { origin: false });
both('cors-package shape, secure', {
  origin: ['https://app.example.com'],
  credentials: true,
  methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
  allowedHeaders: 'Content-Type, Authorization',
  exposedHeaders: ['X-Total-Count'],
  maxAge: 3600,
  optionsSuccessStatus: 204,
  preflightContinue: false,
});
both('origin callback cannot be validated', { origin: { $special: 'function' } });

// CORS-4: types
both('CORS-4 origins given as a string star', { allowedOrigins: '*' });
both('CORS-4 origins given as one string', { allowedOrigins: 'https://app.example.com' });
both('CORS-4 unanchored RegExp origin', { allowedOrigins: [regex('example\\.com$')] });
both('CORS-4 boolean inside the origin list', { allowedOrigins: [true] });
both('CORS-4 null and number inside the origin list', { allowedOrigins: [null, 42, 'https://app.example.com'] });
both('CORS-4 null inside exposed headers', { allowedOrigins: ['https://app.example.com'], exposedHeaders: [null] });
both('origins given as a number', { allowedOrigins: 42 });
both('origins given as an object', { allowedOrigins: { a: 1 } });
both('null option values count as absent', { allowedOrigins: ['https://app.example.com'], allowedMethods: null, maxAge: null, allowCredentials: null });
both('credentials is not a boolean', { allowedOrigins: ['*'], allowCredentials: 'yes' });
both('credentials is the number 1', { allowedOrigins: ['https://*.example.com'], allowCredentials: 1 });
both('methods is a number', { allowedOrigins: ['https://app.example.com'], allowedMethods: 5 });
both('headers contain non-strings', { allowedOrigins: ['https://app.example.com'], allowedHeaders: ['X-A', 7, true] });

// RegExp origins
both('anchored subdomain pattern', { allowedOrigins: [regex('^https://[a-z0-9-]+\\.example\\.com$')] });
both('anchored pattern with optional port and credentials', {
  allowedOrigins: [regex('^https:\\/\\/(?:[a-z0-9-]+\\.)*example\\.com(?::\\d+)?$', 'i')],
  allowCredentials: true,
});
both('pattern with unescaped dots', { allowedOrigins: [regex('^https://app.example.com$')] });
both('pattern with a wildcard before the domain', { allowedOrigins: [regex('^https://.*example\\.com$')] });
both('pattern with a wildcard after the domain', { allowedOrigins: [regex('^https://example\\.com.*$')] });
both('pattern with a class glued to the domain', { allowedOrigins: [regex('^https://[a-z0-9-]+example\\.com$')] });
both('pattern with a wildcard TLD', { allowedOrigins: [regex('^https://example\\.[a-z]+$')] });
both('pattern anchored on one side only', { allowedOrigins: [regex('^https://example\\.com'), regex('example\\.com$')] });
both('pattern with top-level alternation', { allowedOrigins: [regex('^https://a\\.example\\.com|https://b\\.example\\.com$')] });
both('pattern with grouped alternation', { allowedOrigins: [regex('^https://(?:a|b)\\.example\\.com$')] });
both('pattern that matches unrelated origins', { allowedOrigins: [regex('^https?://(?:[a-z0-9-]+\\.)+[a-z]{2,}\\.?$')] });
both('pattern that matches everything', { allowedOrigins: [regex('^.*$'), regex('')] });

// CORS-5: header and method lists
both('CORS-5 padded sensitive exposed headers', { allowedOrigins: ['https://app.example.com'], exposedHeaders: [' Authorization', 'Set-Cookie '] });
both('CORS-5 comma-joined exposed headers', { allowedOrigins: ['https://app.example.com'], exposedHeaders: ['Authorization, Set-Cookie'] });
both('CORS-5 exposed headers star', { allowedOrigins: ['https://app.example.com'], exposedHeaders: ['*'] });
both('CORS-5 exposed headers star with credentials', { allowedOrigins: ['https://app.example.com'], exposedHeaders: ['*'], allowCredentials: true });
both('CORS-5 padded TRACE', { allowedOrigins: ['https://app.example.com'], allowedMethods: [' TRACE'] });
both('CORS-5 comma-joined dangerous methods', { allowedOrigins: ['https://app.example.com'], allowedMethods: ['GET,TRACE,CONNECT'] });
both('CORS-5 lower-case trace and track', { allowedOrigins: ['https://app.example.com'], allowedMethods: 'get, trace, track' });
both('CORS-5 methods star', { allowedOrigins: ['https://app.example.com'], allowedMethods: ['*'] });
both('CORS-5 methods star with credentials', { allowedOrigins: ['https://app.example.com'], allowedMethods: ['*'], allowCredentials: true });
both('CORS-5 allowed headers star with credentials', { allowedOrigins: ['https://app.example.com'], allowedHeaders: ['*'], allowCredentials: true });
both('allowed headers star without credentials', { allowedOrigins: ['https://app.example.com'], allowedHeaders: ['*'] });
both('destructive methods', { allowedOrigins: ['https://app.example.com'], allowedMethods: ['GET', 'DELETE', 'PATCH'] });
both('header name with a line break', { allowedOrigins: ['https://app.example.com'], allowedHeaders: ['X-A\r\nSet-Cookie: a=b'] });
both('method name with a space', { allowedOrigins: ['https://app.example.com'], allowedMethods: ['GET POST'] });

// CORS-6: loopback, private networks, plain http
for (const origin of [
  'http://localhost:3000',
  'https://localhost',
  'http://127.0.0.1:3000',
  'http://127.0.0.2:3000',
  'http://192.168.1.10:3000',
  'http://10.0.0.5',
  'https://172.16.4.4',
  'https://172.32.0.1',
  'https://169.254.169.254',
  'https://0.0.0.0',
  'https://8.8.8.8',
  'http://[::1]:3000',
  'https://[fd00::1]',
  'https://[fe80::1]',
  'https://[::ffff:10.0.0.1]',
  'https://[2606:4700:4700::1111]',
  'http://localtest.me',
  'https://app.lvh.me',
  'https://10.0.0.5.nip.io',
  'https://api.internal',
  'https://printer.local',
  'https://intranet',
  'https://mylocalhostel.com',
  'https://localhost.example.com',
  'http://example.com',
]) {
  both(`CORS-6 ${origin}`, { allowedOrigins: [origin] });
}
both('CORS-6 non-canonical loopback forms', { allowedOrigins: ['http://127.1', 'http://2130706433', 'http://0x7f.0.0.1', 'http://0177.0.0.1', 'http://127.0.0.1.'] });
both('CORS-6 plain http origin with credentials', { allowedOrigins: ['http://example.com'], allowCredentials: true });
both('CORS-6 localhost with credentials', { allowedOrigins: ['http://localhost:3000'], allowCredentials: true });

// CORS-7 and origin syntax
both('CORS-7 non-hostnames and unbounded ports', { allowedOrigins: ['https://...', 'https://-', 'http://a..b:99999999', 'https://example.com:0', 'https://example.com:65536', 'https://example.com:080', 'https://example.com:'] });
both('G-27 origin with a trailing newline', { allowedOrigins: ['https://app.example.com\n'] });
both('origin with surrounding spaces', { allowedOrigins: [' https://app.example.com', 'https://app.example.com ', ' * '] });
both('origin with a tab inside', { allowedOrigins: ['https://app.\texample.com'] });
both('origin without a scheme', { allowedOrigins: ['example.com', 'app.example.com:3000'] });
both('origin with another scheme', { allowedOrigins: ['ftp://example.com', 'chrome-extension://abcdefgh', 'file://'] });
both('origin with a trailing slash or path', { allowedOrigins: ['https://example.com/', 'https://example.com/app', 'https://example.com?x=1', 'https://example.com#top'] });
both('origin with credentials or backslash', { allowedOrigins: ['https://user:pass@example.com', 'https://example.com\\@evil.com'] });
both('null origin', { allowedOrigins: ['null'] });
both('null origin in upper case with credentials', { allowedOrigins: ['NULL'], allowCredentials: true });
both('upper-case scheme and host', { allowedOrigins: ['HTTPS://App.Example.COM'] });
both('explicit default port', { allowedOrigins: ['https://app.example.com:443', 'http://app.example.com:80'] });
both('non-ASCII host', { allowedOrigins: ['https://bücher.example', 'https://İstanbul.example'] });
both('punycode host and underscore host', { allowedOrigins: ['https://xn--bcher-kva.example', 'https://my_app.example.com'] });
both('empty origin string', { allowedOrigins: [''] });
both('malformed IPv6 origins', { allowedOrigins: ['https://[::1', 'https://[:::1]', 'https://[::1]x', 'https://[gggg::1]', 'https://::1'] });
both('empty origin list with credentials', { allowedOrigins: [], allowCredentials: true });
both('more than twenty origins', { allowedOrigins: Array.from({ length: 21 }, (_, index) => `https://app${index}.example.com`) });

// maxAge
for (const [label, maxAge] of [
  ['zero', 0],
  ['ten minutes', 600],
  ['exactly one day', 86400],
  ['above one day', 86401],
  ['negative', -1],
  ['fraction', 1.5],
  ['NaN', { $special: 'NaN' }],
  ['Infinity', { $special: 'Infinity' }],
  ['numeric string', '600'],
  ['boolean', true],
  ['list', [600]],
] as Array<[string, Json]>) {
  check(`CORS-7 maxAge ${label}`, true, { allowedOrigins: ['https://app.example.com'], maxAge });
}

// P-44: key spellings
both('P-44 camelCase keys with wildcard, credentials and TRACE', { allowedOrigins: ['*'], allowCredentials: true, allowedMethods: ['TRACE'] });
both('P-44 snake_case keys with wildcard, credentials and TRACE', { allowed_origins: ['*'], allow_credentials: true, allowed_methods: ['TRACE'], exposed_headers: ['Set-Cookie'], max_age: -5 });
both('framework-style keys', { allow_origins: ['https://app.example.com'], allow_credentials: true, allow_methods: ['GET'], allow_headers: ['X-Token'], expose_headers: ['X-Id'], max_age: 60 });
both('P-44 unknown keys are reported', { origns: ['*'], allowedOrigins: ['https://app.example.com'], AllowCredentials: true, 'bad key!': 1 });
both('R4 the key the README used to show', { origins: ['*'], allowCredentials: true });
both('two spellings of the same option', { origin: '*', allowedOrigins: ['https://app.example.com'], credentials: true, allowCredentials: false });

// ---------------------------------------------------------------------------
// CORS runtime resolution
// ---------------------------------------------------------------------------

const resolve: Json[] = [];
const resolveCase = (name: string, config: Json, origin: Json, production = true, preflight = false) => {
  const expected = resolveCorsHeaders(origin, decodeVectorValue(config) as never, { production, preflight });
  resolve.push({ name, production, preflight, config, origin, expected });
};

const appPolicy = {
  allowedOrigins: ['https://app.example.com', 'https://admin.example.com:8443', 'https://*.tenant.example.org', 'https://*.ports.example.net:8443'],
  allowCredentials: false,
  allowedMethods: ['get', 'POST'],
  allowedHeaders: ['Content-Type', 'X-Requested-With'],
  exposedHeaders: ['X-Request-Id'],
  maxAge: 600,
};
resolveCase('exact origin', appPolicy, 'https://app.example.com');
resolveCase('exact origin, preflight', appPolicy, 'https://app.example.com', true, true);
resolveCase('exact origin in upper case is canonicalised', appPolicy, 'HTTPS://APP.EXAMPLE.COM');
resolveCase('exact origin with explicit default port', appPolicy, 'https://app.example.com:443');
resolveCase('exact origin with port', appPolicy, 'https://admin.example.com:8443');
resolveCase('port mismatch', appPolicy, 'https://admin.example.com');
resolveCase('scheme mismatch', appPolicy, 'http://app.example.com');
resolveCase('unknown origin', appPolicy, 'https://evil.com');
resolveCase('suffix attack on an exact origin', appPolicy, 'https://app.example.com.evil.com');
resolveCase('prefix attack on an exact origin', appPolicy, 'https://evilapp.example.com');
resolveCase('subdomain of an exact origin', appPolicy, 'https://x.app.example.com');
resolveCase('wildcard subdomain', appPolicy, 'https://acme.tenant.example.org');
resolveCase('nested wildcard subdomain', appPolicy, 'https://a.b.tenant.example.org');
resolveCase('wildcard base itself is not matched', appPolicy, 'https://tenant.example.org');
resolveCase('look-alike of the wildcard base', appPolicy, 'https://eviltenant.example.org');
resolveCase('wildcard base as a prefix of an attacker domain', appPolicy, 'https://a.tenant.example.org.evil.com');
resolveCase('wildcard with plain http', appPolicy, 'http://acme.tenant.example.org');
resolveCase('wildcard with another port', appPolicy, 'https://acme.tenant.example.org:8443');
resolveCase('wildcard with its port', appPolicy, 'https://acme.ports.example.net:8443');
resolveCase('wildcard with its port missing', appPolicy, 'https://acme.ports.example.net');
resolveCase('null origin', appPolicy, 'null');
resolveCase('missing origin', appPolicy, null);
resolveCase('empty origin', appPolicy, '');
resolveCase('origin with a path', appPolicy, 'https://app.example.com/');
resolveCase('origin with a line break', appPolicy, 'https://app.example.com\r\nX-Injected: 1');
resolveCase('origin with credentials', appPolicy, 'https://app.example.com@evil.com');
resolveCase('origin that is itself a wildcard', appPolicy, 'https://*.tenant.example.org');
resolveCase('origin that is not a string', appPolicy, 42);

const credentialPolicy = { origin: ['https://app.example.com'], credentials: true, exposedHeaders: 'X-Total-Count, X-Page' };
resolveCase('credentials: allowed origin', credentialPolicy, 'https://app.example.com');
resolveCase('credentials: other origin', credentialPolicy, 'https://other.example.com');

const patternPolicy = { allowedOrigins: [regex('^https://[a-z0-9-]+\\.example\\.com$', 'g')], allowCredentials: true };
resolveCase('pattern: matching origin', patternPolicy, 'https://shop.example.com');
resolveCase('pattern: matching origin in upper case', patternPolicy, 'https://SHOP.example.com');
resolveCase('pattern: look-alike domain', patternPolicy, 'https://shop.example.com.evil.com');
resolveCase('pattern: bare domain', patternPolicy, 'https://example.com');

resolveCase('any origin in development', { allowedOrigins: ['*'], exposedHeaders: ['X-Request-Id'] }, 'https://whatever.example', false);
resolveCase('any origin in development, preflight', { origin: true, methods: ['GET', 'PUT'] }, 'https://whatever.example', false, true);
resolveCase('any origin is refused in production', { allowedOrigins: ['*'] }, 'https://whatever.example', true);
resolveCase('invalid configuration never yields headers', { allowedOrigins: ['https://app.example.com', '*'], allowCredentials: true }, 'https://app.example.com', false);
resolveCase('unknown key does not open the policy', { orgins: ['*'] }, 'https://app.example.com', false);
resolveCase('localhost in development', { allowedOrigins: ['http://localhost:3000'], allowCredentials: true }, 'http://localhost:3000', false);
resolveCase('localhost is refused in production', { allowedOrigins: ['http://localhost:3000'] }, 'http://localhost:3000', true);
resolveCase('IPv6 origin is canonicalised', { allowedOrigins: ['http://[0:0:0:0:0:0:0:1]:3000'] }, 'http://[::1]:3000', false);
resolveCase('missing configuration', null, 'https://app.example.com');

writeFileSync(
  new URL('../../../test-vectors/cors.json', import.meta.url),
  JSON.stringify(
    {
      description:
        'Shared CORS vectors. `validation`: validateCorsConfig(config, { production }) must equal `expected`. `resolve`: resolveCorsHeaders(origin, config, { production, preflight }) must equal `expected`. Values JSON cannot carry are encoded as {"$regex": source, "flags": flags} and {"$special": "NaN" | "Infinity" | "function"}. Generated by packages/typescript/scripts/generate-cors-error-vectors.ts.',
      publicSuffixes: PUBLIC_SUFFIXES,
      unrelatedOriginProbes: UNRELATED_ORIGIN_PROBES,
      validation,
      resolve,
    },
    null,
    2,
  ) + '\n',
);

// ---------------------------------------------------------------------------
// Stack sanitizer
// ---------------------------------------------------------------------------

const sanitizerInputs: Array<[string, string]> = [
  // S-01 / P-33: connection strings and credentials in URLs
  ['S-01 postgres URL with a comma in the password', 'connect failed: postgres://admin:pa,ssw0rd@db.internal:5432/prod'],
  ['postgres URL', 'Failed to connect: postgres://admin:p4ssw0rd@db.internal.io:5432/production_db'],
  ['mongodb+srv URL', 'MongoError: mongodb+srv://root:secret@cluster0.abc123.mongodb.net/mydb'],
  ['redis URL in parentheses', 'RedisError (redis://default:authpass@redis.cloud:6380/0)'],
  ['P-33 SQLAlchemy URL', 'sqlalchemy.exc.OperationalError: postgresql+psycopg2://admin:s3cret@db.internal:5432/prod'],
  ['P-33 amqp URL', 'ConnectionError: amqp://guest:guest@mq/'],
  ['S-01 sqlserver URL', 'Login failed for sqlserver://sa:P@ssw0rd!@sql01:1433;database=orders'],
  ['S-01 clickhouse URL in quotes', 'cannot reach "clickhouse://default:hunter2@ch.internal:9000/metrics", giving up'],
  ['S-01 https URL with credentials', 'GET https://svc-user:S3cr3tP%40ss@billing.internal/v1/invoices failed'],
  ['https URL with @ in the password', 'fetch https://deploy:p@ss:w/rd@git.internal/repo.git'],
  ['https URL without credentials stays', 'GET https://api.example.com/v1/users?page=2 returned 502'],
  ['URL with a secret query parameter', 'GET https://api.example.com/v1/users?token=abc123&page=2 returned 502'],
  ['jdbc URL', 'jdbc:postgresql://db.internal:5432/prod?user=app&password=s3cret'],
  ['sqlite file URL', 'unable to open sqlite:///var/data/app.db'],
  ['scheme-like text without a URL', 'ratio a://b is not a URL, and neither is this: http:// alone'],

  // Secrets
  ['S-01 ADO.NET connection string', 'Server=sql01;Database=orders;User Id=sa;Password=Sup3r$ecret;Encrypt=true'],
  ['password with spaces around the equals sign', 'config error: password = hunter2 (line 4)'],
  ['pwd and token pairs', 'retry with pwd=abc123&token=xyz789;secret:  s3cr3t'],
  ['api key spellings', 'api_key=AAA111 apikey=BBB222 api-key: CCC333 API_KEY="DDD 444" access_key=\'EEE555\''],
  ['JSON-style password', '{"user":"bob","password":"hunter2","client_secret":"zzz"}'],
  ['secret_key and private key', 'SECRET_KEY=django-insecure-123 private_key=MIIEvQ'],
  ['words that only contain a keyword', 'The passwordless flow and the tokenizer are fine; secretary: Ann'],
  ['unexpected token message stays', 'SyntaxError: Unexpected token } in JSON at position 4'],
  ['S-01 bearer token', 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123'],
  ['basic credentials', 'upstream replied 401 to "Authorization: Basic dXNlcjpwYXNzd29yZA=="'],
  ['bearer in a sentence stays', 'A bearer of bad news, and Basic auth is off'],
  ['S-01 OpenAI-style key', 'invalid key sk-proj-abcdefghijklmnopqrstuvwxyz012345 supplied'],
  ['stripe keys', 'Stripe: sk_live_51Habcdefghijklmnop and pk_test_TYooMQauvdEDq54NiTphI7jx'],
  ['GitHub tokens', 'remote: ghp_abcdefghijklmnopqrstuvwxyz0123456789 github_pat_11ABCDEFG0123456789_abcdef'],
  ['AWS access key id', 'credentials AKIAIOSFODNN7EXAMPLE rejected'],
  ['slack token', 'xoxb-123456789012-abcdefghijkl'],
  ['words that look like key prefixes stay', 'task-list risk-assessment-of-everything desk_live_view AKIA'],

  // S-02: SQL
  ['S-02 English with SQL keywords stays intact', 'please update your dependencies and join us'],
  ['more English with SQL keywords', 'Select an item from the list, then delete it from the table where needed and insert coins into the slot'],
  ['English "from ... where"', 'data from the server where it failed was dropped into the void; values are fine'],
  ['S-02 quoted identifiers and literals', 'syntax error near FROM "public"."users" u WHERE email=\'bob@corp.com\' AND api_key=\'sk_live_123\''],
  ['select statement', 'Error: relation "public.users_payment_info" does not exist. SELECT * FROM users_payment_info'],
  ['select with columns', 'query failed: select id, email from accounts where id = 42'],
  ['select single column', 'QueryFailedError: SELECT email FROM users LIMIT 1'],
  ['select with function', 'SELECT COUNT(*) FROM orders o JOIN customers c ON c.id = o.customer_id'],
  ['insert statement', 'INSERT INTO payments (card, cvv) VALUES (\'4111111111111111\', \'123\')'],
  ['update statement', 'could not execute UPDATE `users` SET `password_hash` = \'abc\' WHERE id = 7'],
  ['delete statement', 'DELETE FROM sessions WHERE user_id = 3; -- cleanup'],
  ['ddl statement', 'ALTER TABLE customers ADD COLUMN ssn text'],
  ['multi-line statement', 'SELECT *\n  FROM invoices i\n  WHERE i.customer_email = \'ann@corp.com\'\n  AND i.total > 100'],
  ['statement followed by another line', 'DELETE FROM audit_log WHERE id < 10\n    at run (/srv/app/src/db.js:10:3)'],
  ['from-join fragment', 'near "FROM orders o LEFT JOIN customers c ON c.id = o.cid"'],
  ['values fragment', '... VALUES (\'bob\', \'s3cret\')'],
  ['database error object names', 'ERROR: duplicate key value violates unique constraint "users_email_key"; Duplicate entry \'bob@corp.com\' for key \'users.email\''],
  ['authentication failure user name', 'FATAL: password authentication failed for user "admin"'],
  ['unknown column', "Unknown column 'u.ssn' in 'field list'; Table 'shop.orders' doesn't exist"],

  // S-01 / P-33: paths
  ['S-01 macOS path with spaces', 'at load (/Users/John Smith/Secret Project/src/db.ts:42:10)'],
  ['P-33 home path with a space', 'File "/home/john doe/app/secret.py", line 3, in <module>'],
  ['unix path without a project directory', 'Error: ENOENT at /home/user/secret/db_password.js:42:10'],
  ['macOS project path', 'TypeError: Cannot read at /Users/nurhat/projects/vibeshield/src/db.ts:15:3'],
  ['container path', 'Error at /app/src/index.py:10'],
  ['S-01 other roots', 'open /mnt/secrets/key.pem; open /workspaces/acme/app/config.yaml; exec /usr/local/bin/node; read /data/tenants/acme.json'],
  ['S-01 Windows path, lower-case drive', 'at c:\\inetpub\\wwwroot\\acme\\bin\\App.dll'],
  ['Windows path', 'Error at C:\\Users\\nurha\\Desktop\\Uygulamalar\\VibeShield\\src\\index.ts:10:5'],
  ['Windows path with spaces and parentheses', 'at run (C:\\Program Files (x86)\\Acme Corp\\app\\lib\\main.js:1:1)'],
  ['S-01 Windows path with forward slashes', 'cannot read D:/deploy/acme-prod/settings.json'],
  ['JSON-escaped Windows path', '{"file":"C:\\\\Users\\\\bob\\\\app\\\\src\\\\a.ts"}'],
  ['S-01 UNC path', 'copy failed: \\\\fileserver01\\finance$\\2026\\payroll.xlsx'],
  ['S-01 relative path leaving the project', 'Cannot find module ../../acme-internal/lib/auth.js'],
  ['file URL', 'at file:///home/deploy/app/dist/server.mjs:12:7'],
  ['Windows file URL', 'at file:///C:/Users/bob/app/src/main.ts:1:1'],
  ['home directory shorthand', 'reading ~/.aws/credentials and ~deploy/.ssh/id_rsa'],
  ['node_modules paths', 'at Module._compile (node_modules/typescript/lib/tsc.js:1234:56)\n    at parse (/home/deploy/app/node_modules/pg/lib/client.js:95:11)'],
  ['G-36 python environment paths', 'File "/home/bob/.venv/lib/python3.12/site-packages/sqlalchemy/engine/base.py", line 1967\n  File "venv/lib/python3.11/site-packages/flask/app.py", line 2'],
  ['project-relative paths stay', 'at handler (src/routes/users.ts:10:5) and ./lib/util.js and docs/a/b.md'],
  ['node internals stay', 'at Module._load (node:internal/modules/cjs/loader:1234:14)'],
  ['URL paths stay', 'see https://example.com/docs/errors/E42 and webpack:///src/app.ts'],
  ['single-segment routes, fractions and dates stay', 'GET /health returned 3/4 on 12/25/2026; a / b / c; </div>'],
  ['unquoted path followed by prose', 'cannot open /var/lib/app/data.db because the disk is full'],

  // S-02 / P-33: IP addresses
  ['S-02 compressed IPv6', 'connect ECONNREFUSED 2001:db8::8a2e:370:7334'],
  ['S-02 double colon in code stays', 'TypeError in Foo::bar and std::vector<int>::iterator'],
  ['P-33 link-local IPv6', 'bind fe80::1 failed, then ::1, then [::1]:8080, then fe80::1%eth0'],
  ['full IPv6', 'Listening on 2001:0db8:85a3:0000:0000:8a2e:0370:7334'],
  ['IPv4-mapped IPv6', 'peer ::ffff:192.168.1.7 disconnected'],
  ['IPv6 at the end of a sentence', 'The upstream is 2001:db8::1.'],
  ['IPv4 with port', 'Connection refused to 192.168.1.100:5432'],
  ['IPv4 at the end of a sentence', 'Tried 10.0.0.5, then 10.0.0.6.'],
  ['times, MAC addresses and versions', 'at 12:34:56 from aa:bb:cc:dd:ee:ff running v1.2.3 and 1.2.3.4.5'],
  ['lone double colon stays', 'scope :: resolution'],

  // Mixed
  [
    'multi-line stack with several leaks',
    [
      'Error: FATAL: password authentication failed for user "admin"',
      '    at Connection.parseE (/home/deploy/app/node_modules/pg/lib/client.js:95:11)',
      '    at Connection._handleCommandComplete (C:\\Users\\nurha\\Projects\\api\\src\\db.ts:42:8)',
      '    at TLSSocket.<anonymous> (192.168.1.50:5432)',
      '  Connection string: postgres://admin:s3cret@10.0.0.5:5432/prod_orders',
    ].join('\n'),
  ],
  ['R10 README example', 'Error: connect ECONNREFUSED 10.0.0.5:5432\n    at /Users/dev/projects/shop/src/db.ts:42:11\n    postgres://admin:s3cret@10.0.0.5:5432/shop'],
  ['text without anything sensitive', 'TypeError: Cannot read properties of undefined (reading "id")'],
  ['empty text', ''],
  ['non-ASCII text', 'Hata: "şifre" alanı boş olamaz — İstanbul'],
];

writeFileSync(
  new URL('../../../test-vectors/stack-sanitizer.json', import.meta.url),
  JSON.stringify(
    {
      description:
        'Shared stack-sanitizer vectors. redactSensitiveText(input) / redact_sensitive_text(input) must equal `expected`. Generated by packages/typescript/scripts/generate-cors-error-vectors.ts.',
      cases: sanitizerInputs.map(([name, input]) => ({ name, input, expected: redactSensitiveText(input) })),
    },
    null,
    2,
  ) + '\n',
);

console.log(`cors.json: ${validation.length} validation, ${resolve.length} resolve; stack-sanitizer.json: ${sanitizerInputs.length} cases`);
