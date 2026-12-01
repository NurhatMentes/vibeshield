/**
 * Regenerates `test-vectors/cors.json` and `test-vectors/stack-sanitizer.json` from the
 * TypeScript implementation. The inputs below are written by hand (most come from the audit's
 * and the review's proof-of-concept cases); the expected outputs are produced here and must be
 * reviewed in the diff. Both test suites (vitest and pytest) assert every case, so the Python
 * implementation must produce byte-identical verdicts, messages and redactions.
 *
 * Run with: npx vite-node scripts/generate-cors-error-vectors.ts
 */

import { writeFileSync } from 'node:fs';
import { isProductionEnvironment } from '../src/core/errors/environment.js';
import { formatLogInteger, formatLogText, formatMilliseconds, toSingleLine } from '../src/core/errors/log-format.js';
import { describeThrowable, redactSensitiveText } from '../src/core/errors/stack-sanitizer.js';
import { GENERIC_SECOND_LEVEL_LABELS, HOSTING_SUFFIXES, REGISTRY_SUFFIXES } from '../src/core/network/cors-origin.js';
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
both('configuration is a regular expression', regex('^https://app\\.example\\.com$'));
both('empty configuration', {});

// Wildcards
both('wildcard origin without credentials', { allowedOrigins: ['*'] });
both('wildcard origin with credentials', { allowedOrigins: ['*'], allowCredentials: true });
both('wildcard origin mixed with explicit origins', { allowedOrigins: ['https://app.example.com', '*'] });

// CORS-1 / F5: subdomain wildcards
both('CORS-1 wildcard over a TLD with credentials', { allowedOrigins: ['*.com'], allowCredentials: true });
both('CORS-1 wildcard over a TLD', { allowedOrigins: ['*.com'] });
both('CORS-1 wildcard over co.uk', { allowedOrigins: ['*.co.uk'] });
both('CORS-1 wildcard over com.tr with scheme', { allowedOrigins: ['https://*.com.tr'] });
both('CORS-1 wildcard over a hosting suffix', { allowedOrigins: ['https://*.github.io', 'https://*.vercel.app', '*.herokuapp.com'] });
both('CORS-1 wildcard over a shared cloud namespace', { allowedOrigins: ['https://*.s3.eu-west-1.amazonaws.com'] });
for (const base of [
  'run.app', 'a.run.app', 'cloudfunctions.net', 'amplifyapp.com', 'up.railway.app', 'myteam.vercel.app', 'ngrok.dev', 'ngrok-free.dev',
  'ngrok-free.app', 'github.dev', 'app.github.dev', 'githubusercontent.com', 'gitpod.io', 'codesandbox.io', 'csb.app', 'stackblitz.io',
  'ondigitalocean.app', 'azureedge.net', 'azurefd.net', 'on.aws', 'firebaseio.com', 'firebaseapp.com', 'hf.space', 'streamlit.app',
  'lovable.app', 'webflow.io', 'repl.co', 'replit.app', 'replit.dev', 'netlify.app', 'onrender.com', 'fly.dev', 'deno.dev', 'workers.dev',
  'glitch.me', 'surge.sh', 'duckdns.org', 'eu.org', 'uk.com', 'co.th', 'com.es', 'co.at', 'gov.in', 'ac.in', 'ne.kr', 'go.kr',
  'blogspot.com', 'blogspot.co.uk', 'blogspot.de', 'mil.br', 'edu.sg', 'org.za', 'net.nz', 'or.jp',
]) {
  check(`F5 wildcard over ${base}`, true, { allowedOrigins: [`https://*.${base}`] });
}
both('F5 wildcard below a registry suffix is fine', { allowedOrigins: ['https://*.example.co.uk', 'https://*.shop.example.com.tr', '*.example.eu.org'] });
both('F5 three-letter second level is not the generic rule', { allowedOrigins: ['https://*.com.dev', 'https://*.info.uk'] });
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

// F1-F4, F23: regular-expression origins are never accepted, however careful they look
for (const [label, source] of [
  ['anchored subdomain pattern', '^https://[a-z0-9-]+\\.example\\.com$'],
  ['optional dot before the domain', '^https:\\/\\/[a-z0-9-]+\\.?example\\.com$'],
  ['any host under .org', '^https:\\/\\/.+\\.org$'],
  ['any GitHub Pages site', '^https:\\/\\/[a-z0-9-]+\\.github\\.io$'],
  ['catastrophic backtracking', '^https:\\/\\/([a-z0-9-]+\\.?)+example\\.com$'],
  ['unanchored', 'example\\.com$'],
  ['exact origin', '^https://app\\.example\\.com$'],
  ['localhost with any port', '^http:\\/\\/localhost:\\d+$'],
  ['verbose-mode pattern', '^https://app\\.example\\.com$  # exact'],
] as Array<[string, string]>) {
  both(`F1 pattern origin: ${label}`, { allowedOrigins: [regex(source)], allowCredentials: true });
}
both('F1 pattern origin given directly', { origin: regex('^https://app\\.example\\.com$', 'i') });
both('F1 pattern next to valid origins', { allowedOrigins: ['https://app.example.com', regex('^https://b\\.example\\.com$')] });
for (const key of ['allow_origin_regex', 'allowOriginRegex', 'origin_regex', 'ALLOW-ORIGIN-REGEX']) {
  both(`F1 pattern origin through the key ${key}`, { allowedOrigins: ['https://app.example.com'], [key]: '^https://.*\\.example\\.com$' });
}
both('F1 pattern key holding a compiled pattern', { allow_origin_regex: regex('^https://app\\.example\\.com$') });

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
both('duplicate names are merged', { allowedOrigins: ['https://app.example.com'], allowedHeaders: 'Content-Type,, x-a ,X-A,content-type', allowedMethods: ['get', 'GET', 'Get'] });

// F18: size limits
check('F18 exactly 1000 origins', true, { allowedOrigins: Array.from({ length: 1000 }, (_, index) => `https://h${index}.example.com`) });
check('F18 more than 1000 origins', true, { allowedOrigins: Array.from({ length: 1001 }, (_, index) => `https://h${index}.example.com`) });
check('F18 exactly 200 header names', true, { allowedOrigins: ['https://app.example.com'], allowedHeaders: Array.from({ length: 200 }, (_, index) => `x-h${index}`) });
check('F18 more than 200 header names in a list', true, { allowedOrigins: ['https://app.example.com'], allowedHeaders: Array.from({ length: 201 }, (_, index) => `x-h${index}`) });
check('F18 more than 200 header names in one string', true, { allowedOrigins: ['https://app.example.com'], exposedHeaders: Array.from({ length: 201 }, (_, index) => `x-h${index}`).join(',') });
check('F18 more than 200 method names', true, { allowedOrigins: ['https://app.example.com'], allowedMethods: Array.from({ length: 300 }, (_, index) => `M${index}`).join(', ') });

// CORS-6 / F24: loopback, private networks, plain http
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
  'https://198.18.0.1',
  'https://198.19.255.254',
  'https://198.20.0.1',
  'https://8.8.8.8',
  'http://[::1]:3000',
  'https://[fd00::1]',
  'https://[fe80::1]',
  'https://[fec0::1]',
  'https://[::ffff:10.0.0.1]',
  'https://[::ffff:8.8.8.8]',
  'https://[::10.0.0.1]',
  'https://[::8.8.8.8]',
  'https://[64:ff9b::808:808]',
  'https://[2606:4700:4700::1111]',
  'http://localtest.me',
  'https://app.lvh.me',
  'https://10.0.0.5.nip.io',
  'https://api.internal',
  'https://printer.local',
  'https://intranet',
  'https://wiki.corp',
  'https://nas.home',
  'https://portal.intranet',
  'https://db.private',
  'https://x.invalid',
  'https://www.example',
  'https://app.test',
  'https://mylocalhostel.com',
  'https://localhost.example.com',
  'https://corp.example.com',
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
both('punycode host', { allowedOrigins: ['https://xn--bcher-kva.example.com'] });
both('F23 underscore in the host name', { allowedOrigins: ['https://my_app.example.com', 'https://_dmarc.example.com', 'https://*.my_tenant.example.com'] });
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

// P-44 / F16: key spellings
both('P-44 camelCase keys with wildcard, credentials and TRACE', { allowedOrigins: ['*'], allowCredentials: true, allowedMethods: ['TRACE'] });
both('P-44 snake_case keys with wildcard, credentials and TRACE', { allowed_origins: ['*'], allow_credentials: true, allowed_methods: ['TRACE'], exposed_headers: ['Set-Cookie'], max_age: -5 });
both('framework-style keys', { allow_origins: ['https://app.example.com'], allow_credentials: true, allow_methods: ['GET'], allow_headers: ['X-Token'], expose_headers: ['X-Id'], max_age: 60 });
both('F16 koa-style keys', { origin: 'https://app.example.com', allowMethods: 'TRACE', allowHeaders: '*', exposeHeaders: '*', credentials: true });
both('F16 keys in other letter case', { AllowedOrigins: ['*'], Credentials: true });
both('F16 keys with other separators', { 'Allow-Origins': ['*'], 'ALLOW_CREDENTIALS': true, 'max-age': -1 });
both('F16 allowOrigins is understood', { allowOrigins: ['*'], allowCredentials: true });
both('F16 key that looks like a CORS setting but is not understood', { allowedOrigins: ['https://app.example.com'], allow_all_origins: true, originWhitelist: ['*'], credentialsMode: 'include', methodOverride: 1, headerPolicy: 'x', maxAgeSeconds: 600, pageSize: 10 });
both('P-44 unrelated unknown keys are warnings', { allowedOrigins: ['https://app.example.com'], logLevel: 'debug', 'bad key!': 1 });
both('P-44 misspelled key that does not resemble a CORS word is a warning', { origns: ['*'], orgins: ['*'], allowedOrigins: ['https://app.example.com'] });
both('options of other CORS layers that change nothing', { origin: 'https://app.example.com', preflightContinue: false, optionsSuccessStatus: 204, keepHeadersOnError: true, strictPreflight: true, vary_header: true });
both('F16 misspelled key that still contains a CORS word is an error', { allowedOriginz: ['*'], allowedOrigins: ['https://app.example.com'] });
both('R4 the key the README used to show', { origins: ['*'], allowCredentials: true });
both('two spellings of the same option', { origin: '*', allowedOrigins: ['https://app.example.com'], credentials: true, allowCredentials: false });
both('two letter cases of the same option', { origin: 'https://app.example.com', Origin: '*' });

// F20: environment detection
const environment = (
  [
    {},
    { NODE_ENV: 'development' },
    { NODE_ENV: 'DEV' },
    { NODE_ENV: ' Development \t' },
    { NODE_ENV: 'test\r\n' },
    { NODE_ENV: '' },
    { NODE_ENV: '   ' },
    { NODE_ENV: 'production' },
    { NODE_ENV: 'prod' },
    { NODE_ENV: 'staging' },
    { NODE_ENV: 'develop' },
    { NODE_ENV: 'testing' },
    { NODE_ENV: 'dev\u001f' },
    { NODE_ENV: '\ufeffdev' },
    { NODE_ENV: 'dev\u0085' },
    { NODE_ENV: 'dev\u00a0' },
    { NODE_ENV: '\u000bdev' },
    { NODE_ENV: 'DEVELOPMENT' },
    { NODE_ENV: 'dEvElOpMeNt' },
    { NODE_ENV: 'İ' },
    { NODE_ENV: 'production', ENV: 'dev' },
    { NODE_ENV: 'dev', ENV: 'production' },
    { NODE_ENV: 'dev', VIBESHIELD_ENV: '' },
    { VIBESHIELD_ENV: 'local' },
    { PYTHON_ENV: 'dev' },
    { ENV: 'test' },
    { FLASK_ENV: 'development' },
  ] as Array<Record<string, string>>
).map((env) => ({ env, production: isProductionEnvironment(env) }));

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
resolveCase('F17 unknown origin, preflight', appPolicy, 'https://evil.com', true, true);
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
resolveCase('F17 missing origin', appPolicy, null);
resolveCase('empty origin', appPolicy, '');
resolveCase('origin with a path', appPolicy, 'https://app.example.com/');
resolveCase('two origins in one header', appPolicy, 'https://app.example.com, https://evil.com');
resolveCase('origin with a line break', appPolicy, 'https://app.example.com\r\nX-Injected: 1');
resolveCase('origin with credentials', appPolicy, 'https://app.example.com@evil.com');
resolveCase('origin that is itself a wildcard', appPolicy, 'https://*.tenant.example.org');
resolveCase('origin that is not a string', appPolicy, 42);

const credentialPolicy = { origin: ['https://app.example.com'], credentials: true, exposedHeaders: 'X-Total-Count, X-Page' };
resolveCase('credentials: allowed origin', credentialPolicy, 'https://app.example.com');
resolveCase('credentials: other origin', credentialPolicy, 'https://other.example.com');

const patternPolicy = { allowedOrigins: [regex('^https://[a-z0-9-]+\\.example\\.com$')], allowCredentials: true };
resolveCase('F1 pattern policy: matching origin gets nothing', patternPolicy, 'https://shop.example.com');
resolveCase('F1 pattern policy next to a listed origin is invalid as a whole', { allowedOrigins: ['https://app.example.com', regex('^https://.+\\.org$')] }, 'https://app.example.com');
resolveCase('F1 pattern key', { allowedOrigins: ['https://app.example.com'], allow_origin_regex: '^https://.*$' }, 'https://app.example.com', false);

resolveCase('any origin in development', { allowedOrigins: ['*'], exposedHeaders: ['X-Request-Id'] }, 'https://whatever.example', false);
resolveCase('any origin in development, preflight', { origin: true, methods: ['GET', 'PUT'] }, 'https://whatever.example', false, true);
resolveCase('any origin in development, no Origin header', { allowedOrigins: ['*'] }, null, false);
resolveCase('any origin is refused in production', { allowedOrigins: ['*'] }, 'https://whatever.example', true);
resolveCase('invalid configuration never yields headers', { allowedOrigins: ['https://app.example.com', '*'], allowCredentials: true }, 'https://app.example.com', false);
resolveCase('misspelled key does not open the policy', { orgins: ['*'] }, 'https://app.example.com', false);
resolveCase('F17 policy without origins has nothing to vary on', { allowedMethods: ['GET'] }, 'https://app.example.com');
resolveCase('localhost in development', { allowedOrigins: ['http://localhost:3000'], allowCredentials: true }, 'http://localhost:3000', false);
resolveCase('localhost is refused in production', { allowedOrigins: ['http://localhost:3000'] }, 'http://localhost:3000', true);
resolveCase('IPv6 origin is canonicalised', { allowedOrigins: ['http://[0:0:0:0:0:0:0:1]:3000'] }, 'http://[::1]:3000', false);
resolveCase('missing configuration', null, 'https://app.example.com');

writeFileSync(
  new URL('../../../test-vectors/cors.json', import.meta.url),
  JSON.stringify(
    {
      description:
        'Shared CORS vectors. `validation`: validateCorsConfig(config, { production }) must equal `expected`. `resolve`: resolveCorsHeaders(origin, config, { production, preflight }) must equal `expected`. `environment`: isProductionEnvironment(env) must equal `production`. The suffix lists must equal the lists embedded in each implementation. Values JSON cannot carry are encoded as {"$regex": source, "flags": flags} and {"$special": "NaN" | "Infinity" | "function"}. Generated by packages/typescript/scripts/generate-cors-error-vectors.ts.',
      registrySuffixes: REGISTRY_SUFFIXES,
      genericSecondLevelLabels: GENERIC_SECOND_LEVEL_LABELS,
      hostingSuffixes: HOSTING_SUFFIXES,
      environment,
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
  // S-01 / P-33 / F10: connection strings and credentials in URLs
  ['S-01 postgres URL with a comma in the password', 'connect failed: postgres://admin:pa,ssw0rd@db.internal:5432/prod'],
  ['postgres URL', 'Failed to connect: postgres://admin:p4ssw0rd@db.internal.io:5432/production_db'],
  ['mongodb+srv URL', 'MongoError: mongodb+srv://root:secret@cluster0.abc123.mongodb.net/mydb'],
  ['mongodb+srv URL with a query', 'mongodb+srv://admin:pw@cluster0.mongodb.net/test?retryWrites=true'],
  ['redis URL in parentheses', 'RedisError (redis://default:authpass@redis.cloud:6380/0)'],
  ['redis URL followed by prose', 'redis://:pw@10.0.0.1:6379/0, then next'],
  ['P-33 SQLAlchemy URL', 'sqlalchemy.exc.OperationalError: postgresql+psycopg2://admin:s3cret@db.internal:5432/prod'],
  ['P-33 amqp URL', 'ConnectionError: amqp://guest:guest@mq/'],
  ['S-01 sqlserver URL', 'Login failed for sqlserver://sa:P@ssw0rd!@sql01:1433;database=orders'],
  ['S-01 clickhouse URL in quotes', 'cannot reach "clickhouse://default:hunter2@ch.internal:9000/metrics", giving up'],
  ['S-01 https URL with credentials', 'GET https://svc-user:S3cr3tP%40ss@billing.internal/v1/invoices failed'],
  ['https URL with credentials and a port', 'https://user:pa%40ss@host.example.com:8443/x.'],
  ['F10 @ in the path is not a credential', 'https://registry.npmjs.org/@types/node failed'],
  ['F10 @me in the path', 'https://api.example.com/users/@me'],
  ['F10 e-mail in the query', 'https://example.com/path?email=a@b.com&x=1'],
  ['F10 limit: an unencoded slash in the password ends the authority', 'fetch https://deploy:p@ss/w,rd@git.internal/repo.git'],
  ['https URL without credentials stays', 'GET https://api.example.com/v1/users?page=2 returned 502'],
  ['URL with a secret query parameter', 'GET https://api.example.com/v1/users?token=abc123&page=2 returned 502'],
  ['query parameters that carry secrets', 'GET /cb?code=abc&token=tok123&sig=xyz&key=AIzaSyA1234567890abcdefghijklmnopqrstuv'],
  ['jdbc URL', 'jdbc:postgresql://db.internal:5432/prod?user=app&password=s3cret'],
  ['sqlite file URL', 'unable to open sqlite:///var/data/app.db'],
  ['s3 URL with keys', 'see s3://AKIAIOSFODNN7EXAMPLE:secret@bucket/key'],
  ['ssh URL', 'ssh://git@github.com/org/repo.git'],
  ['scp-style remote is out of scope', 'git@github.com:org/secret-repo.git'],
  ['scheme-less user:password@host is out of scope', 'user:hunter2@db.internal:5432/app'],
  ['slack webhook URL', 'POST https://hooks.slack.com/services/T0/B0/abc123 failed'],
  ['one-letter scheme is not a drive path', 'ratio a://b is not a URL, and neither is this: http:// alone'],

  // Secrets (F9, F13)
  ['S-01 ADO.NET connection string', 'Server=sql01;Database=orders;User Id=sa;Password=Sup3r$ecret;Encrypt=true'],
  ['libpq connection string', 'host=db.internal port=5432 user=app password=hunter2 dbname=x'],
  ['Azure storage connection string', 'DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=abcdEFGH1234==;EndpointSuffix=core.windows.net'],
  ['Azure shared access key', 'SharedAccessKey=abcdEFGH1234=='],
  ['password with spaces around the equals sign', 'config error: password = hunter2 (line 4)'],
  ['pwd and token pairs', 'retry with pwd=abc123&token=xyz789;secret:  s3cr3t'],
  ['api key spellings', 'api_key=AAA111 apikey=BBB222 api-key: CCC333 API_KEY="DDD 444" access_key=\'EEE555\''],
  ['aws secret access key', 'aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'],
  ['JSON-style password', '{"user":"bob","password":"hunter2","client_secret":"zzz"}'],
  ['Python dict repr', "{'api_key': 'abc123', 'x': 1}"],
  ['F9 quoted value with spaces', 'login failed: password="abc def" for bob'],
  ['F9 quoted value with an escaped quote', '{"password": "a\\"bc", "user": "bob"}'],
  ['F9 single-quoted value with an escaped quote', "password='it\\'s secret' next"],
  ['F9 unterminated quote runs to the end of the line', 'password="abc def\nnext line stays'],
  ['secret_key and private key', 'SECRET_KEY=django-insecure-123 private_key=MIIEvQ'],
  ['secret at the end of a line', 'secret: santa'],
  ['X-Api-Key header', 'X-Api-Key: 0123456789abcdef'],
  ['words that only contain a keyword', 'The passwordless flow and the tokenizer are fine; secretary: Ann'],
  ['unexpected token message stays', 'SyntaxError: Unexpected token } in JSON at position 4'],
  ['F13 prose after "token:" stays', 'Invalid token: signature mismatch for user'],
  ['F13 prose after "password:" stays', 'password: must be at least 8 characters'],
  ['F13 prose around "token =" stays', 'The token = operator is invalid'],
  ['limit: a pass phrase of plain words after a spaced separator is not recognised', 'password = my secret phrase'],
  ['S-01 bearer token', 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc-DEF_123'],
  ['basic credentials', 'upstream replied 401 to "Authorization: Basic dXNlcjpwYXNzd29yZA=="'],
  ['F13 short Authorization values', 'Authorization: Basic dXNlcjpwYXNz\nauthorization: basic dXNlcjpwYXNz\nAuthorization: Bearer abc\nAuthorization: Token 0123456789abcdef'],
  ['Authorization header without a scheme', 'Authorization: 0123456789abcdef'],
  ['Authorization in JSON', '{"headers":{"authorization":"Bearer abc.def.ghi","accept":"*/*"}}'],
  ['F13 bare Bearer followed by prose stays', 'Bearer authentication is required'],
  ['F13 bare Basic followed by prose stays', 'Basic authentication failed for request'],
  ['bearer in a sentence stays', 'A bearer of bad news, and Basic auth is off'],
  ['bare bearer token', 'sent Bearer abcdefghijklmnopqrstuvwxyz0123456789 upstream'],
  ['Cookie header', 'Cookie: session=abcdef0123456789; csrftoken=zzz'],
  ['Set-Cookie header', 'Set-Cookie: sid=s%3Aabcdef.0123; Path=/'],
  ['S-01 OpenAI-style key', 'invalid key sk-proj-abcdefghijklmnopqrstuvwxyz012345 supplied'],
  ['stripe keys', 'Stripe: sk_live_51Habcdefghijklmnop and pk_test_TYooMQauvdEDq54NiTphI7jx'],
  ['webhook, GitLab and npm tokens', 'whsec_abcdefghijklmnop glpat-abcdefghijklmnopqrst npm_abcdefghijklmnopqrstuvwxyz0123456789'],
  ['GitHub tokens', 'remote: ghp_abcdefghijklmnopqrstuvwxyz0123456789 github_pat_11ABCDEFG0123456789_abcdef'],
  ['AWS access key id', 'credentials AKIAIOSFODNN7EXAMPLE rejected'],
  ['Google API key', 'AIzaSyA1234567890abcdefghijklmnopqrstuv'],
  ['slack token', 'xoxb-123456789012-abcdefghijkl'],
  ['JWT', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'],
  ['PEM private key', 'key:\n-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef\nq8+/abc=\n-----END RSA PRIVATE KEY-----\ndone'],
  ['PEM private key without its end', '-----BEGIN PRIVATE KEY-----\nMIIEpAIBAAKCAQEA1234567890abcdef'],
  ['words that look like key prefixes stay', 'task-list risk-assessment-of-everything desk_live_view AKIA'],

  // S-02 / F6 / F12: SQL (upper-case keywords only)
  ['S-02 English with SQL keywords stays intact', 'please update your dependencies and join us'],
  ['more English with SQL keywords', 'Select an item from the list, then delete it from the table where needed and insert coins into the slot'],
  ['English "from ... where"', 'data from the server where it failed was dropped into the void; values are fine'],
  ['F6 select one from the list', 'select one from the list'],
  ['F6 Please select a, b or c', 'Please select a, b or c'],
  ['F6 update your profile where needed', 'update your profile where needed'],
  ['F6 delete all from cart', 'delete all from cart'],
  ['F6 Failed to delete from cache', 'Failed to delete from cache: key missing'],
  ['F6 Expected values', 'Expected values (1, 2) but got (3)'],
  ['F6 in the case where', 'in the case where n = 0 the loop ends'],
  ['F6 could not create index', 'could not create index for search'],
  ['F6 create table of contents', 'create table of contents failed'],
  ['F6 insert into the queue', 'insert into the queue failed'],
  ['F6 where count > 5', 'where count > 5 we retry'],
  ['limit: lower-case SQL is not recognised', 'query failed: select id, email from users where id = 5'],
  ['S-02 quoted identifiers and literals', 'syntax error near FROM "public"."users" u WHERE email=\'bob@corp.com\' AND api_key=\'sk_live_123\''],
  ['select statement', 'Error: relation "public.users_payment_info" does not exist. SELECT * FROM users_payment_info'],
  ['select with columns', 'query failed: SELECT id, email FROM accounts WHERE id = 42'],
  ['select single column', 'QueryFailedError: SELECT email FROM users LIMIT 1'],
  ['select with function', 'SELECT COUNT(*) FROM orders o JOIN customers c ON c.id = o.customer_id'],
  ['F12 select a literal', "SELECT 'hunter2' AS pw"],
  ['F12 select with a star alias', 'SELECT t.* FROM accounts t'],
  ['SELECT as an upper-case word in prose stays', 'Press SELECT to continue, then START'],
  ['insert statement', 'INSERT INTO payments (card, cvv) VALUES (\'4111111111111111\', \'123\')'],
  ['update statement', 'could not execute UPDATE `users` SET `password_hash` = \'abc\' WHERE id = 7'],
  ['F12 update with alias', "UPDATE users AS u SET ssn = '078-05-1120' WHERE u.id = 5"],
  ['F12 update over several lines', "UPDATE users\nSET email = 'x@y.z', ssn = '078-05-1120'\nWHERE id = 5\ndone"],
  ['delete statement', 'DELETE FROM sessions WHERE user_id = 3; -- cleanup'],
  ['ddl statement', 'ALTER TABLE customers ADD COLUMN ssn text'],
  ['F12 alter user', "ALTER USER app WITH PASSWORD 'hunter2'"],
  ['F12 create user', "CREATE USER app IDENTIFIED BY 'hunter2'"],
  ['F12 identified by alone', "... IDENTIFIED BY 'hunter2' failed"],
  ['F12 call', "CALL reset_password('bob', 'hunter2')"],
  ['F12 exec', "EXEC sp_set_password 'bob', 'hunter2'"],
  ['F12 create index', 'CREATE UNIQUE INDEX idx_users_ssn ON users (ssn)'],
  ['multi-line statement', 'SELECT *\n  FROM invoices i\n  WHERE i.customer_email = \'ann@corp.com\'\n  AND i.total > 100'],
  ['F12 pretty-printed column list', "SELECT\n  id,\n  email\nFROM users\nWHERE email = 'a@b.com'\n\nnext paragraph"],
  ['F12 SQLAlchemy statement with parameters', "SELECT users.id AS users_id, users.email AS users_email \nFROM users \nWHERE users.email = %(email_1)s]\n[parameters: {'email_1': 'secret@example.com'}]\n(Background on this error at: https://sqlalche.me/e/20/f405)"],
  ['F12 SQLAlchemy insert with parameters', "[SQL: INSERT INTO users (email, ssn) VALUES (?, ?)]\n[parameters: ('bob@example.com', '078-05-1120')]"],
  ['statement followed by another line', 'DELETE FROM audit_log WHERE id < 10\n    at run (/srv/app/src/db.js:10:3)'],
  ['two statements on two lines', 'DELETE FROM a WHERE id = 1;\nDELETE FROM b WHERE id = 2;\nok'],
  ['from-join fragment', 'near "FROM orders o LEFT JOIN customers c ON c.id = o.cid"'],
  ['values fragment', '... VALUES (\'bob\', \'s3cret\')'],
  ['database error object names', 'ERROR: duplicate key value violates unique constraint "users_email_key"; Duplicate entry \'bob@corp.com\' for key \'users.email\''],
  ['authentication failure user name', 'FATAL: password authentication failed for user "admin"'],
  ['unknown column', "Unknown column 'u.ssn' in 'field list'; Table 'shop.orders' doesn't exist"],

  // S-01 / P-33 / F7 / F8 / F11: paths
  ['F7 path with spaces, no frame', '/Users/John Smith/Secret Project/src/db.ts'],
  ['S-01 macOS path with spaces in a frame', 'at load (/Users/John Smith/Secret Project/src/db.ts:42:10)'],
  ['F7 frame with a short directory', 'at fn (/Users/John Smith/p/src/db.ts:42:7)'],
  ['P-33 home path with a space', 'File "/home/john doe/app/secret.py", line 3, in <module>'],
  ['Python frame', '  File "/home/alice/app/src/x.py", line 5, in f'],
  ['F8 no directory fragment survives', '/home/alice/src/client-acme/src/db.ts:3'],
  ['F8 documents folder', '/Users/test/Documents/Secret/x.txt'],
  ['F8 build workspace', '/home/jenkins/build/workspace/acme-secret/app.js'],
  ['F8 secrets directory', '/var/lib/secrets/prod-db-password.txt'],
  ['unix path without a project directory', 'Error: ENOENT at /home/user/secret/db_password.js:42:10'],
  ['container path', 'Error at /app/src/index.py:10'],
  ['path without a file name', 'cannot enter /Users/alice and /home/bob/projects/'],
  ['S-01 other roots', 'open /mnt/secrets/key.pem; open /workspaces/acme/app/config.yaml; exec /usr/local/bin/node; read /data/tenants/acme.json'],
  ['WSL path with a space', '/mnt/c/Users/John Smith/app/main.py'],
  ['quoted path with a dot file', "Error: ENOENT: no such file or directory, open '/Users/John Smith/app/.env'"],
  ['F11 routes stay', 'GET /api/users/42 failed'],
  ['F11 Cannot GET stays', 'Cannot GET /api/users/42'],
  ['F11 rooted path in a command', 'cd /opt/app && npm start'],
  ['path followed by prose and a time', 'Error reading /etc/app/config.yaml on host web-1 at 12:30:45'],
  ['unquoted path followed by prose', 'cannot open /var/lib/app/data.db because 3/4 disks are full'],
  ['two rooted paths in one sentence', 'copied /tmp/build.1 /home/alice/secret/base.py and /opt/app-1.2 /home/alice/id_rsa'],
  ['rooted directory followed by a relative file', 'node /app/server.js /home/alice/secret and /usr/lib/python3.11 /sqlal/engine/base.py'],
  ['S-01 Windows path, lower-case drive', 'at c:\\inetpub\\wwwroot\\acme\\bin\\App.dll'],
  ['Windows path', 'Error at C:\\Users\\nurha\\Desktop\\Uygulamalar\\VibeShield\\src\\index.ts:10:5'],
  ['F7 Windows path with spaces followed by prose', 'C:\\Users\\John Smith\\Documents\\secret.txt not found'],
  ['Windows program path followed by prose', 'C:\\Program Files\\nodejs\\node.exe exited with code 1'],
  ['Windows path with spaces and parentheses', 'at run (C:\\Program Files (x86)\\Acme Corp\\app\\lib\\main.js:1:1)'],
  ['S-01 Windows path with forward slashes', 'cannot read D:/deploy/acme-prod/settings.json'],
  ['Windows path with forward slashes and a frame', 'C:/Users/alice/app/src/index.ts:5:1'],
  ['JSON-escaped Windows path', '{"file":"C:\\\\Users\\\\bob\\\\app\\\\src\\\\a.ts"}'],
  ['S-01 UNC path', 'copy failed: \\\\fileserver01\\finance$\\2026\\payroll.xlsx'],
  ['relative paths with a file name', 'Cannot find module ../../acme-internal/lib/auth.js and ./src/x.ts'],
  ['relative path without a file name stays', '../../etc/passwd'],
  ['file URL', 'at file:///home/deploy/app/dist/server.mjs:12:7'],
  ['Windows file URL', 'at file:///C:/Users/bob/app/src/main.ts:1:1'],
  ['home directory shorthand', 'reading ~/.aws/credentials and ~deploy/.ssh/id_rsa and ~/projects/secret/file.txt'],
  ['node_modules paths', 'at Module._compile (node_modules/typescript/lib/tsc.js:1234:56)\n    at parse (/home/deploy/app/node_modules/pg/lib/client.js:95:11)'],
  ['G-36 python environment paths', 'File "/home/bob/.venv/lib/python3.12/site-packages/sqlalchemy/engine/base.py", line 1967\n  File "venv/lib/python3.11/site-packages/flask/app.py", line 2'],
  ['project-relative paths lose their directories too', 'at handler (src/routes/users.ts:10:5) and ./lib/util.js and docs/a/b.md'],
  ['node internals stay', 'at Module._load (node:internal/modules/cjs/loader:1234:14)'],
  ['URL paths stay', 'see https://example.com/docs/errors/E42.html and webpack:///src/app.ts and webpack://my-app/./src/index.js?abc1:10:5'],
  ['routes, fractions, dates and markup stay', 'GET /health returned 3/4 on 12/25/2026; a / b / c; <a href="/x/y">z</a> </div>'],
  ['MIME types and words with slashes stay', 'text/html; charset=utf-8 and application/json and and/or and I/O and Chrome/120.0.6099.129'],
  ['regular expression literal stays', 'regex /^foo\\/bar$/ failed'],

  // S-02 / P-33 / F13: IP addresses
  ['S-02 compressed IPv6', 'connect ECONNREFUSED 2001:db8::8a2e:370:7334'],
  ['S-02 double colon in code stays', 'TypeError in Foo::bar and std::vector<int>::iterator'],
  ['F13 hex-looking identifiers are not addresses', 'Foo::bar abc::def dead::beef std::vector db::add 12:30:45 aa:bb:cc:dd:ee:ff'],
  ['P-33 link-local IPv6', 'bind fe80::1 failed, then ::1, then [::1]:8080, then fe80::1%eth0'],
  ['full IPv6', 'Listening on 2001:0db8:85a3:0000:0000:8a2e:0370:7334'],
  ['IPv4-mapped IPv6', 'peer ::ffff:192.168.1.7 disconnected'],
  ['IPv6 at the end of a sentence', 'The upstream is 2001:db8::1.'],
  ['IPv6 without digits but three groups', 'route dead:beef::cafe added'],
  ['IPv4 and IPv6 with ports', 'connect ECONNREFUSED 10.0.0.5:5432 and ::1:5432 and 2001:db8::1'],
  ['IPv4 with port', 'Connection refused to 192.168.1.100:5432'],
  ['IPv4 at the end of a sentence', 'Tried 10.0.0.5, then 10.0.0.6.'],
  ['F13 version numbers stay', 'version 1.2.3.4 of lib; Version 10.0.0.1; v1.2.3.4; date 2026.11.30; 1.2.3.4.5'],
  ['limit: a dotted quad after other words is an address', 'running build 1.2.3.4 now'],
  ['hash with colons and a full address', 'sha256:ab:cd:ef:01:23:45:67:89 and 1:2:3:4:5:6:7:8'],
  ['host names with digits stay', 'ip-10-0-0-5.ec2.internal and 0x7f000001'],
  ['lone double colon stays', 'scope :: resolution and listen :::3000'],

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
  ['e-mail address stays', 'bob@example.com emailed'],
  ['text without anything sensitive', 'TypeError: Cannot read properties of undefined (reading "id")'],
  ['empty text', ''],
  ['non-ASCII text', 'Hata: "şifre" alanı boş olamaz — İstanbul'],
];

// F22: plain thrown values are written as the same compact JSON in both languages.
const describeInputs: Json[] = [
  { code: 'P2002', meta: { target: 'email' } },
  { password: 'hunter2', nested: { token: 'abc', list: [1, 2.5, true, null, 'x'] } },
  [],
  {},
  [1, [2, [3, [4]]]],
  { 'key with "quotes"': 'line\nbreak\ttab \u0001 é 😀' },
  42,
  -0.5,
  1e20,
  1e21,
  1.5e-7,
  123456789.125,
  true,
  null,
  'plain string stays as it is',
  { a: { b: { c: { d: { e: { f: { g: { h: { i: { j: 'too deep' } } } } } } } } } },
];

// F19 / F21: log formatting
const singleLineInputs = [
  'plain',
  'a\nb\rc\td',
  'literal \\n typed by an attacker\nreal newline',
  'C:\\Users\\x',
  'nul\u0000 esc\u001b[2J del\u007f',
  'c1 \u0080 \u0085 \u009b \u009f',
  'separators \u2028 \u2029',
  'bidi \u202a \u202b \u202c \u202d \u202e \u2066 \u2067 \u2068 \u2069 \u200e \u200f',
  'bom \ufeff and zero width space \u200b stays',
  'é İ 😀 stay',
];
const logValueInputs: Json[] = [
  200, 0, -1, 404, 200.5, 1e21, 9007199254740991, 9007199254740992, '200', '200\nx', true, false, null, [200], { a: 1 },
  { $special: 'NaN' }, { $special: 'Infinity' }, 12.3456, 0.0004, 0.0005, 0.0625, 999.9996, 1234567.891, 1e12, 1e12 + 1, 1e-4,
];

writeFileSync(
  new URL('../../../test-vectors/stack-sanitizer.json', import.meta.url),
  JSON.stringify(
    {
      description:
        'Shared error-handling vectors. `cases`: redactSensitiveText(input) / redact_sensitive_text(input) must equal `expected`. `describe`: describeThrowable(value) / describe_throwable(value). `singleLine`: toSingleLine(input) / to_single_line(input). `logValues`: formatLogText, formatLogInteger and formatMilliseconds of `value` (encoded like cors.json). Generated by packages/typescript/scripts/generate-cors-error-vectors.ts.',
      cases: sanitizerInputs.map(([name, input]) => ({ name, input, expected: redactSensitiveText(input) })),
      describe: describeInputs.map((value) => ({ value, expected: describeThrowable(value) })),
      singleLine: singleLineInputs.map((input) => ({ input, expected: toSingleLine(input) })),
      logValues: logValueInputs.map((value) => {
        const decoded = decodeVectorValue(value);
        return { value, text: formatLogText(decoded), integer: formatLogInteger(decoded), milliseconds: formatMilliseconds(decoded) };
      }),
    },
    null,
    2,
  ) + '\n',
);

console.log(
  `cors.json: ${validation.length} validation, ${resolve.length} resolve, ${environment.length} environment; ` +
    `stack-sanitizer.json: ${sanitizerInputs.length} cases, ${describeInputs.length} describe, ${singleLineInputs.length} single-line, ${logValueInputs.length} log values`,
);
