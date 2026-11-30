/**
 * Regenerates `test-vectors/cache-key.json` from the TypeScript implementation.
 * Both test suites (vitest and pytest) assert every case, so the Python implementation
 * must produce identical keys, digests and decisions.
 *
 * Run with: npx vite-node scripts/generate-cache-vectors.ts
 */

import { writeFileSync } from 'node:fs';
import {
  buildCacheKey,
  cacheRejection,
  credentialDigest,
  DEFAULT_CREDENTIAL_HEADERS,
  normalizeCredentialHeaders,
  parseHttpDate,
  requestCacheKey,
  varyHeaderNames,
  varySignature,
} from '../src/core/cache/cache-policy.js';

type HeaderMap = Record<string, string>;

const lookup = (headers: HeaderMap) => (name: string) => (Object.prototype.hasOwnProperty.call(headers, name) ? headers[name] : null);

const keyCases: { name: string; method: string; host: string; path: string; query: string }[] = [
  { name: 'no query', method: 'GET', host: 'example.com', path: '/api/data', query: '' },
  { name: 'parameters are sorted by name', method: 'GET', host: 'example.com', path: '/api/data', query: 'b=2&a=1' },
  { name: 'the same parameters in sorted order', method: 'GET', host: 'example.com', path: '/api/data', query: 'a=1&b=2' },
  { name: 'an encoded separator stays inside the value', method: 'GET', host: 'example.com', path: '/api/data', query: 'a=1%26b%3D2' },
  { name: 'equal names keep their order (1,2)', method: 'GET', host: 'example.com', path: '/api/data', query: 'x=1&x=2' },
  { name: 'equal names keep their order (2,1)', method: 'GET', host: 'example.com', path: '/api/data', query: 'x=2&x=1' },
  { name: 'equal names stay stable around other names', method: 'GET', host: 'example.com', path: '/s', query: 'x=2&a=9&x=1&b=&x=3' },
  { name: 'another host', method: 'GET', host: 'tenant-b.example', path: '/api/data', query: '' },
  { name: 'host is lower-cased (ASCII only) and its port kept', method: 'GET', host: 'Tenant-A.Example:8080', path: '/api/data', query: '' },
  { name: 'host with unexpected characters cannot forge a path', method: 'GET', host: 'a.example/api?x=1#y', path: '/', query: '' },
  { name: 'non-ASCII host letters keep their case', method: 'GET', host: 'ÉXAMPLE.İO', path: '/', query: '' },
  { name: 'path with reserved characters', method: 'GET', host: 'example.com', path: '/a?b=c/d:e#f', query: '' },
  { name: 'path that is already percent-encoded', method: 'GET', host: 'example.com', path: '/a%2Fb/c%3Fd', query: '' },
  { name: 'path with non-ASCII text', method: 'GET', host: 'example.com', path: '/kullanıcı/şifre', query: '' },
  { name: 'empty path', method: 'GET', host: 'example.com', path: '', query: 'a=1' },
  { name: 'blank value and missing equals sign', method: 'GET', host: 'example.com', path: '/s', query: 'flag&empty=&q=1' },
  { name: 'empty pairs are ignored', method: 'GET', host: 'example.com', path: '/s', query: '&&a=1&&' },
  { name: 'plus is a space', method: 'GET', host: 'example.com', path: '/s', query: 'q=a+b&r=a%2Bb&s=a%20b' },
  { name: 'unicode names and values', method: 'GET', host: 'example.com', path: '/s', query: 'şehir=İstanbul&q=%F0%9F%98%80&é=1' },
  { name: 'literal non-ASCII text next to percent escapes', method: 'GET', host: 'example.com', path: '/s', query: 'q=é%20Σ%FF\u2028ß%C3%A9&Σ%20=1' },
  { name: 'invalid percent sequences', method: 'GET', host: 'example.com', path: '/s', query: 'a=%zz&b=%&c=%E2%82&d=%FF%FEx' },
  { name: 'value containing equals signs', method: 'GET', host: 'example.com', path: '/s', query: 'token=a=b==&=nameless' },
  { name: 'leading question mark belongs to the name', method: 'GET', host: 'example.com', path: '/s', query: '?a=1&?b=2' },
  { name: 'semicolon is not a separator', method: 'GET', host: 'example.com', path: '/s', query: 'a=1;b=2' },
  { name: 'unreserved punctuation is kept', method: 'GET', host: 'example.com', path: "/s-_.!~*'()", query: "k-_.!~*'()=v-_.!~*'()" },
  { name: 'key that looks like a credential suffix', method: 'GET', host: 'example.com', path: '/s#-', query: 'a=1#-' },
  { name: 'name ordering uses the encoded form', method: 'GET', host: 'example.com', path: '/s', query: 'z=1&%C3%A9=2&a=3&Z=4&_=5&%7E=6&%20=7' },
  { name: 'control characters and NUL', method: 'GET', host: 'example.com', path: '/s', query: 'a=%00%0A%0D&b=%09' },
];

const DEFAULT_NAMES = normalizeCredentialHeaders([...DEFAULT_CREDENTIAL_HEADERS], 'credentialHeaders');

// `names`: küçük harfli, sıralı kimlik bilgisi başlıkları.
const digestCases: { names: string[]; headers: HeaderMap }[] = [
  { names: DEFAULT_NAMES, headers: { authorization: 'Bearer token-a' } },
  { names: DEFAULT_NAMES, headers: { authorization: 'Bearer token-b' } },
  { names: DEFAULT_NAMES, headers: { cookie: 'session=alice' } },
  { names: DEFAULT_NAMES, headers: { cookie: 'session=bob' } },
  { names: DEFAULT_NAMES, headers: { authorization: 'Bearer token-a', cookie: 'session=alice' } },
  { names: DEFAULT_NAMES, headers: { authorization: '' } },
  { names: DEFAULT_NAMES, headers: { cookie: '' } },
  { names: DEFAULT_NAMES, headers: { authorization: '', cookie: '' } },
  { names: DEFAULT_NAMES, headers: {} },
  { names: DEFAULT_NAMES, headers: { 'x-api-key': 'alice' } },
  { names: DEFAULT_NAMES, headers: { 'x-auth-token': 'alice' } },
  { names: DEFAULT_NAMES, headers: { 'x-csrf-token': 'alice', 'proxy-authorization': 'Basic eA==' } },
  // Ayraç içeren değerler başka bir başlık bileşimiyle aynı özeti veremez.
  { names: DEFAULT_NAMES, headers: { authorization: 'a&cookie=b' } },
  { names: DEFAULT_NAMES, headers: { authorization: 'a', cookie: 'b' } },
  { names: DEFAULT_NAMES, headers: { authorization: 'Basic dXNlcjpwYXNz', cookie: 'a=1; b=ü' } },
  { names: ['x-tenant'], headers: { 'x-tenant': 'acme', authorization: 'ignored' } },
  { names: ['authorization', 'x-tenant'], headers: { 'x-tenant': 'acme' } },
];

const credentialHeaderCases: { value: unknown }[] = [
  { value: ['Authorization', 'COOKIE', 'x-api-key', 'authorization'] },
  { value: ['X-Tenant'] },
  { value: [] },
  { value: ['bad name'] },
  { value: [''] },
  { value: ['x-ok', 5] },
  { value: 'authorization' },
  { value: null },
  { value: ['Autorización'] },
];

const requestKeyCases: { name: string; baseKey: unknown; headers: HeaderMap; varyByCredentials: boolean; credentialHeaders?: string[] }[] = [
  { name: 'anonymous request', baseKey: 'GET:example.com:/me', headers: {}, varyByCredentials: false },
  { name: 'Authorization bypasses the cache', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer a' }, varyByCredentials: false },
  { name: 'Cookie bypasses the cache', baseKey: 'GET:example.com:/me', headers: { cookie: 'session=a' }, varyByCredentials: false },
  { name: 'empty Cookie header still bypasses the cache', baseKey: 'GET:example.com:/me', headers: { cookie: '' }, varyByCredentials: false },
  { name: 'X-Api-Key bypasses the cache', baseKey: 'GET:example.com:/me', headers: { 'x-api-key': 'alice' }, varyByCredentials: false },
  { name: 'X-Auth-Token bypasses the cache', baseKey: 'GET:example.com:/me', headers: { 'x-auth-token': 'alice' }, varyByCredentials: false },
  { name: 'X-CSRF-Token bypasses the cache', baseKey: 'GET:example.com:/me', headers: { 'x-csrf-token': 't' }, varyByCredentials: false },
  { name: 'Proxy-Authorization bypasses the cache', baseKey: 'GET:example.com:/me', headers: { 'proxy-authorization': 'Basic eA==' }, varyByCredentials: false },
  { name: 'other headers do not matter', baseKey: 'GET:example.com:/me', headers: { accept: 'text/html', 'x-request-id': 'k' }, varyByCredentials: false },
  { name: 'varyByCredentials: anonymous', baseKey: 'GET:example.com:/me', headers: {}, varyByCredentials: true },
  { name: 'varyByCredentials: alice', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer alice' }, varyByCredentials: true },
  { name: 'varyByCredentials: bob', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer bob' }, varyByCredentials: true },
  { name: 'varyByCredentials: cookie', baseKey: 'GET:example.com:/me', headers: { cookie: 'session=alice' }, varyByCredentials: true },
  { name: 'varyByCredentials: api key alice', baseKey: 'GET:example.com:/me', headers: { 'x-api-key': 'alice' }, varyByCredentials: true },
  { name: 'varyByCredentials: api key bob', baseKey: 'GET:example.com:/me', headers: { 'x-api-key': 'bob' }, varyByCredentials: true },
  { name: 'varyByCredentials: the same value in another header is another caller', baseKey: 'GET:example.com:/me', headers: { 'x-auth-token': 'alice' }, varyByCredentials: true },
  { name: 'custom credential header bypasses the cache', baseKey: 'k', headers: { 'x-tenant': 'acme' }, varyByCredentials: false, credentialHeaders: ['x-tenant'] },
  { name: 'custom list replaces the default list', baseKey: 'k', headers: { authorization: 'Bearer a' }, varyByCredentials: false, credentialHeaders: ['x-tenant'] },
  { name: 'custom credential header in the digest', baseKey: 'k', headers: { 'x-tenant': 'acme' }, varyByCredentials: true, credentialHeaders: ['x-tenant'] },
  { name: 'empty key is not cached', baseKey: '', headers: {}, varyByCredentials: false },
  { name: 'non-string key is not cached', baseKey: 42, headers: {}, varyByCredentials: true },
  { name: 'null key is not cached', baseKey: null, headers: {}, varyByCredentials: false },
  { name: 'Range bypasses the cache', baseKey: 'k', headers: { range: 'bytes=0-9' }, varyByCredentials: false },
  { name: 'If-Range bypasses the cache', baseKey: 'k', headers: { 'if-range': '"v1"' }, varyByCredentials: true },
  { name: 'If-None-Match bypasses the cache', baseKey: 'k', headers: { 'if-none-match': '"v1"' }, varyByCredentials: false },
  { name: 'If-Modified-Since bypasses the cache', baseKey: 'k', headers: { 'if-modified-since': 'Sun, 06 Nov 1994 08:49:37 GMT' }, varyByCredentials: true },
  { name: 'If-Match bypasses the cache', baseKey: 'k', headers: { 'if-match': '*' }, varyByCredentials: false },
  { name: 'If-Unmodified-Since bypasses the cache', baseKey: 'k', headers: { 'if-unmodified-since': 'x' }, varyByCredentials: false },
  { name: 'a declared body bypasses the cache', baseKey: 'k', headers: { 'content-length': '2' }, varyByCredentials: false },
  { name: 'a declared body bypasses the cache with varyByCredentials', baseKey: 'k', headers: { 'content-length': '0010' }, varyByCredentials: true },
  { name: 'Content-Length: 0 is no body', baseKey: 'k', headers: { 'content-length': '0' }, varyByCredentials: false },
  { name: 'Content-Length with spaces and zeros is no body', baseKey: 'k', headers: { 'content-length': ' 000\t' }, varyByCredentials: false },
  { name: 'empty Content-Length is no body', baseKey: 'k', headers: { 'content-length': '' }, varyByCredentials: false },
  { name: 'non-numeric Content-Length bypasses the cache', baseKey: 'k', headers: { 'content-length': 'abc' }, varyByCredentials: false },
  { name: 'Transfer-Encoding bypasses the cache', baseKey: 'k', headers: { 'transfer-encoding': 'chunked' }, varyByCredentials: false },
  { name: 'empty Transfer-Encoding bypasses the cache', baseKey: 'k', headers: { 'transfer-encoding': '' }, varyByCredentials: false },
];

const varyCases: { vary: string | null; headers: HeaderMap }[] = [
  { vary: null, headers: {} },
  { vary: 'Accept', headers: { accept: 'application/json' } },
  { vary: 'Accept', headers: { accept: 'text/csv' } },
  { vary: 'Accept', headers: {} },
  { vary: 'Accept', headers: { accept: '' } },
  { vary: 'accept-encoding, Accept ,ACCEPT,,', headers: { accept: 'a', 'accept-encoding': 'gzip' } },
  { vary: 'Accept, Accept-Encoding', headers: { accept: 'a&accept-encoding=gzip' } },
  { vary: 'Cookie', headers: { cookie: 'session=ü; a=1' } },
  { vary: '*', headers: {} },
  { vary: 'Accept, *', headers: {} },
  { vary: 'bad name', headers: {} },
  { vary: 'Accépt', headers: {} },
  { vary: ' Accept', headers: {} },
  { vary: ' \t Accept \t ', headers: { accept: 'x' } },
];

// `Expires` karşılaştırmalarının "şimdi"si: 2026-11-30T12:00:00Z.
const NOW = Date.UTC(2026, 10, 30, 12, 0, 0);

const httpDateCases: string[] = [
  'Sun, 06 Nov 1994 08:49:37 GMT',
  'Thu, 01 Jan 1970 00:00:00 GMT',
  'Mon, 30 Nov 2026 12:00:00 GMT',
  'Tue, 29 Feb 2028 23:59:60 GMT',
  'Fri, 31 Dec 9999 23:59:59 GMT',
  'Sat, 01 Jan 0000 00:00:00 GMT',
  'Wed, 31 Dec 1969 23:59:59 GMT',
  'Xyz, 06 Nov 1994 08:49:37 GMT',
  '  Sun, 06 Nov 1994 08:49:37 GMT\t',
  'Sun, 06 Nov 1994 08:49:37 UTC',
  'Sun, 6 Nov 1994 08:49:37 GMT',
  'Sunday, 06-Nov-94 08:49:37 GMT',
  'Sun Nov  6 08:49:37 1994',
  'Sun, 00 Nov 1994 08:49:37 GMT',
  'Sun, 32 Nov 1994 08:49:37 GMT',
  'Sun, 31 Feb 1994 08:49:37 GMT',
  'Sun, 06 Nov 1994 24:00:00 GMT',
  'Sun, 06 Nov 1994 08:60:00 GMT',
  'Sun, 06 Nov 1994 08:49:61 GMT',
  'sun, 06 nov 1994 08:49:37 gmt',
  'Sun, 06 Nov 1994 08:49:37 GMT\n',
  'Sun, ٠٦ Nov 1994 08:49:37 GMT',
  '0',
  '-1',
  '',
  '2026-11-30T12:00:00Z',
  'Sun, 06 Nov 1994 08:49:37 GMT, Sun, 06 Nov 1994 08:49:37 GMT',
];

const rejectionCases: { name: string; status: number; headers: HeaderMap; maxEntryBytes: number }[] = [
  { name: 'plain 200', status: 200, headers: { 'content-type': 'application/json' }, maxEntryBytes: 1048576 },
  { name: 'no headers at all', status: 200, headers: {}, maxEntryBytes: 1048576 },
  { name: '201 is not cached', status: 201, headers: {}, maxEntryBytes: 1048576 },
  { name: '204 is not cached', status: 204, headers: {}, maxEntryBytes: 1048576 },
  { name: '206 is not cached', status: 206, headers: {}, maxEntryBytes: 1048576 },
  { name: '304 is not cached', status: 304, headers: {}, maxEntryBytes: 1048576 },
  { name: '404 is not cached', status: 404, headers: {}, maxEntryBytes: 1048576 },
  { name: '500 is not cached', status: 500, headers: {}, maxEntryBytes: 1048576 },
  { name: 'Set-Cookie', status: 200, headers: { 'set-cookie': 'session=abc' }, maxEntryBytes: 1048576 },
  { name: 'empty Set-Cookie', status: 200, headers: { 'set-cookie': '' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: no-store', status: 200, headers: { 'cache-control': 'no-store' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: private', status: 200, headers: { 'cache-control': 'max-age=60, Private' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: no-cache with a field list', status: 200, headers: { 'cache-control': 'no-cache="set-cookie"' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: private with spacing', status: 200, headers: { 'cache-control': 'public ,\tPRIVATE = "x"' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: public, max-age', status: 200, headers: { 'cache-control': 'public, max-age=60' }, maxEntryBytes: 1048576 },
  { name: 'directive that only contains the word', status: 200, headers: { 'cache-control': 'x-private, not-no-store, x-max-age=0, max-age=60' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: max-age=0', status: 200, headers: { 'cache-control': 'public, max-age=0' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: max-age="0" quoted with spacing', status: 200, headers: { 'cache-control': 'Max-Age = "000"' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: s-maxage=0', status: 200, headers: { 'cache-control': 'max-age=60, s-maxage=0' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: s-maxage=60', status: 200, headers: { 'cache-control': 's-maxage=60' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: max-age without a value', status: 200, headers: { 'cache-control': 'max-age' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: max-age that is not a number', status: 200, headers: { 'cache-control': 'max-age=private' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: negative max-age', status: 200, headers: { 'cache-control': 'max-age=-1' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: empty max-age', status: 200, headers: { 'cache-control': 'max-age=' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: huge max-age', status: 200, headers: { 'cache-control': `max-age=${'9'.repeat(5000)}` }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: must-revalidate', status: 200, headers: { 'cache-control': 'max-age=60, must-revalidate' }, maxEntryBytes: 1048576 },
  { name: 'Cache-Control: proxy-revalidate', status: 200, headers: { 'cache-control': 'max-age=60, Proxy-Revalidate' }, maxEntryBytes: 1048576 },
  { name: 'Pragma: no-cache', status: 200, headers: { pragma: 'no-cache' }, maxEntryBytes: 1048576 },
  { name: 'Pragma: No-Cache in a list', status: 200, headers: { pragma: 'x, No-Cache' }, maxEntryBytes: 1048576 },
  { name: 'Pragma: other', status: 200, headers: { pragma: 'x-no-cache' }, maxEntryBytes: 1048576 },
  { name: 'Expires in the past', status: 200, headers: { expires: 'Sun, 06 Nov 1994 08:49:37 GMT' }, maxEntryBytes: 1048576 },
  { name: 'Expires exactly now', status: 200, headers: { expires: 'Mon, 30 Nov 2026 12:00:00 GMT' }, maxEntryBytes: 1048576 },
  { name: 'Expires one second ahead', status: 200, headers: { expires: 'Mon, 30 Nov 2026 12:00:01 GMT' }, maxEntryBytes: 1048576 },
  { name: 'Expires in the future', status: 200, headers: { expires: 'Fri, 01 Jan 2100 00:00:00 GMT' }, maxEntryBytes: 1048576 },
  { name: 'Expires: 0', status: 200, headers: { expires: '0' }, maxEntryBytes: 1048576 },
  { name: 'Expires: -1', status: 200, headers: { expires: '-1' }, maxEntryBytes: 1048576 },
  { name: 'empty Expires', status: 200, headers: { expires: '' }, maxEntryBytes: 1048576 },
  { name: 'Expires in another date format', status: 200, headers: { expires: 'Friday, 01-Jan-2100 00:00:00 GMT' }, maxEntryBytes: 1048576 },
  { name: 'max-age takes precedence over a past Expires', status: 200, headers: { 'cache-control': 'max-age=60', expires: '0' }, maxEntryBytes: 1048576 },
  { name: 's-maxage takes precedence over a past Expires', status: 200, headers: { 'cache-control': 's-maxage=60', expires: 'Sun, 06 Nov 1994 08:49:37 GMT' }, maxEntryBytes: 1048576 },
  { name: 'Vary: *', status: 200, headers: { vary: '*' }, maxEntryBytes: 1048576 },
  { name: 'Vary: Accept, *', status: 200, headers: { vary: 'Accept, *' }, maxEntryBytes: 1048576 },
  { name: 'Vary with an invalid header name', status: 200, headers: { vary: 'bad name' }, maxEntryBytes: 1048576 },
  { name: 'Vary: Accept', status: 200, headers: { vary: 'Accept' }, maxEntryBytes: 1048576 },
  { name: 'event stream', status: 200, headers: { 'content-type': 'text/event-stream' }, maxEntryBytes: 1048576 },
  { name: 'event stream with parameters and case', status: 200, headers: { 'content-type': ' Text/Event-Stream ; charset=utf-8' }, maxEntryBytes: 1048576 },
  { name: 'other text type', status: 200, headers: { 'content-type': 'text/event-streams' }, maxEntryBytes: 1048576 },
  { name: 'declared length at the limit', status: 200, headers: { 'content-length': '100' }, maxEntryBytes: 100 },
  { name: 'declared length over the limit', status: 200, headers: { 'content-length': '101' }, maxEntryBytes: 100 },
  { name: 'declared length with leading zeros', status: 200, headers: { 'content-length': '0000000000000000000000100' }, maxEntryBytes: 100 },
  { name: 'huge declared length', status: 200, headers: { 'content-length': '9'.repeat(5000) }, maxEntryBytes: 100 },
  { name: 'declared length that is not a number is ignored', status: 200, headers: { 'content-length': '1e9' }, maxEntryBytes: 100 },
  { name: 'declared length of zeros only', status: 200, headers: { 'content-length': '000' }, maxEntryBytes: 100 },
  { name: 'first failing rule wins', status: 404, headers: { 'set-cookie': 'a=b', 'cache-control': 'no-store' }, maxEntryBytes: 100 },
];

const output = {
  description:
    'Shared response-cache vectors, generated by packages/typescript/scripts/generate-cache-vectors.ts. ' +
    'keys: buildCacheKey(method, host, path, query) / build_cache_key. ' +
    'credentialDigests: credentialDigest(names, headers) / credential_digest. ' +
    'credentialHeaders: normalizeCredentialHeaders(value) / normalize_credential_headers; null means TypeError. ' +
    'requestKeys: requestCacheKey with a base key, request headers (lower-case names) and an optional credential header list; null means the request bypasses the cache. ' +
    'httpDates: parseHttpDate(value) / parse_http_date in epoch milliseconds; null means not an IMF-fixdate. ' +
    'vary: varyHeaderNames(vary) and, when the names are valid, varySignature(names, headers). ' +
    'rejections: cacheRejection(status, headers, maxEntryBytes, now) / cache_rejection with the top-level `now` (epoch milliseconds); null means the response may be stored.',
  now: NOW,
  keys: keyCases.map((item) => ({ ...item, expected: buildCacheKey(item.method, item.host, item.path, item.query) })),
  credentialDigests: digestCases.map((item) => ({ ...item, expected: credentialDigest(item.names, lookup(item.headers)) })),
  credentialHeaders: credentialHeaderCases.map((item) => {
    try {
      return { ...item, expected: normalizeCredentialHeaders(item.value, 'credentialHeaders') };
    } catch {
      return { ...item, expected: null };
    }
  }),
  httpDates: httpDateCases.map((value) => ({ value, expected: parseHttpDate(value) })),
  requestKeys: requestKeyCases.map((item) => ({
    ...item,
    expected: requestCacheKey({
      baseKey: () => item.baseKey,
      headers: lookup(item.headers),
      varyByCredentials: item.varyByCredentials,
      credentialHeaders: item.credentialHeaders,
    }),
  })),
  vary: varyCases.map((item) => {
    const names = varyHeaderNames(item.vary);
    return { ...item, expectedNames: names, expectedSignature: names === null ? null : varySignature(names, lookup(item.headers)) };
  }),
  rejections: rejectionCases.map((item) => ({ ...item, expected: cacheRejection(item.status, lookup(item.headers), item.maxEntryBytes, NOW) })),
};

const target = new URL('../../../test-vectors/cache-key.json', import.meta.url);
writeFileSync(target, `${JSON.stringify(output, null, 2)}\n`);
console.log(`Wrote cache vectors to ${target.pathname}`);
