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

const digestCases: { authorization: string | null; cookie: string | null }[] = [
  { authorization: 'Bearer token-a', cookie: null },
  { authorization: 'Bearer token-b', cookie: null },
  { authorization: null, cookie: 'session=alice' },
  { authorization: null, cookie: 'session=bob' },
  { authorization: 'Bearer token-a', cookie: 'session=alice' },
  { authorization: '', cookie: null },
  { authorization: null, cookie: '' },
  { authorization: '', cookie: '' },
  // Ayraç içeren değerler başka bir (authorization, cookie) çiftiyle aynı özeti veremez.
  { authorization: 'a&cookie=b', cookie: null },
  { authorization: 'a', cookie: 'b' },
  { authorization: 'Basic dXNlcjpwYXNz', cookie: 'a=1; b=ü' },
];

const requestKeyCases: { name: string; baseKey: unknown; headers: HeaderMap; varyByCredentials: boolean }[] = [
  { name: 'anonymous request', baseKey: 'GET:example.com:/me', headers: {}, varyByCredentials: false },
  { name: 'Authorization bypasses the cache', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer a' }, varyByCredentials: false },
  { name: 'Cookie bypasses the cache', baseKey: 'GET:example.com:/me', headers: { cookie: 'session=a' }, varyByCredentials: false },
  { name: 'empty Cookie header still bypasses the cache', baseKey: 'GET:example.com:/me', headers: { cookie: '' }, varyByCredentials: false },
  { name: 'other headers do not matter', baseKey: 'GET:example.com:/me', headers: { accept: 'text/html', 'x-api-key': 'k' }, varyByCredentials: false },
  { name: 'varyByCredentials: anonymous', baseKey: 'GET:example.com:/me', headers: {}, varyByCredentials: true },
  { name: 'varyByCredentials: alice', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer alice' }, varyByCredentials: true },
  { name: 'varyByCredentials: bob', baseKey: 'GET:example.com:/me', headers: { authorization: 'Bearer bob' }, varyByCredentials: true },
  { name: 'varyByCredentials: cookie', baseKey: 'GET:example.com:/me', headers: { cookie: 'session=alice' }, varyByCredentials: true },
  { name: 'empty key is not cached', baseKey: '', headers: {}, varyByCredentials: false },
  { name: 'non-string key is not cached', baseKey: 42, headers: {}, varyByCredentials: true },
  { name: 'null key is not cached', baseKey: null, headers: {}, varyByCredentials: false },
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
  { name: 'directive that only contains the word', status: 200, headers: { 'cache-control': 'x-private, not-no-store, max-age=private' }, maxEntryBytes: 1048576 },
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
    'credentialDigests: credentialDigest(authorization, cookie) / credential_digest. ' +
    'requestKeys: requestCacheKey with a base key and request headers (lower-case names); null means the request bypasses the cache. ' +
    'vary: varyHeaderNames(vary) and, when the names are valid, varySignature(names, headers). ' +
    'rejections: cacheRejection(status, headers, maxEntryBytes) / cache_rejection; null means the response may be stored.',
  keys: keyCases.map((item) => ({ ...item, expected: buildCacheKey(item.method, item.host, item.path, item.query) })),
  credentialDigests: digestCases.map((item) => ({ ...item, expected: credentialDigest(item.authorization, item.cookie) })),
  requestKeys: requestKeyCases.map((item) => ({
    ...item,
    expected: requestCacheKey({ baseKey: () => item.baseKey, headers: lookup(item.headers), varyByCredentials: item.varyByCredentials }),
  })),
  vary: varyCases.map((item) => {
    const names = varyHeaderNames(item.vary);
    return { ...item, expectedNames: names, expectedSignature: names === null ? null : varySignature(names, lookup(item.headers)) };
  }),
  rejections: rejectionCases.map((item) => ({ ...item, expected: cacheRejection(item.status, lookup(item.headers), item.maxEntryBytes) })),
};

const target = new URL('../../../test-vectors/cache-key.json', import.meta.url);
writeFileSync(target, `${JSON.stringify(output, null, 2)}\n`);
console.log(`Wrote cache vectors to ${target.pathname}`);
