/**
 * VibeShield CORS origin parsing.
 *
 * Origin metinleri düzenli ifadeyle "benzetilmez", ayrıştırılır: şema, host ve port ayrı ayrı
 * doğrulanır. Aynı ayrıştırıcı hem yapılandırmadaki girdileri hem de istekle gelen `Origin`
 * başlığını işler; karşılaştırma her zaman kanonik biçim üzerinden yapılır (ham metinde
 * alt dizgi / son ek araması yapılmaz).
 *
 * @module cors-origin
 */

import { formatIpv6, parseCanonicalIpv4, parseIpv6 } from './ip-literal.js';

export type OriginRejection =
  | 'whitespace'
  | 'null'
  | 'scheme'
  | 'path'
  | 'host'
  | 'port'
  | 'ip-form'
  | 'wildcard-position'
  | 'wildcard-suffix';

export interface ParsedOrigin {
  scheme: 'http' | 'https';
  /** Lower-case host; for a subdomain wildcard this is the part after `*.`. IPv6 without brackets. */
  host: string;
  /** `null` when the port is the scheme default. */
  port: number | null;
  hostKind: 'name' | 'ipv4' | 'ipv6';
  /** Address bytes/groups for IP literals. */
  address: number[] | null;
  wildcard: boolean;
}

export type OriginParseResult = { ok: true; origin: ParsedOrigin } | { ok: false; reason: OriginRejection };

/**
 * Multi-label public suffixes under which anyone can register a name. A subdomain wildcard
 * whose base is one of these (or any single label, i.e. a TLD) would match attacker domains.
 * Tam Public Suffix List gömülmez (sıfır bağımlılık); yaygın olanlar yeterli bir güvenlik ağıdır.
 */
export const PUBLIC_SUFFIXES: ReadonlyArray<string> = [
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk', 'net.uk', 'sch.uk',
  'com.tr', 'org.tr', 'net.tr', 'gov.tr', 'edu.tr', 'gen.tr', 'web.tr',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.nz', 'org.nz', 'net.nz',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr',
  'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in',
  'com.br', 'net.br', 'org.br',
  'com.cn', 'net.cn', 'org.cn',
  'com.mx', 'com.ar', 'com.co', 'com.sg', 'com.hk', 'com.tw', 'com.my', 'com.ph', 'com.vn',
  'co.za', 'org.za', 'co.il', 'co.id', 'co.ke',
  'com.ua', 'com.pl', 'com.ru', 'com.eg', 'com.sa', 'com.ng', 'com.pk',
  'github.io', 'gitlab.io', 'vercel.app', 'netlify.app', 'herokuapp.com', 'pages.dev', 'workers.dev',
  'web.app', 'firebaseapp.com', 'appspot.com', 'azurewebsites.net', 'azurestaticapps.net',
  'cloudfront.net', 'amazonaws.com', 'elasticbeanstalk.com', 'cloudapp.net', 'windows.net',
  'onrender.com', 'fly.dev', 'glitch.me', 'repl.co', 'replit.app', 'replit.dev', 'surge.sh', 'now.sh',
  'blogspot.com', 'wordpress.com', 'ngrok.io', 'ngrok.app', 'ngrok-free.app', 'trycloudflare.com',
  'railway.app', 'deno.dev', 'supabase.co', 'myshopify.com', 'r2.dev',
];

/** Shared hosting namespaces where every deeper level is also handed out to customers. */
const SHARED_NAMESPACES: ReadonlyArray<string> = [
  'amazonaws.com', 'elasticbeanstalk.com', 'cloudapp.net', 'windows.net',
];

/** Host names (and every subdomain of them) that always mean "this machine / this network". */
const LOCAL_HOST_NAMES: ReadonlyArray<string> = [
  'localhost', 'local', 'localdomain', 'internal', 'lan', 'home.arpa', 'test',
  // Herkese açık DNS'te 127.0.0.1'e çözülen yaygın adlar.
  'localtest.me', 'lvh.me', 'vcap.me', 'lacolhost.com', 'localho.st', 'nip.io', 'sslip.io', 'xip.io',
];

const PUBLIC_SUFFIX_SET: ReadonlySet<string> = new Set(PUBLIC_SUFFIXES);
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PORT = /^[1-9][0-9]{0,4}$/;
const NUMERIC_LABEL = /^(?:[0-9]+|0x[0-9a-f]*)$/;
const FORBIDDEN_AFTER_SCHEME = ['/', '?', '#', '@', '\\'];
const DEFAULT_PORTS = { http: 80, https: 443 } as const;

function asciiLowerCase(text: string): string {
  // `toLowerCase` ASCII dışı harfleri de dönüştürür (ör. "İ"); Python ile aynı sonucu vermek için
  // yalnızca A-Z çevrilir. ASCII dışı karakterler zaten daha önce reddedilmiştir.
  return text.replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

function hasSuffix(host: string, suffix: string): boolean {
  return host === suffix || host.endsWith(`.${suffix}`);
}

function fail(reason: OriginRejection): OriginParseResult {
  return { ok: false, reason };
}

/** Parses `scheme://host[:port]`, `scheme://*.host[:port]` or the bare `*.host[:port]` form (https). */
export function parseOrigin(text: string): OriginParseResult {
  if (text.length === 0 || text.length > 2048) return fail('host');
  for (let index = 0; index < text.length; index++) {
    const code = text.charCodeAt(index);
    if (code <= 0x20 || code === 0x7f) return fail('whitespace');
    if (code > 0x7e) return fail('host');
  }

  const lower = asciiLowerCase(text);
  if (lower === 'null') return fail('null');

  let scheme: 'http' | 'https';
  let rest: string;
  if (lower.startsWith('https://')) {
    scheme = 'https';
    rest = lower.slice(8);
  } else if (lower.startsWith('http://')) {
    scheme = 'http';
    rest = lower.slice(7);
  } else if (lower.startsWith('*.')) {
    scheme = 'https';
    rest = lower;
  } else {
    return fail('scheme');
  }
  if (FORBIDDEN_AFTER_SCHEME.some((character) => rest.includes(character))) return fail('path');

  let host: string;
  let portText: string | null = null;
  let bracketed = false;
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    if (close === -1) return fail('host');
    bracketed = true;
    host = rest.slice(1, close);
    const after = rest.slice(close + 1);
    if (after !== '') {
      if (!after.startsWith(':')) return fail('host');
      portText = after.slice(1);
    }
  } else {
    const colon = rest.indexOf(':');
    if (colon === -1) {
      host = rest;
    } else {
      host = rest.slice(0, colon);
      portText = rest.slice(colon + 1);
    }
  }

  let port: number | null = null;
  if (portText !== null) {
    if (!PORT.test(portText)) return fail(portText.includes(':') ? 'host' : 'port');
    const value = Number(portText);
    if (value > 65535) return fail('port');
    port = value === DEFAULT_PORTS[scheme] ? null : value;
  }

  if (bracketed) {
    const groups = parseIpv6(host);
    if (groups === null) return fail('host');
    return { ok: true, origin: { scheme, host: formatIpv6(groups), port, hostKind: 'ipv6', address: groups, wildcard: false } };
  }

  let wildcard = false;
  if (host.startsWith('*.')) {
    wildcard = true;
    host = host.slice(2);
  }
  if (host.includes('*')) return fail('wildcard-position');
  if (host === '' || host.length > 253) return fail('host');

  const labels = host.split('.');
  if (NUMERIC_LABEL.test(labels[labels.length - 1])) {
    // Tarayıcılar sayıyla biten host'u IPv4 olarak çözer ve Origin başlığına kanonik biçimi yazar;
    // `127.1` ya da `2130706433` hiçbir gerçek istekle eşleşmez ama niyeti gizler.
    const octets = parseCanonicalIpv4(host);
    if (octets === null || wildcard) return fail('ip-form');
    return { ok: true, origin: { scheme, host, port, hostKind: 'ipv4', address: octets, wildcard: false } };
  }
  if (!labels.every((label) => HOST_LABEL.test(label))) return fail('host');

  if (wildcard && (labels.length < 2 || PUBLIC_SUFFIX_SET.has(host) || SHARED_NAMESPACES.some((name) => hasSuffix(host, name)))) {
    return fail('wildcard-suffix');
  }
  return { ok: true, origin: { scheme, host, port, hostKind: 'name', address: null, wildcard } };
}

/** `scheme://host[:port]` exactly as a browser serialises it. */
export function serializeOrigin(origin: ParsedOrigin): string {
  const host = origin.hostKind === 'ipv6' ? `[${origin.host}]` : origin.host;
  return `${origin.scheme}://${host}${origin.port === null ? '' : `:${origin.port}`}`;
}

function isLocalIpv4(octets: ReadonlyArray<number>): boolean {
  const [first, second] = octets;
  return (
    first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168) ||
    (first === 100 && second >= 64 && second <= 127)
  );
}

function isLocalIpv6(groups: ReadonlyArray<number>): boolean {
  const leadingZeros = groups.slice(0, 5).every((group) => group === 0);
  if (leadingZeros && groups[5] === 0 && groups[6] === 0 && groups[7] <= 1) return true; // :: ve ::1
  if (leadingZeros && groups[5] === 0xffff) {
    return isLocalIpv4([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff]);
  }
  return (groups[0] & 0xfe00) === 0xfc00 || (groups[0] & 0xffc0) === 0xfe80;
}

/**
 * Loopback / private-network classification by address, not by substring:
 * IP literals in loopback, private, link-local or CGNAT ranges, `localhost`-family names,
 * well-known loopback DNS names and single-label intranet names.
 */
export function isLocalOrigin(origin: ParsedOrigin): boolean {
  if (origin.hostKind === 'ipv4') return isLocalIpv4(origin.address as number[]);
  if (origin.hostKind === 'ipv6') return isLocalIpv6(origin.address as number[]);
  if (!origin.host.includes('.')) return true;
  return LOCAL_HOST_NAMES.some((name) => hasSuffix(origin.host, name));
}
