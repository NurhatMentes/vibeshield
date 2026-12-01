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

import { formatIpv6, parseCanonicalIpv4, parseIpv6 } from './ip-classifier.js';

export type OriginRejection =
  | 'whitespace'
  | 'null'
  | 'scheme'
  | 'path'
  | 'host'
  | 'underscore'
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

/*
 * Subdomain wildcards must not cover a name space in which anyone can register a host.
 * Tam Public Suffix List gömülmez (sıfır bağımlılık); aşağıdaki üç kural seçilmiş bir sezgidir:
 * yaygın olanları yakalar, listede olmayan bir son eki kanıtlamaz. İki dildeki listelerin aynı
 * olduğu `test-vectors/cors.json` ile sınanır.
 */

/** Registry suffixes: a wildcard directly under one of these is an error (`*.co.uk`), a deeper one is fine. */
export const REGISTRY_SUFFIXES: ReadonlyArray<string> = [
  'me.uk', 'ltd.uk', 'plc.uk', 'sch.uk', 'nhs.uk', 'police.uk',
  'gen.tr', 'web.tr', 'k12.tr', 'bel.tr', 'pol.tr', 'av.tr', 'dr.tr', 'bbs.tr', 'name.tr', 'tel.tr', 'info.tr', 'biz.tr', 'tv.tr',
  'firm.in', 'gen.in', 'ind.in', 'nic.in', 'res.in',
  'id.au', 'asn.au', 'geek.nz', 'school.nz', 'maori.nz',
  'gr.jp', 'ad.jp', 'ed.jp', 'lg.jp', 're.kr', 'pe.kr',
  'eu.org', 'uk.com', 'us.com', 'eu.com', 'de.com', 'gb.com', 'br.com', 'cn.com', 'jpn.com', 'ru.com', 'sa.com', 'za.com',
  'gb.net', 'uk.net', 'se.net', 'in.net', 'us.org',
  'com.de', 'co.com',
];

/**
 * Second-level labels that registries use under two-letter country codes
 * (`co.uk`, `com.tr`, `net.au`, `or.jp`, `gov.in`, ...): `<label>.<cc>` is always a public suffix.
 */
export const GENERIC_SECOND_LEVEL_LABELS: ReadonlyArray<string> = ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'mil'];

/** Hosting platforms that hand out names at this suffix AND below it (`*.a.run.app`, `*.s3.amazonaws.com`). */
export const HOSTING_SUFFIXES: ReadonlyArray<string> = [
  'github.io', 'github.dev', 'githubusercontent.com', 'githubpreview.dev', 'gitlab.io', 'gitpod.io', 'codesandbox.io', 'csb.app',
  'stackblitz.io', 'webcontainer.io', 'glitch.me', 'repl.co', 'replit.app', 'replit.dev', 'lovable.app', 'bolt.host',
  'vercel.app', 'vercel.dev', 'now.sh', 'netlify.app', 'netlify.com', 'pages.dev', 'workers.dev', 'r2.dev', 'trycloudflare.com',
  'herokuapp.com', 'herokudns.com', 'onrender.com', 'fly.dev', 'railway.app', 'deno.dev', 'surge.sh', 'ondigitalocean.app',
  'web.app', 'firebaseapp.com', 'firebaseio.com', 'appspot.com', 'run.app', 'cloudfunctions.net', 'googleusercontent.com',
  'azurewebsites.net', 'azurestaticapps.net', 'azureedge.net', 'azurefd.net', 'cloudapp.net', 'cloudapp.azure.com', 'windows.net',
  'cloudfront.net', 'amazonaws.com', 'elasticbeanstalk.com', 'amplifyapp.com', 'awsapprunner.com', 'on.aws',
  'ngrok.io', 'ngrok.app', 'ngrok.dev', 'ngrok-free.app', 'ngrok-free.dev', 'loca.lt', 'serveo.net',
  'supabase.co', 'myshopify.com', 'hf.space', 'streamlit.app', 'webflow.io', 'wixsite.com', 'wordpress.com', 'blogspot.com',
  'duckdns.org', 'dyndns.org', 'no-ip.org', 'nip.io', 'sslip.io',
];

/** Host names (and every subdomain of them) that always mean "this machine / this network". */
const LOCAL_HOST_NAMES: ReadonlyArray<string> = [
  'localhost', 'local', 'localdomain', 'internal', 'intranet', 'private', 'corp', 'home', 'lan', 'home.arpa',
  'test', 'invalid', 'example',
  // Herkese açık DNS'te 127.0.0.1'e çözülen yaygın adlar.
  'localtest.me', 'lvh.me', 'vcap.me', 'lacolhost.com', 'localho.st', 'nip.io', 'sslip.io', 'xip.io',
];

const REGISTRY_SUFFIX_SET: ReadonlySet<string> = new Set(REGISTRY_SUFFIXES);
const GENERIC_SECOND_LEVEL_SET: ReadonlySet<string> = new Set(GENERIC_SECOND_LEVEL_LABELS);
const HOST_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HOST_LABEL_WITH_UNDERSCORE = /^[a-z0-9_-]{1,63}$/;
const COUNTRY_CODE = /^[a-z]{2}$/;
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

/** Whether a wildcard directly under `labels` would cover names that strangers can register. */
function isPublicSuffix(host: string, labels: ReadonlyArray<string>): boolean {
  if (labels.length < 2) return true; // bir TLD
  if (labels.length === 2 && GENERIC_SECOND_LEVEL_SET.has(labels[0]) && COUNTRY_CODE.test(labels[1])) return true;
  if (labels[0] === 'blogspot' && labels.length <= 3) return true; // blogspot.com, blogspot.co.uk, blogspot.de
  return REGISTRY_SUFFIX_SET.has(host) || HOSTING_SUFFIXES.some((suffix) => hasSuffix(host, suffix));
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
  if (!labels.every((label) => HOST_LABEL.test(label))) {
    const onlyUnderscores = host.includes('_') && labels.every((label) => HOST_LABEL_WITH_UNDERSCORE.test(label));
    return fail(onlyUnderscores ? 'underscore' : 'host');
  }

  if (wildcard && isPublicSuffix(host, labels)) return fail('wildcard-suffix');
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
    (first === 100 && second >= 64 && second <= 127) ||
    (first === 198 && (second === 18 || second === 19)) // 198.18.0.0/15 (benchmarking)
  );
}

function isLocalIpv6(groups: ReadonlyArray<number>): boolean {
  const leadingZeros = groups.slice(0, 5).every((group) => group === 0);
  if (leadingZeros && groups[5] === 0) return true; // ::/96 — ::, ::1 ve IPv4 uyumlu adresler
  if (leadingZeros && groups[5] === 0xffff) {
    return isLocalIpv4([groups[6] >> 8, groups[6] & 0xff, groups[7] >> 8, groups[7] & 0xff]);
  }
  if (groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every((group) => group === 0)) return true; // NAT64
  return (
    (groups[0] & 0xfe00) === 0xfc00 || // fc00::/7 unique local
    (groups[0] & 0xffc0) === 0xfe80 || // fe80::/10 link-local
    (groups[0] & 0xffc0) === 0xfec0 // fec0::/10 site-local (deprecated)
  );
}

/**
 * Loopback / private-network classification by address, not by substring:
 * IP literals in loopback, private, link-local, CGNAT or benchmarking ranges, `localhost`-family
 * and special-use names, well-known loopback DNS names and single-label intranet names.
 */
export function isLocalOrigin(origin: ParsedOrigin): boolean {
  if (origin.hostKind === 'ipv4') return isLocalIpv4(origin.address as number[]);
  if (origin.hostKind === 'ipv6') return isLocalIpv6(origin.address as number[]);
  if (!origin.host.includes('.')) return true;
  return LOCAL_HOST_NAMES.some((name) => hasSuffix(origin.host, name));
}
