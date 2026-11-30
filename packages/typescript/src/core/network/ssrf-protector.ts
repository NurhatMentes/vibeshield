/**
 * Static SSRF URL validation.
 *
 * The URL is parsed by the code in this file, not by the runtime's URL class, so that TypeScript and
 * Python return the same verdict for the same string (pinned by `test-vectors/ssrf.json`). The host is
 * normalised the way a WHATWG URL parser would see it (percent-decoding, Unicode compatibility mapping,
 * ideographic dots, trailing dot, numeric IPv4 spellings) and anything ambiguous is rejected.
 *
 * This check is static: it never resolves a name. `resolveAndValidateUrl` in `ssrf-security.ts` adds DNS.
 */
import type { SsrfOptions, UrlValidationResult } from '../../types/index.js';
import {
  ADDRESS_CATEGORY_REASONS,
  PRIVATE_NETWORK_CATEGORIES,
  classifyIpv4,
  classifyIpv6,
  endsInIpv4Number,
  formatIpv4,
  formatIpv6,
  parseIpv4Value,
  parseIpv6,
} from './ip-classifier.js';
import type { AddressCategory } from './ip-classifier.js';

export { parseIpv4, normalizeIpv6 } from './ip-classifier.js';

/** Reason text for every non-address verdict. Shared with Python through `test-vectors/ssrf.json`. */
export const URL_REASONS = Object.freeze({
  invalid_url: 'Invalid URL',
  control_characters: 'URL contains control characters or whitespace',
  backslash: 'URL contains a backslash',
  forbidden_protocol: 'Forbidden protocol',
  credentials: 'URL contains credentials',
  invalid_host: 'Missing or invalid hostname',
  invalid_port: 'Invalid port',
  international_host: 'Internationalized hostname blocked',
  loopback_hostname: 'Loopback hostname blocked',
  metadata_hostname: 'Cloud metadata hostname blocked',
  internal_hostname: 'Cluster-internal hostname blocked',
  dns_failure: 'DNS resolution failed',
  resolved_address: 'Hostname resolves to a blocked IP address',
});

export type UrlReasonCode = keyof typeof URL_REASONS;

export interface NormalizedSsrfOptions {
  allowHosts: ReadonlySet<string>;
  allowPrivateNetworks: boolean;
  allowInternationalHosts: boolean;
  lookup?: SsrfOptions['lookup'];
}

/** Everything the DNS-aware check and `vibeFetch` need to know about a statically validated URL. */
export interface UrlAnalysis extends UrlValidationResult {
  /** Canonical URL: lowercase scheme, ASCII host, default port removed. Only set when `safe`. */
  url?: string;
  /** Canonical ASCII host without IPv6 brackets. */
  hostname?: string;
  hostKind?: 'ipv4' | 'ipv6' | 'domain';
  /** True when the host is listed in `allowHosts`; such a host is not resolved or range-checked. */
  allowListed?: boolean;
}

const SCHEME = /^([a-zA-Z][a-zA-Z0-9+.-]*):/;
// U+0000-U+0020 ve U+007F: WHATWG ayrıştırıcısı bunların bir kısmını sessizce siler, biz reddederiz.
const CONTROL_OR_SPACE = /[\u0000- \u007f]/;
const AUTHORITY_END = /[/?#]/;
const PORT_DIGITS = /^[0-9]*$/;
const PERCENT_ESCAPE = /%/g;
const VALID_PERCENT_ESCAPE = /%[0-9a-fA-F]{2}/g;
// U+3002, U+FF0E, U+FF61: dot variants that a WHATWG parser treats as a label separator.
const IDEOGRAPHIC_DOTS = new RegExp(`[${String.fromCharCode(0x3002, 0xff0e, 0xff61)}]`, 'g');
const ASCII_LABEL = /^[a-z0-9_-]+$/;
const ASCII_ONLY = /^[\u0000-\u007f]*$/;
const UNICODE_HOST_CHAR = /^[\p{L}\p{Mn}\p{Mc}\p{Nd}]$/u;
const MAX_HOST_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;
const MAX_RAW_HOST_CODE_POINTS = 2048;
const ACE_PREFIX = 'xn--';
// U+1E9E: UTS #46 maps the capital sharp s to "ss" (plain lowercasing would give U+00DF instead).
const CAPITAL_SHARP_S = 0x1e9e;

// Default_Ignorable_Code_Point aralıkları. UTS #46 bunların çoğunu siler (araya U+00AD konmuş "localhost" yine
// "localhost" olur), bu yüzden host içinde görülürlerse URL reddedilir.
const DEFAULT_IGNORABLE: ReadonlyArray<readonly [number, number]> = [
  [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160], [0x17b4, 0x17b5], [0x180b, 0x180f],
  [0x200b, 0x200f], [0x202a, 0x202e], [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a], [0xe0000, 0xe0fff],
];

// IDNA contextual rules (RFC 5892, appendix A). These characters are valid only next to specific neighbours.
const MIDDLE_DOT = 0x00b7; // between two "l": Catalan "paral·lel"
const ZERO_WIDTH_NON_JOINER = 0x200c;
const ZERO_WIDTH_JOINER = 0x200d;
// Canonical_Combining_Class=Virama. Listed explicitly: the JavaScript runtime has no API for it.
const VIRAMAS: ReadonlySet<number> = new Set([
  0x094d, 0x09cd, 0x0a4d, 0x0acd, 0x0b4d, 0x0bcd, 0x0c4d, 0x0ccd, 0x0d3b, 0x0d3c, 0x0d4d, 0x0dca, 0x0e3a, 0x0eba,
  0x0f84, 0x1039, 0x103a, 0x1714, 0x1715, 0x1734, 0x17d2, 0x1a60, 0x1b44, 0x1baa, 0x1bab, 0x1bf2, 0x1bf3, 0x2d7f,
  0xa806, 0xa82c, 0xa8c4, 0xa953, 0xa9c0, 0xaaf6, 0xabed, 0x10a3f, 0x11046, 0x11070, 0x1107f, 0x110b9, 0x11133,
  0x11134, 0x111c0, 0x11235, 0x112ea, 0x1134d, 0x11442, 0x114c2, 0x115bf, 0x1163f, 0x116b6, 0x1172b, 0x11839, 0x1193d,
  0x1193e, 0x119e0, 0x11a34, 0x11a47, 0x11a99, 0x11c3f, 0x11d44, 0x11d45, 0x11d97, 0x11f41, 0x11f42,
]);
// Arabic-script letters (the joining context ZWNJ is used in, e.g. Persian). Deliberately a plain range list.
const ARABIC_LETTERS: ReadonlyArray<readonly [number, number]> = [
  [0x0620, 0x064a], [0x066e, 0x06d3], [0x06fa, 0x06ff], [0x0750, 0x077f], [0x08a0, 0x08c9],
];

const LOOPBACK_HOSTNAMES: ReadonlySet<string> = new Set([
  'localhost', 'localhost.localdomain', 'localhost6', 'localhost6.localdomain6', 'ip6-localhost', 'ip6-loopback',
]);
const METADATA_HOSTNAMES: ReadonlySet<string> = new Set([
  'metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal',
]);
const INTERNAL_HOSTNAMES: ReadonlySet<string> = new Set(['kubernetes', 'kubernetes.default', 'kubernetes.default.svc']);
const INTERNAL_HOSTNAME_PREFIX = 'kubernetes.default.svc.';
const SSRF_OPTION_KEYS: ReadonlySet<string> = new Set(['allowHosts', 'allowPrivateNetworks', 'allowInternationalHosts', 'lookup']);

/** Builds a blocked verdict. The reason is a fixed text; the submitted URL is never echoed. */
export function blockedVerdict(code: UrlReasonCode | AddressCategory): UrlAnalysis {
  const reason = code in URL_REASONS ? URL_REASONS[code as UrlReasonCode] : ADDRESS_CATEGORY_REASONS[code as AddressCategory];
  return { safe: false, reason, code };
}

// --- Punycode (RFC 3492) --------------------------------------------------------------------------
// Python tarafıyla birebir aynı sonucu vermesi için elle yazıldı; çalışma zamanının kendi kodlayıcısı kullanılmaz.
const PUNY_BASE = 36;
const PUNY_TMIN = 1;
const PUNY_TMAX = 26;
const PUNY_SKEW = 38;
const PUNY_DAMP = 700;
const PUNY_INITIAL_BIAS = 72;
const PUNY_INITIAL_N = 128;
const PUNY_LIMIT = 0x7fffffff;

function punycodeAdapt(delta: number, numPoints: number, first: boolean): number {
  let d = first ? Math.floor(delta / PUNY_DAMP) : Math.floor(delta / 2);
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > Math.floor(((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) / 2)) {
    d = Math.floor(d / (PUNY_BASE - PUNY_TMIN));
    k += PUNY_BASE;
  }
  return k + Math.floor(((PUNY_BASE - PUNY_TMIN + 1) * d) / (d + PUNY_SKEW));
}

const punycodeThreshold = (k: number, bias: number): number => (k <= bias ? PUNY_TMIN : k >= bias + PUNY_TMAX ? PUNY_TMAX : k - bias);
const punycodeDigit = (value: number): string => String.fromCharCode(value < 26 ? 97 + value : 22 + value);

function punycodeEncode(codePoints: readonly number[]): string | null {
  const basic = codePoints.filter(point => point < 128);
  let output = String.fromCharCode(...basic);
  let handled = basic.length;
  if (handled > 0) output += '-';
  let n = PUNY_INITIAL_N;
  let delta = 0;
  let bias = PUNY_INITIAL_BIAS;
  while (handled < codePoints.length) {
    let next = PUNY_LIMIT;
    for (const point of codePoints) {
      if (point >= n && point < next) next = point;
    }
    delta += (next - n) * (handled + 1);
    if (delta > PUNY_LIMIT) return null;
    n = next;
    for (const point of codePoints) {
      if (point < n) delta++;
      if (point === n) {
        let q = delta;
        for (let k = PUNY_BASE; ; k += PUNY_BASE) {
          const t = punycodeThreshold(k, bias);
          if (q < t) break;
          output += punycodeDigit(t + ((q - t) % (PUNY_BASE - t)));
          q = Math.floor((q - t) / (PUNY_BASE - t));
        }
        output += punycodeDigit(q);
        bias = punycodeAdapt(delta, handled + 1, handled === basic.length);
        delta = 0;
        handled++;
      }
    }
    delta++;
    n++;
  }
  return output;
}

function punycodeDecode(input: string): number[] | null {
  const delimiter = input.lastIndexOf('-');
  const output: number[] = [];
  for (let i = 0; i < delimiter; i++) output.push(input.charCodeAt(i));
  let n = PUNY_INITIAL_N;
  let i = 0;
  let bias = PUNY_INITIAL_BIAS;
  let index = delimiter < 0 ? 0 : delimiter + 1;
  while (index < input.length) {
    const oldI = i;
    let weight = 1;
    for (let k = PUNY_BASE; ; k += PUNY_BASE) {
      if (index >= input.length) return null;
      const code = input.charCodeAt(index++);
      const digit = code >= 97 && code <= 122 ? code - 97 : code >= 48 && code <= 57 ? code - 22 : -1;
      if (digit < 0) return null;
      i += digit * weight;
      if (i > PUNY_LIMIT) return null;
      const t = punycodeThreshold(k, bias);
      if (digit < t) break;
      weight *= PUNY_BASE - t;
      if (weight > PUNY_LIMIT) return null;
    }
    bias = punycodeAdapt(i - oldI, output.length + 1, oldI === 0);
    n += Math.floor(i / (output.length + 1));
    if (n > 0x10ffff) return null;
    i %= output.length + 1;
    output.splice(i, 0, n);
    i++;
  }
  return output;
}

// --- Host normalisation ---------------------------------------------------------------------------

function isDefaultIgnorable(point: number): boolean {
  return DEFAULT_IGNORABLE.some(([start, end]) => point >= start && point <= end);
}

/** Compatibility mapping close to UTS #46: NFKC, per-character lowercase, NFKC again. */
function mapUnicode(text: string): string {
  let lowered = '';
  for (const char of text.normalize('NFKC')) lowered += char.codePointAt(0) === CAPITAL_SHARP_S ? 'ss' : char.toLowerCase();
  return lowered.normalize('NFKC');
}

const isArabicLetter = (point: number | undefined): boolean =>
  point !== undefined && ARABIC_LETTERS.some(([start, end]) => point >= start && point <= end);

/**
 * True when a contextual character sits in a position IDNA permits: the middle dot between two "l",
 * a zero-width joiner or non-joiner after a virama, or a non-joiner between two Arabic-script letters.
 */
function isAllowedInContext(point: number, previous: number | undefined, next: number | undefined): boolean {
  if (point === MIDDLE_DOT) return previous === 0x6c && next === 0x6c;
  if (point === ZERO_WIDTH_JOINER) return previous !== undefined && VIRAMAS.has(previous);
  if (point === ZERO_WIDTH_NON_JOINER) {
    return (previous !== undefined && VIRAMAS.has(previous)) || (isArabicLetter(previous) && isArabicLetter(next));
  }
  return false;
}

function isAllowedUnicodeLabel(label: string): boolean {
  const points = Array.from(label, char => char.codePointAt(0) as number);
  for (let index = 0; index < points.length; index++) {
    const point = points[index];
    if (point < 128) {
      if (!ASCII_LABEL.test(String.fromCharCode(point))) return false;
    } else if (point === MIDDLE_DOT || point === ZERO_WIDTH_NON_JOINER || point === ZERO_WIDTH_JOINER) {
      if (!isAllowedInContext(point, points[index - 1], points[index + 1])) return false;
    } else if (!UNICODE_HOST_CHAR.test(String.fromCodePoint(point)) || isDefaultIgnorable(point)) {
      return false;
    }
  }
  return true;
}

/** Converts one mapped label to its ASCII form. Returns null for a label that must be rejected. */
function labelToAscii(label: string): { ascii: string; international: boolean } | null {
  if (label === '') return null;
  if (ASCII_ONLY.test(label)) {
    if (!ASCII_LABEL.test(label) || label.length > MAX_LABEL_LENGTH) return null;
    if (!label.startsWith(ACE_PREFIX)) return { ascii: label, international: false };
    // "xn--" etiketi: çözülür, Unicode yazımıyla aynı kurallardan geçer ve geri kodlandığında aynı kalmalıdır.
    const decoded = punycodeDecode(label.slice(ACE_PREFIX.length));
    if (decoded === null || decoded.every(point => point < 128)) return null;
    if (decoded.some(point => point >= 0xd800 && point <= 0xdfff)) return null;
    const unicode = String.fromCodePoint(...decoded);
    if (!isAllowedUnicodeLabel(unicode) || mapUnicode(unicode) !== unicode) return null;
    if (punycodeEncode(decoded) !== label.slice(ACE_PREFIX.length)) return null;
    return { ascii: label, international: true };
  }
  if (!isAllowedUnicodeLabel(label)) return null;
  const encoded = punycodeEncode(Array.from(label, char => char.codePointAt(0) as number));
  if (encoded === null) return null;
  const ascii = ACE_PREFIX + encoded;
  return ascii.length > MAX_LABEL_LENGTH ? null : { ascii, international: true };
}

export interface CanonicalHost {
  kind: 'ipv4' | 'ipv6' | 'domain';
  /** ASCII host; an IPv6 address is in its shortest form without brackets. */
  hostname: string;
  international: boolean;
  /** Unsigned 32-bit value for `ipv4`. */
  ipv4?: number;
  /** Eight 16-bit groups for `ipv6`. */
  ipv6?: number[];
}

/**
 * Normalises the host part of an authority (no port, no credentials).
 * Returns null when the host is missing, malformed or ambiguous.
 */
export function canonicalizeHost(rawHost: string): CanonicalHost | null {
  if (typeof rawHost !== 'string' || rawHost === '') return null;
  if (rawHost.startsWith('[')) {
    if (!rawHost.endsWith(']')) return null;
    const groups = parseIpv6(rawHost.slice(1, -1));
    return groups === null ? null : { kind: 'ipv6', hostname: formatIpv6(groups), international: false, ipv6: groups };
  }

  // 1) Yüzde kodlamasını çöz (geçersiz kaçış veya geçersiz UTF-8 → ret).
  const escapes = rawHost.match(PERCENT_ESCAPE);
  let decoded = rawHost;
  if (escapes !== null) {
    const valid = rawHost.match(VALID_PERCENT_ESCAPE);
    if (valid === null || valid.length !== escapes.length) return null;
    try {
      decoded = decodeURIComponent(rawHost);
    } catch {
      return null;
    }
  }

  // Geçerli bir ad bu sınıra yaklaşamaz; pahalı Unicode adımlarından önce kes.
  let codePoints = 0;
  for (const _char of decoded) {
    if (++codePoints > MAX_RAW_HOST_CODE_POINTS) return null;
  }

  // 2) Unicode eşlemesi ve nokta çeşitleri.
  let host = mapUnicode(decoded.replace(IDEOGRAPHIC_DOTS, '.')).replace(IDEOGRAPHIC_DOTS, '.');
  // 3) Sondaki tek nokta kök etiketidir; karşılaştırmalardan önce atılır.
  if (host.endsWith('.')) host = host.slice(0, -1);
  if (host === '') return null;

  if (ASCII_ONLY.test(host) && endsInIpv4Number(host)) {
    const value = parseIpv4Value(host);
    return value === null ? null : { kind: 'ipv4', hostname: formatIpv4(value), international: false, ipv4: value };
  }

  const labels: string[] = [];
  let international = false;
  for (const label of host.split('.')) {
    const converted = labelToAscii(label);
    if (converted === null) return null;
    labels.push(converted.ascii);
    international = international || converted.international;
  }
  const hostname = labels.join('.');
  if (hostname.length > MAX_HOST_LENGTH) return null;
  return { kind: 'domain', hostname, international };
}

// --- Options --------------------------------------------------------------------------------------

function isPlainObject(value: unknown): boolean {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Validates SSRF options. Unknown keys and wrong types throw, so a typo cannot silently change the policy.
 */
export function normalizeSsrfOptions(options?: SsrfOptions): NormalizedSsrfOptions {
  if (options === undefined) return { allowHosts: new Set(), allowPrivateNetworks: false, allowInternationalHosts: true };
  if (!isPlainObject(options)) throw new TypeError('[VibeShield] SSRF options must be an object');
  for (const key of Object.keys(options)) {
    if (!SSRF_OPTION_KEYS.has(key)) throw new TypeError(`[VibeShield] Unknown SSRF option: ${key}`);
  }
  const { allowHosts, allowPrivateNetworks, allowInternationalHosts, lookup } = options;
  if (allowPrivateNetworks !== undefined && typeof allowPrivateNetworks !== 'boolean') {
    throw new TypeError('[VibeShield] SSRF option allowPrivateNetworks must be a boolean');
  }
  if (allowInternationalHosts !== undefined && typeof allowInternationalHosts !== 'boolean') {
    throw new TypeError('[VibeShield] SSRF option allowInternationalHosts must be a boolean');
  }
  if (lookup !== undefined && typeof lookup !== 'function') throw new TypeError('[VibeShield] SSRF option lookup must be a function');
  const hosts = new Set<string>();
  if (allowHosts !== undefined) {
    if (!Array.isArray(allowHosts)) throw new TypeError('[VibeShield] SSRF option allowHosts must be an array of hostnames');
    for (const entry of allowHosts) {
      // Köşeli parantezsiz IPv6 yazımı da kabul edilir ("::1").
      const bracketed = typeof entry === 'string' && entry.includes(':') && !entry.startsWith('[') ? `[${entry}]` : entry;
      const canonical = typeof bracketed === 'string' ? canonicalizeHost(bracketed) : null;
      if (canonical === null) throw new TypeError('[VibeShield] SSRF option allowHosts must contain valid hostnames without scheme or port');
      hosts.add(canonical.hostname);
    }
  }
  return {
    allowHosts: hosts,
    allowPrivateNetworks: allowPrivateNetworks ?? false,
    allowInternationalHosts: allowInternationalHosts ?? true,
    lookup,
  };
}

/** True when the policy lets this address category through. */
export function isCategoryAllowed(category: AddressCategory | null, options: NormalizedSsrfOptions): boolean {
  return category === null || (options.allowPrivateNetworks && PRIVATE_NETWORK_CATEGORIES.has(category));
}

function classifyHostname(hostname: string): UrlReasonCode | null {
  if (LOOPBACK_HOSTNAMES.has(hostname) || hostname.endsWith('.localhost')) return 'loopback_hostname';
  if (METADATA_HOSTNAMES.has(hostname)) return 'metadata_hostname';
  if (INTERNAL_HOSTNAMES.has(hostname) || hostname.startsWith(INTERNAL_HOSTNAME_PREFIX)) return 'internal_hostname';
  return null;
}

// --- URL analysis ---------------------------------------------------------------------------------

/**
 * Static analysis of a URL with already normalised options. Used by `validateUrl`, the DNS-aware
 * check and `vibeFetch`, so all three agree on what the host is.
 */
export function analyzeUrl(targetUrl: unknown, options: NormalizedSsrfOptions): UrlAnalysis {
  if (typeof targetUrl !== 'string' || targetUrl === '') return blockedVerdict('invalid_url');
  if (CONTROL_OR_SPACE.test(targetUrl)) return blockedVerdict('control_characters');
  if (targetUrl.includes('\\')) return blockedVerdict('backslash');

  const schemeMatch = SCHEME.exec(targetUrl);
  if (schemeMatch === null) return blockedVerdict('invalid_url');
  const scheme = schemeMatch[1].toLowerCase();
  if (scheme !== 'http' && scheme !== 'https') return blockedVerdict('forbidden_protocol');
  const afterScheme = targetUrl.slice(schemeMatch[0].length);
  // "http:/host", "http:host" ve "http:///host" yazımlarını ayrıştırıcılar farklı yorumlar; yalnızca "//" kabul edilir.
  if (!afterScheme.startsWith('//')) return blockedVerdict('invalid_url');
  const afterSlashes = afterScheme.slice(2);
  const authorityEnd = afterSlashes.search(AUTHORITY_END);
  const authority = authorityEnd === -1 ? afterSlashes : afterSlashes.slice(0, authorityEnd);
  const rest = authorityEnd === -1 ? '' : afterSlashes.slice(authorityEnd);
  if (authority.includes('@')) return blockedVerdict('credentials');

  let rawHost = authority;
  let rawPort = '';
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return blockedVerdict('invalid_host');
    rawHost = authority.slice(0, close + 1);
    const afterHost = authority.slice(close + 1);
    if (afterHost !== '') {
      if (!afterHost.startsWith(':')) return blockedVerdict('invalid_host');
      rawPort = afterHost.slice(1);
    }
  } else {
    const colon = authority.indexOf(':');
    if (colon !== -1) {
      rawHost = authority.slice(0, colon);
      rawPort = authority.slice(colon + 1);
    }
  }
  if (!PORT_DIGITS.test(rawPort)) return blockedVerdict('invalid_port');
  // Baştaki sıfırlar tek geçişte atılır (dilimleyerek döngü kurmak uzun girdide karesel olur).
  let firstDigit = 0;
  while (firstDigit < rawPort.length - 1 && rawPort[firstDigit] === '0') firstDigit++;
  const portDigits = rawPort.slice(firstDigit);
  if (portDigits.length > 5 || Number(portDigits) > 65535) return blockedVerdict('invalid_port');

  const host = canonicalizeHost(rawHost);
  if (host === null) return blockedVerdict('invalid_host');

  const allowListed = options.allowHosts.has(host.hostname);
  if (!allowListed) {
    if (host.international && !options.allowInternationalHosts) return blockedVerdict('international_host');
    if (host.kind === 'domain') {
      const code = classifyHostname(host.hostname);
      // Metadata adları yalnızca allowHosts ile açılır; allowPrivateNetworks onları kapsamaz.
      if (code !== null && !(options.allowPrivateNetworks && code !== 'metadata_hostname')) return blockedVerdict(code);
    } else {
      const category = host.kind === 'ipv4' ? classifyIpv4(host.ipv4 as number) : classifyIpv6(host.ipv6 as number[]);
      if (!isCategoryAllowed(category, options)) return blockedVerdict(category as AddressCategory);
    }
  }

  const defaultPort = scheme === 'http' ? '80' : '443';
  const port = portDigits === '' || portDigits === defaultPort ? '' : `:${portDigits}`;
  const printedHost = host.kind === 'ipv6' ? `[${host.hostname}]` : host.hostname;
  return {
    safe: true,
    url: `${scheme}://${printedHost}${port}${rest}`,
    hostname: host.hostname,
    hostKind: host.kind,
    allowListed,
  };
}

/**
 * Validates a target URL against SSRF threats without touching the network.
 *
 * Only `http:` and `https:` are accepted. URLs with credentials, backslashes, control characters or
 * whitespace are rejected. Loopback, private, link-local, carrier-grade NAT, multicast, reserved and
 * documentation ranges are blocked for IPv4 and IPv6 (including IPv6 forms that embed an IPv4 address),
 * together with `localhost` names and well-known cloud-metadata and cluster-internal hostnames.
 *
 * A hostname that only resolves to an internal address is NOT detected here; use
 * `resolveAndValidateUrl` or `vibeFetch` for that.
 *
 * @param targetUrl - The URL string to validate.
 * @param options - `allowHosts`, `allowPrivateNetworks`, `allowInternationalHosts`.
 * @returns `{ safe: true }` or `{ safe: false, reason, code }`. The reason never contains the submitted URL.
 */
export function validateUrl(targetUrl: string, options?: SsrfOptions): UrlValidationResult {
  const analysis = analyzeUrl(targetUrl, normalizeSsrfOptions(options));
  return analysis.safe ? { safe: true } : { safe: false, reason: analysis.reason, code: analysis.code };
}
