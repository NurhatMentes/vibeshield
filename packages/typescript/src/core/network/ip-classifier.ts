/**
 * IP address parsing and classification: the one place that decides "is this text an IP, and which range is it".
 * Used by the SSRF protector, the CORS origin parser and the stack-trace sanitizer.
 *
 * Every range is listed here explicitly. Nothing is delegated to a runtime helper, so the verdict
 * for an address is the same in TypeScript and Python and does not change with the runtime version.
 * The Python counterpart is `core/network/ip_classifier.py`; keep both tables identical.
 */

export type AddressCategory =
  | 'unspecified'
  | 'loopback'
  | 'private'
  | 'cgnat'
  | 'link_local'
  | 'metadata'
  | 'unique_local'
  | 'site_local'
  | 'multicast'
  | 'documentation'
  | 'benchmarking'
  | 'discard'
  | 'reserved';

/** Reason text for every category. The wording is shared with Python through `test-vectors/ssrf.json`. */
export const ADDRESS_CATEGORY_REASONS: Readonly<Record<AddressCategory, string>> = Object.freeze({
  unspecified: 'Unspecified or this-network IP address blocked',
  loopback: 'Loopback IP address blocked',
  private: 'Private IP address blocked',
  cgnat: 'Carrier-grade NAT IP address blocked',
  link_local: 'Link-local IP address blocked',
  metadata: 'Cloud metadata IP address blocked',
  unique_local: 'Unique local IP address blocked',
  site_local: 'Site-local IP address blocked',
  multicast: 'Multicast IP address blocked',
  documentation: 'Documentation IP address blocked',
  benchmarking: 'Benchmarking IP address blocked',
  discard: 'Discard-only IP address blocked',
  reserved: 'Reserved IP address blocked',
});

/** Categories that `allowPrivateNetworks` opens up. Metadata endpoints are deliberately not in this set. */
export const PRIVATE_NETWORK_CATEGORIES: ReadonlySet<AddressCategory> = new Set<AddressCategory>([
  'loopback',
  'private',
  'cgnat',
  'link_local',
  'unique_local',
  'site_local',
]);

const DECIMAL_NUMBER = /^[0-9]+$/;
const OCTAL_DIGITS = /^[0-7]*$/;
const HEX_DIGITS = /^[0-9a-f]*$/;
const HEX_GROUP = /^[0-9a-f]{1,4}$/;
const STRICT_DECIMAL_OCTET = /^(?:0|[1-9][0-9]{0,2})$/;
const MAX_IPV4 = 0xffffffff;

/**
 * Parses one IPv4 component the way the WHATWG URL standard does: `0x` prefix is hexadecimal,
 * a leading `0` is octal, anything else decimal. Returns null for an invalid component.
 */
function parseIpv4Number(part: string): number | null {
  if (part === '') return null;
  let digits = part;
  let radix = 10;
  if (digits.startsWith('0x')) {
    digits = digits.slice(2);
    radix = 16;
  } else if (digits.length > 1 && digits.startsWith('0')) {
    digits = digits.slice(1);
    radix = 8;
  }
  if (digits === '') return 0;
  const valid = radix === 16 ? HEX_DIGITS.test(digits) : radix === 8 ? OCTAL_DIGITS.test(digits) : DECIMAL_NUMBER.test(digits);
  if (!valid) return null;
  // Değer 2^32'yi aşarsa zaten geçersiz; uzun rakam dizilerinde hassasiyet kaybını önlemek için erken kes.
  if (digits.replace(/^0+/, '').length > 12) return Number.POSITIVE_INFINITY;
  return parseInt(digits, radix);
}

/** True when the last label of a host makes the WHATWG parser treat the whole host as an IPv4 address. */
export function endsInIpv4Number(host: string): boolean {
  const last = host.slice(host.lastIndexOf('.') + 1);
  if (last === '') return false;
  if (DECIMAL_NUMBER.test(last)) return true;
  return parseIpv4Number(last) !== null;
}

/**
 * Parses an IPv4 address in any form a WHATWG URL parser accepts: dotted decimal, octal (`0177.0.0.1`),
 * hexadecimal (`0x7f.0.0.1`), fewer than four parts (`127.1`, `2130706433`) and one trailing dot.
 *
 * @returns The address as an unsigned 32-bit number, or null when the text is not a valid IPv4 address.
 */
export function parseIpv4Value(text: string): number | null {
  if (typeof text !== 'string' || text === '' || text.length > 64) return null;
  let host = text.toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  const parts = host.split('.');
  if (parts.length > 4) return null;
  const numbers: number[] = [];
  for (const part of parts) {
    const value = parseIpv4Number(part);
    if (value === null) return null;
    numbers.push(value);
  }
  const last = numbers[numbers.length - 1];
  for (let i = 0; i < numbers.length - 1; i++) {
    if (numbers[i] > 255) return null;
  }
  if (last >= Math.pow(256, 5 - numbers.length)) return null;
  let value = last;
  for (let i = 0; i < numbers.length - 1; i++) {
    value += numbers[i] * Math.pow(256, 3 - i);
  }
  return value > MAX_IPV4 ? null : value;
}

/**
 * Decodes hex, octal and decimal IPv4 spellings (including fewer than four parts).
 *
 * @returns The four octets, or null when the text is not an IPv4 address.
 */
export function parseIpv4(hostname: string): number[] | null {
  const value = parseIpv4Value(hostname);
  return value === null ? null : ipv4Octets(value);
}

function ipv4Octets(value: number): number[] {
  return [Math.floor(value / 16777216) % 256, Math.floor(value / 65536) % 256, Math.floor(value / 256) % 256, value % 256];
}

/** Dotted-decimal text of an unsigned 32-bit IPv4 value. */
export function formatIpv4(value: number): string {
  return ipv4Octets(value).join('.');
}

/**
 * Parses a canonical dotted quad: four decimal octets, no leading zeros, no other spelling.
 * CORS origins and the IPv6 tail use this strict form; `parseIpv4` is the WHATWG-style decoder for URLs.
 */
export function parseCanonicalIpv4(text: string): number[] | null {
  if (typeof text !== 'string' || text.length < 7 || text.length > 15) return null;
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!STRICT_DECIMAL_OCTET.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

/**
 * Parses an IPv6 address (no brackets, no zone id) into its eight 16-bit groups.
 * Accepts `::` compression and a dotted IPv4 tail; rejects everything else.
 */
export function parseIpv6(text: string): number[] | null {
  if (typeof text !== 'string' || text.length < 2 || text.length > 45) return null;
  const input = text.toLowerCase();
  const compression = input.indexOf('::');
  if (compression !== -1 && input.indexOf('::', compression + 1) !== -1) return null;

  const parseSide = (side: string, allowIpv4Tail: boolean): number[] | null => {
    if (side === '') return [];
    const pieces = side.split(':');
    const groups: number[] = [];
    for (let i = 0; i < pieces.length; i++) {
      const piece = pieces[i];
      if (allowIpv4Tail && i === pieces.length - 1 && piece.includes('.')) {
        const octets = parseCanonicalIpv4(piece);
        if (octets === null) return null;
        groups.push(octets[0] * 256 + octets[1], octets[2] * 256 + octets[3]);
      } else {
        if (!HEX_GROUP.test(piece)) return null;
        groups.push(parseInt(piece, 16));
      }
    }
    return groups;
  };

  if (compression === -1) {
    const groups = parseSide(input, true);
    return groups !== null && groups.length === 8 ? groups : null;
  }
  const head = parseSide(input.slice(0, compression), false);
  const tail = parseSide(input.slice(compression + 2), true);
  if (head === null || tail === null) return null;
  const missing = 8 - head.length - tail.length;
  // `::` en az bir sıfır grubunun yerini tutar.
  if (missing < 1) return null;
  return [...head, ...new Array<number>(missing).fill(0), ...tail];
}

/**
 * Expands an IPv6 address to its full form: eight groups of four lowercase hex digits.
 *
 * @returns The expanded address, or null when the text is not a valid IPv6 address.
 */
export function normalizeIpv6(ip: string): string | null {
  if (typeof ip !== 'string') return null;
  const groups = parseIpv6(ip.trim());
  return groups === null ? null : groups.map(group => group.toString(16).padStart(4, '0')).join(':');
}

/** Shortest serialization of an IPv6 address (RFC 5952, the form a WHATWG URL parser prints). */
export function formatIpv6(groups: readonly number[]): string {
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  for (let i = 0; i <= 8; i++) {
    if (i < 8 && groups[i] === 0) {
      if (runStart === -1) runStart = i;
    } else if (runStart !== -1) {
      if (i - runStart > bestLength) {
        bestStart = runStart;
        bestLength = i - runStart;
      }
      runStart = -1;
    }
  }
  if (bestLength < 2) return groups.map(group => group.toString(16)).join(':');
  const head = groups.slice(0, bestStart).map(group => group.toString(16)).join(':');
  const tail = groups.slice(bestStart + bestLength).map(group => group.toString(16)).join(':');
  return `${head}::${tail}`;
}

const METADATA_IPV4: ReadonlySet<number> = new Set([
  0xa9fea9fe, // 169.254.169.254  AWS, GCP, Azure, DigitalOcean, OpenStack
  0xa9feaa02, // 169.254.170.2    AWS ECS task metadata and credentials
  0xa9feaa17, // 169.254.170.23   AWS EKS Pod Identity
  0xa9fe0017, // 169.254.0.23     Tencent Cloud
  0xa83f8110, // 168.63.129.16    Azure WireServer (a public-range address)
  0x646464c8, // 100.100.100.200  Alibaba Cloud
  0xc00000c0, // 192.0.0.192      Oracle Cloud
]);

/** Classifies an IPv4 address. Returns null for an address that is not in any blocked range. */
export function classifyIpv4(value: number): AddressCategory | null {
  if (METADATA_IPV4.has(value)) return 'metadata';
  const a = Math.floor(value / 16777216);
  const b = Math.floor(value / 65536) % 256;
  const c = Math.floor(value / 256) % 256;
  if (a === 0) return 'unspecified'; // 0.0.0.0/8
  if (a === 10) return 'private'; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return 'cgnat'; // 100.64.0.0/10
  if (a === 127) return 'loopback'; // 127.0.0.0/8
  if (a === 169 && b === 254) return 'link_local'; // 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return 'private'; // 172.16.0.0/12
  if (a === 192 && b === 0 && c === 0) return 'reserved'; // 192.0.0.0/24 IETF protocol assignments
  if (a === 192 && b === 0 && c === 2) return 'documentation'; // 192.0.2.0/24 TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return 'reserved'; // 192.88.99.0/24 6to4 relay anycast
  if (a === 192 && b === 168) return 'private'; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return 'benchmarking'; // 198.18.0.0/15
  if (a === 198 && b === 51 && c === 100) return 'documentation'; // 198.51.100.0/24 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return 'documentation'; // 203.0.113.0/24 TEST-NET-3
  if (a >= 224 && a <= 239) return 'multicast'; // 224.0.0.0/4
  if (a >= 240) return 'reserved'; // 240.0.0.0/4 and broadcast
  return null;
}

const ipv4FromGroups = (high: number, low: number): number => high * 65536 + low;

/** First blocked category among several embedded IPv4 candidates. */
function classifyEmbedded(...candidates: number[]): AddressCategory | null {
  for (const candidate of candidates) {
    const category = classifyIpv4(candidate);
    if (category !== null) return category;
  }
  return null;
}

/**
 * Classifies an IPv6 address given as eight 16-bit groups. Transition formats that carry an IPv4
 * address are judged by that embedded address. Returns null for an address that is not blocked.
 */
export function classifyIpv6(groups: readonly number[]): AddressCategory | null {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  const tail = ipv4FromGroups(g6, g7);

  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0) {
    if (g4 === 0 && g5 === 0) {
      if (g6 === 0 && g7 === 0) return 'unspecified'; // ::
      if (g6 === 0 && g7 === 1) return 'loopback'; // ::1
      return classifyEmbedded(tail); // ::a.b.c.d  IPv4-compatible (deprecated)
    }
    if (g4 === 0 && g5 === 0xffff) return classifyEmbedded(tail); // ::ffff:a.b.c.d  IPv4-mapped
    if (g4 === 0xffff && g5 === 0) return classifyEmbedded(tail); // ::ffff:0:a.b.c.d  IPv4-translated
  }
  if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0) {
    if (g0 === 0xfd00 && g1 === 0x0ec2 && (g7 === 0x254 || g7 === 0x23)) return 'metadata'; // fd00:ec2::254 AWS IMDS, fd00:ec2::23 EKS Pod Identity
    if (g0 === 0xfd20 && g1 === 0x00ce && g7 === 0x254) return 'metadata'; // fd20:ce::254  GCP metadata over IPv6
  }
  if (g0 === 0x64 && g1 === 0xff9b) {
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return classifyEmbedded(tail); // 64:ff9b::/96  NAT64
    if (g2 === 1) {
      // 64:ff9b:1::/48 yerel NAT64: RFC 6052 /48 yerleşimi ve /96 alt öneki birlikte denetlenir (boş olan aday atlanır).
      const rfc6052 = ipv4FromGroups(g3, (g4 % 256) * 256 + Math.floor(g5 / 256));
      const candidates = [rfc6052, tail].filter(candidate => candidate !== 0);
      return candidates.length === 0 ? 'unspecified' : classifyEmbedded(...candidates);
    }
    return 'reserved';
  }
  if (g0 === 0x2002) return classifyEmbedded(ipv4FromGroups(g1, g2)); // 2002::/16  6to4
  if (g0 === 0x2001 && g1 === 0) {
    // 2001::/32 Teredo: sunucu adresi düz, istemci adresi bitleri ters çevrilmiş olarak gömülüdür.
    return classifyEmbedded(ipv4FromGroups(g2, g3), MAX_IPV4 - tail);
  }
  if (g0 === 0x2001 && g1 === 0x0db8) return 'documentation'; // 2001:db8::/32
  if (g0 === 0x2001 && g1 < 0x0200) return 'reserved'; // 2001::/23 IETF protocol assignments
  if (g0 === 0x3fff && g1 < 0x1000) return 'documentation'; // 3fff::/20
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return 'discard'; // 100::/64
  if (g0 >= 0xfe80 && g0 <= 0xfebf) return 'link_local'; // fe80::/10
  if (g0 >= 0xfec0 && g0 <= 0xfeff) return 'site_local'; // fec0::/10
  if (g0 >= 0xfc00 && g0 <= 0xfdff) return 'unique_local'; // fc00::/7
  if (g0 >= 0xff00) return 'multicast'; // ff00::/8
  if (g0 < 0x2000 || g0 > 0x3fff) return 'reserved'; // 2000::/3 dışındaki her şey ayrılmış alandır
  if (g5 === 0x5efe && (g4 === 0 || g4 === 0x0200)) return classifyEmbedded(tail); // ISATAP arayüz kimliği
  return null;
}

/**
 * Classifies an IP address literal (IPv4 dotted decimal or IPv6, optional brackets or zone id).
 * An address that cannot be parsed is reported as `reserved`, so callers fail closed.
 */
export function classifyAddress(address: unknown): AddressCategory | null {
  if (typeof address !== 'string') return 'reserved';
  let text = address.trim().toLowerCase();
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  const zone = text.indexOf('%');
  if (zone !== -1) text = text.slice(0, zone);
  if (text.includes(':')) {
    const groups = parseIpv6(text);
    return groups === null ? 'reserved' : classifyIpv6(groups);
  }
  const octets = text.split('.');
  if (octets.length !== 4 || !octets.every(octet => STRICT_DECIMAL_OCTET.test(octet) && Number(octet) <= 255)) return 'reserved';
  return classifyIpv4(ipv4FromGroups(Number(octets[0]) * 256 + Number(octets[1]), Number(octets[2]) * 256 + Number(octets[3])));
}
