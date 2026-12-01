/**
 * Strict parsers for IP address literals.
 *
 * Yalnızca metnin kendisine bakar (DNS yok). CORS origin sınıflandırması ve yığın izi
 * temizleyicisi aynı ayrıştırıcıyı kullanır; böylece "bu bir IP mi" sorusunun tek cevabı olur.
 *
 * @module ip-literal
 */

const DECIMAL_OCTET = /^(?:0|[1-9][0-9]{0,2})$/;
const HEX_GROUP = /^[0-9A-Fa-f]{1,4}$/;

/** Parses a canonical dotted quad (four decimal octets, no leading zeros). */
export function parseCanonicalIpv4(text: string): number[] | null {
  if (text.length < 7 || text.length > 15) return null;
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!DECIMAL_OCTET.test(part)) return null;
    const value = Number(part);
    if (value > 255) return null;
    octets.push(value);
  }
  return octets;
}

function parseIpv6Side(side: string, allowEmbeddedIpv4: boolean): number[] | null {
  if (side === '') return [];
  const parts = side.split(':');
  const groups: number[] = [];
  for (let index = 0; index < parts.length; index++) {
    const part = parts[index];
    if (allowEmbeddedIpv4 && index === parts.length - 1 && part.includes('.')) {
      const ipv4 = parseCanonicalIpv4(part);
      if (ipv4 === null) return null;
      groups.push((ipv4[0] << 8) | ipv4[1], (ipv4[2] << 8) | ipv4[3]);
      continue;
    }
    if (!HEX_GROUP.test(part)) return null;
    groups.push(parseInt(part, 16));
  }
  return groups;
}

/**
 * Parses an IPv6 literal (without brackets or zone) into its eight 16-bit groups.
 * Accepts `::` compression and an embedded IPv4 tail (`::ffff:192.0.2.1`).
 */
export function parseIpv6(text: string): number[] | null {
  if (text.length < 2 || text.length > 45) return null;
  const compression = text.indexOf('::');
  if (compression === -1) {
    const groups = parseIpv6Side(text, true);
    return groups !== null && groups.length === 8 ? groups : null;
  }
  if (text.indexOf('::', compression + 1) !== -1) return null;
  const head = parseIpv6Side(text.slice(0, compression), false);
  const tail = parseIpv6Side(text.slice(compression + 2), true);
  if (head === null || tail === null || head.length + tail.length > 7) return null;
  const zeros = new Array<number>(8 - head.length - tail.length).fill(0);
  return [...head, ...zeros, ...tail];
}

/** Serialises eight groups the way browsers do (RFC 5952: lower case, longest zero run compressed). */
export function formatIpv6(groups: ReadonlyArray<number>): string {
  let bestStart = -1;
  let bestLength = 0;
  let runStart = -1;
  for (let index = 0; index <= 8; index++) {
    if (index < 8 && groups[index] === 0) {
      if (runStart === -1) runStart = index;
      continue;
    }
    if (runStart !== -1 && index - runStart > bestLength) {
      bestStart = runStart;
      bestLength = index - runStart;
    }
    runStart = -1;
  }
  const hex = groups.map((group) => group.toString(16));
  if (bestLength < 2) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLength).join(':')}`;
}
