/**
 * `format` kuralları için metin denetleyicileri.
 *
 * Her denetleyici doğrusal zamanda çalışır (geri izlemeli regex yok) ve Python
 * tarafındaki `formats.py` ile birebir aynı kararı verir; ortak vektörler
 * `test-vectors/schema-validator.json` içindedir.
 */

export type FormatName = 'email' | 'uuid' | 'url' | 'ipv4' | 'ipv6' | 'date' | 'phone';

// Boşluk ve kontrol karakterleri açıkça sayılır: `\s` JS ve Python'da farklı kümelerdir.
// Görünmez / yön değiştiren / tam genişlikli karakterler de yasaktır: adresin göründüğünden farklı
// okunmasına yol açarlar (sıfır genişlik U+200B–200F, çift yönlü denetimler U+202A–202E,
// U+2060–2064, yumuşak tire U+00AD, tam genişlikli biçimler U+FF00–FFEF, ör. `／`).
const WHITESPACE_AND_CONTROL =
  '\\u0000-\\u0020\\u007f-\\u00a0\\u00ad\\u1680\\u2000-\\u200f\\u2028-\\u202f\\u205f-\\u2064\\u3000\\ufeff\\uff00-\\uffef';
// `u` bayrağıyla yalnızca EŞİ OLMAYAN vekil kod birimleri eşleşir (geçerli çiftler eşleşmez).
const LONE_SURROGATE = /[\ud800-\udfff]/u;

const EMAIL_FORBIDDEN_LOCAL = new RegExp(`[${WHITESPACE_AND_CONTROL}@"(),:;<>\\[\\]\\\\]`);
const DNS_LABEL = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const TOP_LEVEL_LABEL = /^[A-Za-z](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const IPV4_OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])';
const IPV4 = new RegExp(`^${IPV4_OCTET}(?:\\.${IPV4_OCTET}){3}$`);
const IPV6_GROUP = /^[0-9a-fA-F]{1,4}$/;
const PHONE = /^\+?[1-9][0-9]{6,14}$/;
const DATE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})(?:T([0-9]{2}):([0-9]{2})(?::([0-9]{2})(?:\.[0-9]{1,9})?)?(?:Z|[+-]([0-9]{2}):?([0-9]{2}))?)?$/;
const URL_SCHEME = /^https?:\/\//i;
const URL_FORBIDDEN = new RegExp(`[${WHITESPACE_AND_CONTROL}"<>\\\\^\`{|}]`);
const URL_BAD_PERCENT = /%(?![0-9a-fA-F]{2})/;
const URL_HOST_LABEL = /^[A-Za-z0-9\u00a1-\uffff](?:[A-Za-z0-9\u00a1-\uffff-]*[A-Za-z0-9\u00a1-\uffff])?$/;
const PORT = /^[0-9]{1,5}$/;

const HIGH_SURROGATE = /[\ud800-\udbff]/;

/** Unicode kod noktası sayısı (Python `len()` ile aynı ölçü; UTF-16 birimi değil). */
export function codePointLength(value: string): number {
  if (!HIGH_SURROGATE.test(value)) return value.length;
  let count = 0;
  for (const _char of value) count++;
  return count;
}

const MAX_EMAIL_LENGTH = 254;
const MAX_EMAIL_LOCAL_LENGTH = 64;
const MAX_HOSTNAME_LENGTH = 253;
const MAX_URL_LENGTH = 2048;
const MAX_IPV6_LENGTH = 45;

function isHostname(host: string, labelPattern: RegExp): boolean {
  if (host.length === 0 || host.length > MAX_HOSTNAME_LENGTH) return false;
  return host.split('.').every((label) => labelPattern.test(label));
}

/** Tek `@`, noktayla başlamayan/bitmeyen yerel kısım, en az iki etiketli ASCII alan adı. */
export function isEmail(value: string): boolean {
  if (codePointLength(value) > MAX_EMAIL_LENGTH || LONE_SURROGATE.test(value)) return false;
  const at = value.lastIndexOf('@');
  if (at < 1) return false;
  const local = value.slice(0, at);
  const domain = value.slice(at + 1);
  if (codePointLength(local) > MAX_EMAIL_LOCAL_LENGTH || EMAIL_FORBIDDEN_LOCAL.test(local)) return false;
  if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
  const labels = domain.split('.');
  return labels.length >= 2 && isHostname(domain, DNS_LABEL) && TOP_LEVEL_LABEL.test(labels[labels.length - 1]);
}

/** Sürümden bağımsız 8-4-4-4-12 biçimi (nil ve v7 dahil). */
export function isUuid(value: string): boolean {
  return UUID.test(value);
}

/** Noktalı onluk, baştaki sıfır yok (sekizlik yorum belirsizliğini önler). */
export function isIpv4(value: string): boolean {
  return value.length <= 15 && IPV4.test(value);
}

/** Tam ve `::` ile sıkıştırılmış biçimler, sonda gömülü IPv4 dahil. Bölge kimliği (`%eth0`) kabul edilmez. */
export function isIpv6(value: string): boolean {
  if (value.length < 2 || value.length > MAX_IPV6_LENGTH) return false;
  const compression = value.indexOf('::');
  if (compression !== -1 && value.indexOf('::', compression + 1) !== -1) return false;

  const countGroups = (part: string, allowIpv4Tail: boolean): number => {
    if (part === '') return 0;
    const groups = part.split(':');
    let count = 0;
    for (let i = 0; i < groups.length; i++) {
      if (allowIpv4Tail && i === groups.length - 1 && groups[i].includes('.')) {
        if (!isIpv4(groups[i])) return -1;
        count += 2;
      } else if (IPV6_GROUP.test(groups[i])) {
        count += 1;
      } else {
        return -1;
      }
    }
    return count;
  };

  if (compression === -1) return countGroups(value, true) === 8;
  const head = countGroups(value.slice(0, compression), false);
  const tail = countGroups(value.slice(compression + 2), true);
  return head !== -1 && tail !== -1 && head + tail <= 7;
}

/** Ülke koduyla birlikte 7–15 hane (E.164), isteğe bağlı `+`. */
export function isPhone(value: string): boolean {
  return value.length <= 16 && PHONE.test(value);
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0 ? 29 : 28;
  return month === 4 || month === 6 || month === 9 || month === 11 ? 30 : 31;
}

/** `YYYY-MM-DD` ya da `YYYY-MM-DDTHH:MM[:SS[.fff]][Z|±HH:MM]`; takvimde olmayan günler reddedilir. */
export function isDate(value: string): boolean {
  if (value.length > 40) return false;
  const match = DATE.exec(value);
  if (!match) return false;
  const [year, month, day] = [Number(match[1]), Number(match[2]), Number(match[3])];
  if (year < 1 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return false;
  if (match[4] === undefined) return true;
  if (Number(match[4]) > 23 || Number(match[5]) > 59) return false;
  if (match[6] !== undefined && Number(match[6]) > 59) return false;
  return match[7] === undefined || (Number(match[7]) <= 23 && Number(match[8]) <= 59);
}

/**
 * Yalnızca http/https. Boşluk, kontrol karakteri, tırnak ve köşeli ayraç içeremez;
 * kullanıcı bilgisi (`user:pass@`) taşıyan adresler reddedilir.
 */
export function isUrl(value: string): boolean {
  if (codePointLength(value) > MAX_URL_LENGTH || !URL_SCHEME.test(value)) return false;
  if (URL_FORBIDDEN.test(value) || URL_BAD_PERCENT.test(value) || LONE_SURROGATE.test(value)) return false;

  const rest = value.slice(value.indexOf('//') + 2);
  const authorityEnd = rest.search(/[/?#]/);
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd);
  if (authority.includes('@')) return false;

  let host = authority;
  let port = '';
  if (authority.startsWith('[')) {
    const close = authority.indexOf(']');
    if (close === -1) return false;
    host = authority.slice(1, close);
    const after = authority.slice(close + 1);
    if (after !== '' && !after.startsWith(':')) return false;
    port = after.slice(1);
    if (after !== '' && port === '') return false;
    if (!isIpv6(host)) return false;
  } else {
    const colon = authority.indexOf(':');
    if (colon !== -1) {
      host = authority.slice(0, colon);
      port = authority.slice(colon + 1);
      if (port === '') return false;
    }
    if (!isHostname(host, URL_HOST_LABEL)) return false;
  }
  return port === '' || (PORT.test(port) && Number(port) <= 65535);
}

export const FORMAT_VALIDATORS: Readonly<Record<FormatName, (value: string) => boolean>> = Object.freeze({
  email: isEmail,
  uuid: isUuid,
  url: isUrl,
  ipv4: isIpv4,
  ipv6: isIpv6,
  date: isDate,
  phone: isPhone,
});
