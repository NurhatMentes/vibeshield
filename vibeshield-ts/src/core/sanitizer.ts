/**
 * Girdi temizleyici.
 *
 * Varsayılan davranış veriyi BOZMADAN zararlı yapıyı ayıklar:
 * - HTML etiketlerini (script/style içerikleriyle birlikte) çıkarır,
 * - değerin başındaki tehlikeli URL şemalarını (javascript:, vbscript:, data:text/html) etkisizleştirir,
 * - NoSQL operatör anahtarlarını (`$ne`, `$where` ...) ve prototip anahtarlarını (`__proto__` ...) atar.
 *
 * Tırnak, tire, `<` gibi karakterler normal metinde olduğu gibi kalır ("O'Brien", "5 < 10").
 *
 * ⚠️ SQL enjeksiyonuna karşı tek doğru savunma parametreli sorgudur. `sql: 'escape'` seçeneği
 * yalnızca eski davranışla uyumluluk içindir; meşru veriyi değiştirir ve tek başına yeterli değildir.
 */

import { SecurityOptions } from '../types/index.js';

export class VibeShieldSanitizationError extends Error {
  constructor(message: string) {
    super(`[VibeShield] Sanitization: ${message}`);
    this.name = 'VibeShieldSanitizationError';
    Object.setPrototypeOf(this, VibeShieldSanitizationError.prototype);
  }
}

/** Değerleri hiçbir zaman değiştirilmeyen alanlar: parolalar olduğu gibi doğrulanmalıdır. */
export const DEFAULT_SKIP_FIELDS: readonly string[] = [
  'password', 'currentPassword', 'newPassword', 'confirmPassword', 'passwordConfirm',
  'current_password', 'new_password', 'confirm_password', 'password_confirm',
];

export const DEFAULT_MAX_DEPTH = 64;

/** Prototip zincirine yazılmasına yol açan anahtarlar. */
const UNSAFE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** İçeriği de silinen etiketler (içleri metin değil, çalıştırılabilir/stil kodudur). */
const RAW_TEXT_TAGS = new Set(['script', 'style']);

const HTML_ENTITIES: Record<string, string> = {
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
};

/** Çıktıya yazarken kullanılacak HTML kodlaması (gövde ve tırnaklı öznitelik bağlamı için). */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => HTML_ENTITIES[char]);
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/** Bir `<` karakterinden sonra gelen karakter gerçek bir etiket başlatır mı? */
function startsTag(input: string, index: number): boolean {
  const code = input.charCodeAt(index);
  return isAsciiLetter(code) || code === 47 /* / */ || code === 33 /* ! */ || code === 63 /* ? */;
}

/**
 * HTML etiketlerini doğrusal zamanda çıkarır (geri izlemeli regex yok, ReDoS'a kapalı).
 * Etiket başlatmayan `<` ("5 < 10", "<3") olduğu gibi kalır. Kapanmamış bir etiketin
 * yalnızca `<` karakteri atılır; böylece ardından eklenen içerikle birleşip etiket olamaz.
 */
export function stripHtmlTags(input: string): string {
  if (input.indexOf('<') === -1) return input;

  // Yalnızca ASCII küçültme: uzunluğu korur, indeksler ham metinle aynı kalır.
  const lower = input.replace(/[A-Z]/g, (char) => char.toLowerCase());
  const length = input.length;
  const chunks: string[] = [];
  // Etiket başlatmayan '<' karakterleri hemen yazılmaz: araya giren bir etiket silinince
  // ardından gelen metinle birleşip yeni bir etiket oluşturabilirler (`<<b>script>`).
  let pendingBrackets = 0;
  let cursor = 0;

  const append = (start: number, end: number) => {
    if (start >= end) return;
    if (pendingBrackets > 0) {
      if (!startsTag(input, start)) chunks.push('<'.repeat(pendingBrackets));
      pendingBrackets = 0;
    }
    chunks.push(input.slice(start, end));
  };

  while (cursor < length) {
    const open = input.indexOf('<', cursor);
    if (open === -1) {
      append(cursor, length);
      break;
    }
    append(cursor, open);

    if (open + 1 >= length || !startsTag(input, open + 1)) {
      pendingBrackets++;
      cursor = open + 1;
      continue;
    }

    const close = input.indexOf('>', open + 1);
    if (close === -1) {
      cursor = open + 1; // kapanmamış etiket: yalnızca '<' atılır
      continue;
    }

    let nameEnd = open + 1;
    while (nameEnd < close && isAsciiLetter(lower.charCodeAt(nameEnd))) nameEnd++;
    const tagName = lower.slice(open + 1, nameEnd);

    if (RAW_TEXT_TAGS.has(tagName)) {
      const closingTag = lower.indexOf(`</${tagName}`, close + 1);
      if (closingTag === -1) break; // kapanmayan script/style: kalan her şey atılır
      const closingEnd = input.indexOf('>', closingTag);
      cursor = closingEnd === -1 ? length : closingEnd + 1;
    } else {
      cursor = close + 1;
    }
  }

  if (pendingBrackets > 0) chunks.push('<'.repeat(pendingBrackets));
  return chunks.join('');
}

// Harflerin arasına sekme/satır sonu/kontrol karakteri sokularak gizlenmiş şemaları da yakalar.
const GAP = '[\\u0000-\\u0020]*';
const obfuscated = (word: string) => word.split('').join(GAP);
const DANGEROUS_SCHEME = new RegExp(
  `^[\\u0000-\\u0020]*(?:${obfuscated('javascript')}|${obfuscated('vbscript')}|${obfuscated('data')}${GAP}:${GAP}${obfuscated('text/html')})`,
  'i'
);
const NUMERIC_ENTITY = /&#(x[0-9a-f]{1,6}|[0-9]{1,7});?/gi;
const NAMED_SCHEME_ENTITY = /&(colon|tab|newline);/gi;
const NAMED_ENTITY_VALUES: Record<string, string> = { colon: ':', tab: '\t', newline: '\n' };

function decodeSchemeEntities(value: string): string {
  return value
    .replace(NUMERIC_ENTITY, (match, code: string) => {
      const point = code[0].toLowerCase() === 'x' ? parseInt(code.slice(1), 16) : parseInt(code, 10);
      return point > 0 && point <= 0x10ffff ? String.fromCodePoint(point) : match;
    })
    .replace(NAMED_SCHEME_ENTITY, (_match, name: string) => NAMED_ENTITY_VALUES[name.toLowerCase()]);
}

/**
 * Değer tehlikeli bir URL şemasıyla BAŞLIYORSA şemayı etkisizleştirir. Cümle içindeki
 * "javascript:" ifadesi ("I love javascript: it's great") olduğu gibi kalır.
 */
export function neutralizeDangerousScheme(input: string): string {
  let value = input;
  if (!DANGEROUS_SCHEME.test(value)) {
    if (value.indexOf('&') === -1) return input;
    // `jav&#x61;script:` gibi HTML varlıklarıyla gizlenmiş şema: yalnızca saldırıysa çözülür.
    const decoded = decodeSchemeEntities(value);
    if (decoded === value || !DANGEROUS_SCHEME.test(decoded)) return input;
    value = decoded;
  }
  const match = DANGEROUS_SCHEME.exec(value) as RegExpExecArray;
  const rest = value.slice(match[0].length);
  const isData = /^[\u0000- ]*d/i.test(match[0]);
  return isData ? `unsafe-protocol:text/html${rest}` : `unsafe-protocol${rest}`;
}

/** Eski SQL kaçışı (yalnızca `sql: 'escape'` ile). Meşru veriyi değiştirir. */
function escapeSqlLegacy(value: string): string {
  return value
    .replace(/'/g, "''")
    .replace(/--/g, '__')
    .replace(/\/\*/g, '/+')
    .replace(/\*\//g, '+/');
}

/**
 * Tek bir metni temizler. Seçenekler:
 * - `xss`: `'strip'` (varsayılan) etiketleri çıkarır; `'escape'` & < > " ' karakterlerini HTML
 *   varlığına çevirir; `'off'` dokunmaz.
 * - `sql`: `'off'` (varsayılan) ya da `'escape'` (eski tırnak ikileme davranışı).
 */
export function sanitizeString(val: string, options?: SecurityOptions): string {
  if (!val || typeof val !== 'string') {
    return val;
  }

  let clean = val;
  const xssMode = options?.xss ?? 'strip';

  if (xssMode !== 'off') {
    if (xssMode === 'strip') clean = stripHtmlTags(clean);
    clean = neutralizeDangerousScheme(clean);
    if (xssMode === 'escape') clean = escapeHtml(clean);
  }

  if (options?.sql === 'escape') {
    clean = escapeSqlLegacy(clean);
  }

  return clean;
}

/** Anahtar atılmalı mı? NoSQL operatörü, prototip anahtarı ya da içinde HTML/şema taşıyan anahtar. */
function isUnsafeKey(key: string, options?: SecurityOptions): boolean {
  if (key.startsWith('$') || UNSAFE_KEYS.has(key)) return true;
  // Temizlenince değişen bir anahtar meşru olamaz; ayrıca `<b>$where` -> `$where` dönüşümünü önler.
  return sanitizeString(key, options) !== key;
}

function isPlainObject(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function sanitizeValue(val: unknown, options: SecurityOptions | undefined, skip: ReadonlySet<string>, depth: number, maxDepth: number, seen: WeakSet<object>): unknown {
  if (typeof val === 'string') return sanitizeString(val, options);
  if (val === null || typeof val !== 'object') return val;

  const isArray = Array.isArray(val);
  // Date, Map, Set, sınıf örnekleri vb. düzleştirilmeden olduğu gibi döner.
  if (!isArray && !isPlainObject(val)) return val;

  if (depth >= maxDepth) {
    throw new VibeShieldSanitizationError(`Input nesting exceeds the maximum depth of ${maxDepth}`);
  }
  if (seen.has(val)) {
    throw new VibeShieldSanitizationError('Circular reference detected in input');
  }
  seen.add(val);

  let result: unknown;
  if (isArray) {
    result = (val as unknown[]).map((item) => sanitizeValue(item, options, skip, depth + 1, maxDepth, seen));
  } else {
    const sanitizedObj: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(val)) {
      if (isUnsafeKey(key, options)) continue;
      sanitizedObj[key] =
        typeof value === 'string' && skip.has(key)
          ? value
          : sanitizeValue(value, options, skip, depth + 1, maxDepth, seen);
    }
    result = sanitizedObj;
  }

  seen.delete(val);
  return result;
}

/**
 * Nesne, dizi ve metinleri özyinelemeli olarak temizler.
 * NoSQL operatörlerini ve prototip anahtarlarını atar; `skipFields` içindeki alanların
 * metin değerlerine dokunmaz (varsayılan: parola alanları). Aşırı derin ya da döngüsel
 * girdi `VibeShieldSanitizationError` fırlatır.
 */
export function sanitize<T>(val: T, options?: SecurityOptions): T {
  const skip = new Set(options?.skipFields ?? DEFAULT_SKIP_FIELDS);
  const requestedDepth = options?.maxDepth;
  const maxDepth =
    typeof requestedDepth === 'number' && requestedDepth > 0 ? requestedDepth : DEFAULT_MAX_DEPTH;
  return sanitizeValue(val, options, skip, 0, maxDepth, new WeakSet()) as T;
}

/** Sorgu anahtarı NoSQL operatörü taşıyor mu? (`$where`, `user[$ne]`) */
function isOperatorQueryKey(key: string): boolean {
  return key.startsWith('$') || key.includes('[$');
}

const RELATIVE_BASE = 'http://vibeshield.invalid';

/**
 * URL'nin sorgu parametrelerini ve parçasını (#...) temizler. Göreli URL'ler göreli kalır.
 * http/https dışındaki şemalar (javascript:, data: ...) ve ayrıştırılamayan girdiler için
 * `about:blank` döner (fail-closed).
 */
export function sanitizeUrl(urlStr: string, options?: SecurityOptions): string {
  if (typeof urlStr !== 'string') return 'about:blank';

  const isAbsolute = /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(urlStr.trim());
  let url: URL;
  try {
    url = isAbsolute ? new URL(urlStr) : new URL(urlStr, RELATIVE_BASE);
  } catch {
    return 'about:blank';
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return 'about:blank';

  const sanitizedParams = new URLSearchParams();
  for (const [key, value] of url.searchParams.entries()) {
    if (isOperatorQueryKey(key) || isUnsafeKey(key, options)) continue;
    sanitizedParams.append(key, sanitizeString(value, options));
  }
  url.search = sanitizedParams.toString();

  if (url.hash) {
    let fragment = url.hash.slice(1);
    try {
      fragment = decodeURIComponent(fragment);
    } catch {
      // geçersiz yüzde kodlaması: ham parça temizlenir
    }
    url.hash = sanitizeString(fragment, options);
  }

  if (isAbsolute) return url.toString();
  return `${url.pathname}${url.search}${url.hash}`;
}
