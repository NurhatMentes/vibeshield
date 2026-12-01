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

import { SecurityOptions } from '../../types/index.js';
import { DEFAULT_MAX_DEPTH, MAX_DEPTH_LIMIT } from './limits.js';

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
  // Bir kez '>' bulunamadıysa ileride de yoktur; her kapanmamış etiket için yeniden aranmaz.
  let hasClosingBracketAhead = true;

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

    const close = hasClosingBracketAhead ? input.indexOf('>', open + 1) : -1;
    if (close === -1) {
      hasClosingBracketAhead = false;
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
// Şemadan sonra ':' zorunludur; aksi halde "JavaScript developer" gibi düz metin de eşleşirdi.
const GAP = '[\\u0000-\\u0020]*';
const obfuscated = (word: string) => word.split('').join(GAP);
const DANGEROUS_SCHEME = new RegExp(
  `^${GAP}(?:(?:${obfuscated('javascript')}|${obfuscated('vbscript')})${GAP}:|(${obfuscated('data')}${GAP}:${GAP}${obfuscated('text/html')}))`,
  'i'
);
// Tarayıcılar sayısal varlıklarda baştaki sıfırları ve sondaki ';' eksikliğini kabul eder.
const SCHEME_ENTITY = /&(?:#x0*([0-9a-f]{1,6})|#0*([0-9]{1,7})|(colon|tab|newline|sol));?/gi;
const NAMED_ENTITY_VALUES: Record<string, string> = { colon: ':', tab: '\t', newline: '\n', sol: '/' };

/** Yalnızca TESPİT için: şemayı gizleyebilecek HTML varlıklarını tek geçişte çözer. */
function decodeSchemeEntities(value: string): string {
  return value.replace(SCHEME_ENTITY, (match, hex?: string, decimal?: string, name?: string) => {
    if (name) return NAMED_ENTITY_VALUES[name.toLowerCase()];
    const point = hex ? parseInt(hex, 16) : parseInt(decimal as string, 10);
    const isSurrogate = point >= 0xd800 && point <= 0xdfff;
    return point > 0 && point <= 0x10ffff && !isSurrogate ? String.fromCodePoint(point) : match;
  });
}

const SAFE_SCHEME_PREFIX = 'unsafe-protocol:';

/**
 * Değer tehlikeli bir URL şemasıyla BAŞLIYORSA şemayı etkisizleştirir. Cümle içindeki
 * "javascript:" ifadesi ("I love javascript: it's great") olduğu gibi kalır.
 */
export function neutralizeDangerousScheme(input: string): string {
  const match = DANGEROUS_SCHEME.exec(input);
  if (match) {
    const rest = input.slice(match[0].length);
    return match[1] ? `${SAFE_SCHEME_PREFIX}text/html${rest}` : `${SAFE_SCHEME_PREFIX}${rest}`;
  }
  // `jav&#x61;script:` gibi HTML varlıklarıyla gizlenmiş şema. Çözülmüş metin yalnızca tespit
  // için kullanılır; çıktıya ASLA yazılmaz (aksi halde `&#60;img&#62;` canlı bir etikete dönüşürdü).
  // Özgün metnin başına güvenli önek eklemek, değerin artık bir şemayla başlamamasını sağlar.
  if (input.indexOf('&') !== -1 && DANGEROUS_SCHEME.test(decodeSchemeEntities(input))) {
    return `${SAFE_SCHEME_PREFIX}${input}`;
  }
  return input;
}

/** Eski SQL kaçışı (yalnızca `sql: 'escape'` ile). Meşru veriyi değiştirir. */
function escapeSqlLegacy(value: string): string {
  return value
    .replace(/'/g, "''")
    .replace(/--/g, '__')
    .replace(/\/\*/g, '/+')
    .replace(/\*\//g, '+/');
}

/** Tanınmayan bir mod korumayı sessizce kapatmamalı: bilinmeyen her değer 'strip' sayılır. */
function resolveXssMode(mode: unknown): 'strip' | 'escape' | 'off' {
  return mode === 'escape' || mode === 'off' ? mode : 'strip';
}

/** Geçerli derinlik sınırı: pozitif tam sayı, en fazla MAX_DEPTH_LIMIT. */
function resolveMaxDepth(requested: unknown): number {
  if (typeof requested !== 'number' || !Number.isInteger(requested) || requested <= 0) {
    return DEFAULT_MAX_DEPTH;
  }
  return Math.min(requested, MAX_DEPTH_LIMIT);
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
  const xssMode = resolveXssMode(options?.xss);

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

interface Traversal {
  options: SecurityOptions | undefined;
  skip: ReadonlySet<string>;
  maxDepth: number;
  /** Şu an işlenmekte olan kaplar (döngü tespiti). */
  active: WeakSet<object>;
  /** İşlenmesi bitmiş kapların sonucu: paylaşılan alt ağaçlar bir kez temizlenir. */
  finished: WeakMap<object, unknown>;
}

function sanitizeValue(val: unknown, depth: number, traversal: Traversal): unknown {
  if (typeof val === 'string') return sanitizeString(val, traversal.options);
  if (val === null || typeof val !== 'object') return val;

  const isArray = Array.isArray(val);
  // Date, Map, Set, sınıf örnekleri vb. düzleştirilmeden olduğu gibi döner.
  if (!isArray && !isPlainObject(val)) return val;

  if (traversal.finished.has(val)) return traversal.finished.get(val);
  if (depth >= traversal.maxDepth) {
    throw new VibeShieldSanitizationError(`Input nesting exceeds the maximum depth of ${traversal.maxDepth}`);
  }
  if (traversal.active.has(val)) {
    throw new VibeShieldSanitizationError('Circular reference detected in input');
  }
  traversal.active.add(val);

  let result: unknown;
  if (isArray) {
    result = (val as unknown[]).map((item) => sanitizeValue(item, depth + 1, traversal));
  } else {
    const sanitizedObj: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(val)) {
      if (isUnsafeKey(key, traversal.options)) continue;
      sanitizedObj[key] =
        typeof value === 'string' && traversal.skip.has(key)
          ? value
          : sanitizeValue(value, depth + 1, traversal);
    }
    result = sanitizedObj;
  }

  traversal.active.delete(val);
  traversal.finished.set(val, result);
  return result;
}

/**
 * Nesne, dizi ve metinleri özyinelemeli olarak temizler.
 * NoSQL operatörlerini ve prototip anahtarlarını atar; `skipFields` içindeki alanların
 * metin değerlerine dokunmaz (varsayılan: parola alanları). Aşırı derin ya da döngüsel
 * girdi `VibeShieldSanitizationError` fırlatır.
 */
export function sanitize<T>(val: T, options?: SecurityOptions): T {
  return sanitizeValue(val, 0, {
    options,
    skip: new Set(options?.skipFields ?? DEFAULT_SKIP_FIELDS),
    maxDepth: resolveMaxDepth(options?.maxDepth),
    active: new WeakSet(),
    finished: new WeakMap(),
  }) as T;
}

/**
 * Sorgu anahtarı atılmalı mı? Köşeli parantez ya da nokta ile iç içe yazılmış anahtarların
 * (`user[$ne]`, `a[__proto__][x]`, `a.$where`) her parçası ayrı ayrı denetlenir; sorgu
 * ayrıştırıcıları bunları iç içe nesnelere çevirir.
 */
export function isUnsafeQueryKey(key: string, options?: SecurityOptions): boolean {
  if (isUnsafeKey(key, options)) return true;
  return key.split(/[\[\].]/).some((segment) => segment.startsWith('$') || UNSAFE_KEYS.has(segment));
}

/** Sorgu dizesini temizler. Hiçbir şey değişmediyse özgün metin aynen döner. */
function sanitizeQueryString(query: string, options?: SecurityOptions): string {
  if (!query) return query;
  const original = [...new URLSearchParams(query).entries()];
  const sanitized = original
    .filter(([key]) => !isUnsafeQueryKey(key, options))
    .map(([key, value]) => [key, sanitizeString(value, options)] as [string, string]);

  const unchanged =
    sanitized.length === original.length &&
    sanitized.every(([key, value], index) => key === original[index][0] && value === original[index][1]);
  return unchanged ? query : new URLSearchParams(sanitized).toString();
}

/** URL parçasını (#...) temizler. Hiçbir şey değişmediyse özgün metin aynen döner. */
function sanitizeFragment(fragment: string, options?: SecurityOptions): string {
  if (!fragment) return fragment;
  let decoded = fragment;
  try {
    decoded = decodeURIComponent(fragment);
  } catch {
    // geçersiz yüzde kodlaması: ham parça temizlenir
  }
  const clean = sanitizeString(decoded, options);
  return clean === decoded ? fragment : encodeURIComponent(clean);
}

function joinUrl(base: string, query: string, fragment: string): string {
  return `${base}${query ? `?${query}` : ''}${fragment ? `#${fragment}` : ''}`;
}

const BLOCKED_URL = 'about:blank';
const HAS_SCHEME = /^[a-zA-Z][a-zA-Z0-9+.-]*:/;
const CONTROL_OR_BACKSLASH = /[\u0000-\u001f\u007f\\]/;

/**
 * URL'nin sorgu parametrelerini ve parçasını (#...) temizler; yol olduğu gibi kalır.
 * Göreli URL'ler göreli kalır. Şu girdiler için `about:blank` döner (fail-closed):
 * http/https dışındaki şemalar, ayrıştırılamayan URL'ler, başka bir sunucuya çözülebilecek
 * göreli biçimler (`//evil.com`, ters eğik çizgi) ve kontrol karakteri içeren yollar.
 */
export function sanitizeUrl(urlStr: string, options?: SecurityOptions): string {
  if (typeof urlStr !== 'string') return BLOCKED_URL;

  const hashAt = urlStr.indexOf('#');
  const beforeHash = hashAt === -1 ? urlStr : urlStr.slice(0, hashAt);
  const fragment = hashAt === -1 ? '' : urlStr.slice(hashAt + 1);
  const queryAt = beforeHash.indexOf('?');
  const base = queryAt === -1 ? beforeHash : beforeHash.slice(0, queryAt);
  const query = queryAt === -1 ? '' : beforeHash.slice(queryAt + 1);

  if (HAS_SCHEME.test(base.trim())) {
    let url: URL;
    try {
      url = new URL(urlStr);
    } catch {
      return BLOCKED_URL;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return BLOCKED_URL;
    // Şema, sunucu ve yol URL ayrıştırıcısının normalleştirdiği haliyle alınır. Yolda `?` ve `#`
    // bulunamaz (kodlanır), bu yüzden ilk `#` / `?` sorgu ve parçanın başlangıcıdır. (Önceki sürüm
    // `search` / `hash` uzunluklarını çıkarıyordu: boş `#` ile `?x=1#` yolun sonunu yiyordu.)
    const href = url.href;
    const withoutHash = href.slice(0, href.indexOf('#') === -1 ? href.length : href.indexOf('#'));
    const normalizedBase = withoutHash.slice(0, withoutHash.indexOf('?') === -1 ? withoutHash.length : withoutHash.indexOf('?'));
    return joinUrl(normalizedBase, sanitizeQueryString(query, options), sanitizeFragment(fragment, options));
  }

  // Göreli URL: `//host` ve ters eğik çizgili biçimler tarayıcıda başka bir sunucuya gidebilir.
  if (base.startsWith('//') || CONTROL_OR_BACKSLASH.test(base)) return BLOCKED_URL;
  return joinUrl(base, sanitizeQueryString(query, options), sanitizeFragment(fragment, options));
}
