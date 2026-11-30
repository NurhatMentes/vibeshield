import { createHash } from 'node:crypto';

/**
 * Yanıt önbelleğinin çatıdan bağımsız kararları: anahtar, kimlik bilgisi kuralı, `Vary` eşleşmesi ve
 * "bu yanıt saklanabilir mi". Python karşılığı `cache_policy.py`; ikisi `test-vectors/cache-key.json`
 * ile aynı sonuca sabitlenir.
 */

export const DEFAULT_CACHE_LIMIT = 500;
export const DEFAULT_CACHE_TTL_SECONDS = 60;
export const DEFAULT_MAX_ENTRY_BYTES = 1024 * 1024;

/** Başlık adına göre değer döner; başlık yoksa `null`. Aynı adlı birden çok başlık `", "` ile birleşir. */
export type HeaderLookup = (name: string) => string | null;

const NO_HEADERS: HeaderLookup = () => null;

/** Bu yönergelerden birini taşıyan yanıt paylaşılan bir önbelleğe yazılmaz. */
const UNCACHEABLE_DIRECTIVES: ReadonlySet<string> = new Set(['no-store', 'private', 'no-cache']);
const EVENT_STREAM_MEDIA_TYPE = 'text/event-stream';
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
const DIGITS = /^[0-9]+$/;
/** Bundan uzun (baştaki sıfırlar hariç) bir uzunluk her sınırın üstündedir; sayıya çevrilmeden reddedilir. */
const MAX_LENGTH_DIGITS = 15;

/** Yalnızca ASCII harfleri küçültür: Unicode büyük/küçük harf kuralları dilden dile değişebilir. */
const asciiLower = (text: string): string => text.replace(/[A-Z]/g, (letter) => letter.toLowerCase());

/** Baştaki ve sondaki boşluk/sekmeyi (HTTP OWS) atar; doğrusal zamanlıdır. */
function trimOws(text: string): string {
  let start = 0;
  let end = text.length;
  while (start < end && (text[start] === ' ' || text[start] === '\t')) start++;
  while (end > start && (text[end - 1] === ' ' || text[end - 1] === '\t')) end--;
  return text.slice(start, end);
}

const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex');

/** Kurulumda doğrulama: geçersiz süre/sınır sessizce "sonsuz" ya da "sınırsız" anlamına gelmemeli. */
export function assertPositiveNumber(value: unknown, name: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    throw new TypeError(`[VibeShield] ${name} must be a positive finite number`);
  }
}

export function assertPositiveInteger(value: unknown, name: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`[VibeShield] ${name} must be a positive integer`);
  }
}

/**
 * Sorgu dizesini Python'un `parse_qsl(keep_blank_values=True)` çağrısıyla aynı çiftlere ayırır.
 * `URLSearchParams` baştaki tek bir `?` işaretini yutar; anahtarın parçası olan `?` korunur.
 *
 * ASCII dışı karakterler önce UTF-8 olarak yüzde-kodlanır (URL ayrıştırıcının yaptığı gibi): Node'un
 * `URLSearchParams` ayrıştırıcısı, `%XX` ile yan yana duran ham ASCII dışı karakterleri bozar.
 */
function parseQueryPairs(query: string): [string, string][] {
  const ascii = query.replace(/[^\x00-\x7f]+/g, encodeURIComponent);
  return Array.from(new URLSearchParams(ascii.startsWith('?') ? `?${ascii}` : ascii).entries());
}

/**
 * Varsayılan anahtar: `METHOD:host:path?name=value&...`.
 *
 * Her parça yüzde-kodlanır, bu yüzden ayraçlar (`:`, `?`, `&`, `=`, `#`) yalnızca ayraç olarak görünür
 * ve farklı istekler aynı anahtara düşemez (`?a=1%26b%3D2` ile `?a=1&b=2` ayrıdır). Parametreler
 * ada göre sıralanır; aynı adlı parametreler geliş sırasını korur (`?x=1&x=2` ile `?x=2&x=1` ayrıdır).
 * Kodlanamayan metin (eşi olmayan vekil kod noktası) `URIError` fırlatır; çağıran isteği önbelleğe almaz.
 */
export function buildCacheKey(method: string, host: string, path: string, query: string): string {
  const pairs = parseQueryPairs(query).map(([name, value]) => [encodeURIComponent(name), encodeURIComponent(value)]);
  // Kodlanmış adlar ASCII'dir: karşılaştırma her iki dilde aynı sırayı verir. `sort` kararlıdır.
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const encodedPath = path.split('/').map(encodeURIComponent).join('/');
  const encodedQuery = pairs.map(([name, value]) => `${name}=${value}`).join('&');
  const base = `${encodeURIComponent(method)}:${encodeURIComponent(asciiLower(host))}:${encodedPath}`;
  return encodedQuery ? `${base}?${encodedQuery}` : base;
}

/** `Authorization` ve `Cookie` değerlerinin özeti; ham değerler anahtara ya da belleğe yazılmaz. */
export function credentialDigest(authorization: string | null, cookie: string | null): string {
  const part = (name: string, value: string | null) => (value === null ? name : `${name}=${encodeURIComponent(value)}`);
  return sha256Hex(`${part('authorization', authorization)}&${part('cookie', cookie)}`);
}

export interface CacheKeyRequest {
  /** Temel anahtarı üretir (varsayılan ya da kullanıcının `keyGenerator` işlevi). Fırlatabilir. */
  baseKey: () => unknown;
  headers: HeaderLookup;
  varyByCredentials: boolean;
}

/**
 * İsteğin önbellek anahtarı; `null` ise istek ne önbellekten yanıtlanır ne de önbelleğe yazılır.
 *
 * - `Authorization` ya da `Cookie` taşıyan istek varsayılan olarak önbelleğe hiç girmez (özel
 *   `keyGenerator` olsa bile): kimliğe özel yanıt başka bir kullanıcıya sunulamaz.
 * - `varyByCredentials` açıkken anahtara kimlik bilgilerinin özeti eklenir.
 * - Fırlatan ya da boş/metin olmayan anahtar üreten `keyGenerator`: istek önbelleğe alınmaz.
 */
export function requestCacheKey(request: CacheKeyRequest): string | null {
  const authorization = request.headers('authorization');
  const cookie = request.headers('cookie');
  const hasCredentials = authorization !== null || cookie !== null;
  if (hasCredentials && !request.varyByCredentials) return null;

  let base: unknown;
  try {
    base = request.baseKey();
  } catch {
    return null;
  }
  if (typeof base !== 'string' || base === '') return null;
  if (!request.varyByCredentials) return base;
  // Sonek her zaman eklenir: kimliksiz bir isteğin anahtarı kimlikli bir anahtarla çakışamaz.
  return `${base}#${hasCredentials ? credentialDigest(authorization, cookie) : '-'}`;
}

function listedTokens(value: string | null): string[] {
  if (value === null) return [];
  return value
    .split(',')
    .map((token) => asciiLower(trimOws(token)))
    .filter((token) => token !== '');
}

/** `Vary` başlığındaki adlar (küçük harf, tekil, sıralı). `*` ya da geçersiz ad varsa `null`. */
export function varyHeaderNames(vary: string | null): string[] | null {
  const names = Array.from(new Set(listedTokens(vary))).sort();
  return names.every((name) => name !== '*' && HEADER_NAME.test(name)) ? names : null;
}

/**
 * `Vary` ile adı geçen istek başlıklarının özeti. Saklanan yanıt yalnızca aynı özeti veren isteğe
 * sunulur; ham başlık değerleri (ör. `Vary: Cookie`) bellekte tutulmaz.
 */
export function varySignature(names: readonly string[], headers: HeaderLookup = NO_HEADERS): string {
  const parts = names.map((name) => {
    const value = headers(name);
    return value === null ? name : `${name}=${encodeURIComponent(value)}`;
  });
  return sha256Hex(parts.join('&'));
}

function exceedsLimit(declaredLength: string, limit: number): boolean {
  if (!DIGITS.test(declaredLength)) return false;
  const significant = declaredLength.replace(/^0+/, '');
  return significant.length > MAX_LENGTH_DIGITS || Number(significant) > limit;
}

export type CacheRejection = 'status' | 'set-cookie' | 'cache-control' | 'vary' | 'content-type' | 'content-length';

/**
 * Yanıt neden saklanamaz? Saklanabiliyorsa `null`.
 *
 * Yalnızca `200`; `Set-Cookie` taşımayan; `Cache-Control` içinde `no-store` / `private` / `no-cache`
 * bulunmayan; `Vary: *` olmayan; olay akışı (SSE) olmayan ve bildirilen uzunluğu sınırı aşmayan yanıtlar.
 */
export function cacheRejection(status: number, headers: HeaderLookup, maxEntryBytes: number): CacheRejection | null {
  if (status !== 200) return 'status';
  if (headers('set-cookie') !== null) return 'set-cookie';
  const directives = listedTokens(headers('cache-control')).map((directive) => trimOws(directive.split('=')[0]));
  if (directives.some((directive) => UNCACHEABLE_DIRECTIVES.has(directive))) return 'cache-control';
  if (varyHeaderNames(headers('vary')) === null) return 'vary';
  const mediaType = asciiLower(trimOws((headers('content-type') ?? '').split(';')[0]));
  if (mediaType === EVENT_STREAM_MEDIA_TYPE) return 'content-type';
  if (exceedsLimit(trimOws(headers('content-length') ?? ''), maxEntryBytes)) return 'content-length';
  return null;
}
