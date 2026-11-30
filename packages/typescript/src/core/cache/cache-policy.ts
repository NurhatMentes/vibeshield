import { createHash } from 'node:crypto';

/**
 * Yanıt önbelleğinin çatıdan bağımsız kararları: anahtar, kimlik bilgisi kuralı, `Vary` eşleşmesi ve
 * "bu yanıt saklanabilir mi". Python karşılığı `cache_policy.py`; ikisi `test-vectors/cache-key.json`
 * ile aynı sonuca sabitlenir.
 */

export const DEFAULT_CACHE_LIMIT = 500;
export const DEFAULT_CACHE_TTL_SECONDS = 60;
export const DEFAULT_MAX_ENTRY_BYTES = 1024 * 1024;
/** Bir yıl: daha uzun süre bir yapılandırma hatasıdır (ve çok büyük değerler sonsuz son tarih üretir). */
export const MAX_CACHE_TTL_SECONDS = 365 * 24 * 60 * 60;

/**
 * Kimlik bilgisi taşıyabilen istek başlıkları. Bunlardan birini taşıyan istek varsayılan olarak
 * önbelleğe girmez; `varyByCredentials` açıkken hepsinin özeti anahtara eklenir.
 */
export const DEFAULT_CREDENTIAL_HEADERS: readonly string[] = [
  'authorization',
  'cookie',
  'proxy-authorization',
  'x-api-key',
  'x-auth-token',
  'x-csrf-token',
];

/** Başlık adına göre değer döner; başlık yoksa `null`. Aynı adlı birden çok başlık `", "` ile birleşir. */
export type HeaderLookup = (name: string) => string | null;

const NO_HEADERS: HeaderLookup = () => null;

/** Bu yönergelerden birini taşıyan yanıt paylaşılan bir önbelleğe yazılmaz. */
const UNCACHEABLE_DIRECTIVES: ReadonlySet<string> = new Set(['no-store', 'private', 'no-cache', 'must-revalidate', 'proxy-revalidate']);
/** Tazelik süresi yönergeleri: değeri sıfır ya da geçersizse yanıt zaten bayattır. */
const FRESHNESS_DIRECTIVES: ReadonlySet<string> = new Set(['max-age', 's-maxage']);
/**
 * Koşullu ve aralık istekleri tam bir 200 ile yanıtlanamaz (304 / 206 beklenir); önbelleğe uğramazlar.
 */
const BYPASS_REQUEST_HEADERS: readonly string[] = ['range', 'if-range', 'if-none-match', 'if-modified-since', 'if-match', 'if-unmodified-since'];
/** Saklama kararını etkileyen yanıt başlıkları (yakalama anı ile yazma anı arasında değişmemeli). */
export const REJECTION_HEADERS: readonly string[] = ['set-cookie', 'cache-control', 'pragma', 'expires', 'vary', 'content-type', 'content-length'];

const EVENT_STREAM_MEDIA_TYPE = 'text/event-stream';
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
const DIGITS = /^[0-9]+$/;
const ZEROS = /^0+$/;
/** Bundan uzun (baştaki sıfırlar hariç) bir uzunluk her sınırın üstündedir; sayıya çevrilmeden reddedilir. */
const MAX_LENGTH_DIGITS = 15;
/** Yalnızca IMF-fixdate (RFC 9110) kabul edilir; iki dilin esnek tarih ayrıştırıcıları birbirinden farklıdır. */
const IMF_FIXDATE = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) (Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT$/;
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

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
export function assertPositiveInteger(value: unknown, name: string): asserts value is number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) {
    throw new TypeError(`[VibeShield] ${name} must be a positive integer`);
  }
}

/** Süre: pozitif, sonlu ve en çok bir yıl (saniye). Daha büyüğü sonlu bir son tarih vermeyebilir. */
export function assertCacheTtl(value: unknown, name: string): asserts value is number {
  if (typeof value !== 'number' || !(value > 0 && value <= MAX_CACHE_TTL_SECONDS)) {
    throw new TypeError(`[VibeShield] ${name} must be a positive number of seconds, at most ${MAX_CACHE_TTL_SECONDS} (one year)`);
  }
}

/**
 * Kimlik bilgisi başlık listesini doğrular ve küçük harfli, tekil, sıralı biçime getirir.
 * Boş liste kuralı sessizce kapatırdı; reddedilir.
 */
export function normalizeCredentialHeaders(value: unknown, name: string): string[] {
  const invalid = () => new TypeError(`[VibeShield] ${name} must be a non-empty list of HTTP header names`);
  if (!Array.isArray(value) || value.length === 0) throw invalid();
  const names = value.map((item) => {
    if (typeof item !== 'string') throw invalid();
    const lowered = asciiLower(item);
    if (!HEADER_NAME.test(lowered)) throw invalid();
    return lowered;
  });
  return Array.from(new Set(names)).sort();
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

/**
 * Adı verilen başlıkların özeti: `ad=değer` (değer yüzde-kodlu) parçaları `&` ile birleşir, olmayan
 * başlık yalnızca adıyla yazılır. Kodlama sayesinde bir değer başka bir başlığın sınırını taklit edemez.
 */
function headerDigest(names: readonly string[], headers: HeaderLookup): string {
  const parts = names.map((name) => {
    const value = headers(name);
    return value === null ? name : `${name}=${encodeURIComponent(value)}`;
  });
  return sha256Hex(parts.join('&'));
}

/**
 * Kimlik bilgisi başlıklarının (küçük harfli, sıralı adlar) özeti; ham değerler anahtara ya da
 * belleğe yazılmaz.
 */
export function credentialDigest(names: readonly string[], headers: HeaderLookup): string {
  return headerDigest(names, headers);
}

export interface CacheKeyRequest {
  /** Temel anahtarı üretir (varsayılan ya da kullanıcının `keyGenerator` işlevi). Fırlatabilir. */
  baseKey: () => unknown;
  headers: HeaderLookup;
  varyByCredentials: boolean;
  /** Küçük harfli, sıralı adlar (`normalizeCredentialHeaders`); verilmezse varsayılan liste. */
  credentialHeaders?: readonly string[];
}

/** İstek gövde taşıyor mu? (`Transfer-Encoding` ya da sıfırdan farklı / sayı olmayan `Content-Length`.) */
function declaresBody(headers: HeaderLookup): boolean {
  if (headers('transfer-encoding') !== null) return true;
  const length = headers('content-length');
  if (length === null) return false;
  const digits = trimOws(length);
  return digits !== '' && !ZEROS.test(digits);
}

/**
 * İsteğin önbellek anahtarı; `null` ise istek ne önbellekten yanıtlanır ne de önbelleğe yazılır.
 *
 * - Koşullu / aralık istekleri (`Range`, `If-None-Match` ...) ve gövde taşıyan istekler önbelleğe
 *   uğramaz: ilki tam bir 200 ile yanıtlanamaz, ikincisi gövde doğrulamasından geçmek zorundadır.
 * - Kimlik bilgisi başlığı taşıyan istek varsayılan olarak önbelleğe hiç girmez (özel `keyGenerator`
 *   olsa bile): kimliğe özel yanıt başka bir kullanıcıya sunulamaz.
 * - `varyByCredentials` açıkken anahtara kimlik bilgisi başlıklarının özeti eklenir.
 * - Fırlatan ya da boş/metin olmayan anahtar üreten `keyGenerator`: istek önbelleğe alınmaz.
 */
export function requestCacheKey(request: CacheKeyRequest): string | null {
  const { headers } = request;
  if (BYPASS_REQUEST_HEADERS.some((name) => headers(name) !== null) || declaresBody(headers)) return null;

  const credentialHeaders = request.credentialHeaders ?? DEFAULT_CREDENTIAL_HEADERS;
  const hasCredentials = credentialHeaders.some((name) => headers(name) !== null);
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
  return `${base}#${hasCredentials ? credentialDigest(credentialHeaders, headers) : '-'}`;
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
  return headerDigest(names, headers);
}

function exceedsLimit(declaredLength: string, limit: number): boolean {
  if (!DIGITS.test(declaredLength)) return false;
  const significant = declaredLength.replace(/^0+/, '');
  return significant.length > MAX_LENGTH_DIGITS || Number(significant) > limit;
}

/** 1970-01-01'den bu yana gün sayısı (proleptik Gregoryen takvim); tamsayı aritmetiği iki dilde aynıdır. */
function daysFromCivil(year: number, month: number, day: number): number {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yearOfEra = y - era * 400;
  const dayOfYear = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  const dayOfEra = yearOfEra * 365 + Math.floor(yearOfEra / 4) - Math.floor(yearOfEra / 100) + dayOfYear;
  return era * 146097 + dayOfEra - 719468;
}

/** IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) -> epoch milisaniye; başka her biçim `null`. */
export function parseHttpDate(value: string): number | null {
  const match = IMF_FIXDATE.exec(trimOws(value));
  if (!match) return null;
  const [day, year, hour, minute, second] = [match[1], match[3], match[4], match[5], match[6]].map(Number);
  if (day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60) return null;
  const days = daysFromCivil(year, MONTHS.indexOf(match[2]) + 1, day);
  return (days * 86400 + hour * 3600 + minute * 60 + second) * 1000;
}

/** `ad=değer` yönergesinin değeri: OWS ve çevreleyen çift tırnaklar atılır; `=` yoksa `null`. */
function directiveValue(directive: string): string | null {
  const at = directive.indexOf('=');
  if (at === -1) return null;
  let value = trimOws(directive.slice(at + 1));
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1);
  return value;
}

export type CacheRejection = 'status' | 'set-cookie' | 'cache-control' | 'pragma' | 'expires' | 'vary' | 'content-type' | 'content-length';

/**
 * Yanıt neden saklanamaz? Saklanabiliyorsa `null`.
 *
 * Yalnızca `200`; `Set-Cookie` taşımayan; `Cache-Control` içinde `no-store` / `private` / `no-cache` /
 * `must-revalidate` / `proxy-revalidate` ya da sıfır (veya geçersiz) `max-age` / `s-maxage` bulunmayan;
 * `Pragma: no-cache` olmayan; `Expires` tarihi geçmemiş (tazelik süresi `max-age` ile verilmediyse);
 * `Vary: *` olmayan; olay akışı (SSE) olmayan ve bildirilen uzunluğu sınırı aşmayan yanıtlar.
 *
 * `nowMs`: `Expires` karşılaştırması için duvar saati (epoch milisaniye).
 */
export function cacheRejection(
  status: number,
  headers: HeaderLookup,
  maxEntryBytes: number,
  nowMs: number = Date.now()
): CacheRejection | null {
  if (status !== 200) return 'status';
  if (headers('set-cookie') !== null) return 'set-cookie';

  let hasFreshness = false;
  for (const directive of listedTokens(headers('cache-control'))) {
    const name = trimOws(directive.split('=')[0]);
    if (UNCACHEABLE_DIRECTIVES.has(name)) return 'cache-control';
    if (FRESHNESS_DIRECTIVES.has(name)) {
      hasFreshness = true;
      const value = directiveValue(directive);
      if (value === null || !DIGITS.test(value) || ZEROS.test(value)) return 'cache-control';
    }
  }
  if (listedTokens(headers('pragma')).some((directive) => trimOws(directive.split('=')[0]) === 'no-cache')) return 'pragma';

  const expires = headers('expires');
  if (expires !== null && !hasFreshness) {
    // `max-age` varsa `Expires` yok sayılır (RFC 9111); yoksa geçmiş ya da okunamayan tarih bayat demektir.
    const expiresAt = parseHttpDate(expires);
    if (expiresAt === null || expiresAt <= nowMs) return 'expires';
  }

  if (varyHeaderNames(headers('vary')) === null) return 'vary';
  const mediaType = asciiLower(trimOws((headers('content-type') ?? '').split(';')[0]));
  if (mediaType === EVENT_STREAM_MEDIA_TYPE) return 'content-type';
  if (exceedsLimit(trimOws(headers('content-length') ?? ''), maxEntryBytes)) return 'content-length';
  return null;
}
