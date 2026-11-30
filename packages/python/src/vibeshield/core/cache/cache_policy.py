"""
Yanıt önbelleğinin çatıdan bağımsız kararları: anahtar, kimlik bilgisi kuralı, `Vary` eşleşmesi ve
"bu yanıt saklanabilir mi". TypeScript karşılığı `cache-policy.ts`; ikisi `test-vectors/cache-key.json`
ile aynı sonuca sabitlenir.
"""

import hashlib
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote

DEFAULT_CACHE_LIMIT = 500
DEFAULT_CACHE_TTL_SECONDS = 60.0
DEFAULT_MAX_ENTRY_BYTES = 1024 * 1024
# Bir yıl: daha uzun süre bir yapılandırma hatasıdır (ve çok büyük değerler sonsuz son tarih üretir).
MAX_CACHE_TTL_SECONDS = 365 * 24 * 60 * 60

# Kimlik bilgisi taşıyabilen istek başlıkları. Bunlardan birini taşıyan istek varsayılan olarak
# önbelleğe girmez; `vary_by_credentials` açıkken hepsinin özeti anahtara eklenir.
DEFAULT_CREDENTIAL_HEADERS: Tuple[str, ...] = (
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
)

# Başlık adına (küçük harf) göre değer döner; başlık yoksa `None`. Aynı adlı başlıklar ", " ile birleşir.
HeaderLookup = Callable[[str], Optional[str]]

# Bu yönergelerden birini taşıyan yanıt paylaşılan bir önbelleğe yazılmaz.
_UNCACHEABLE_DIRECTIVES = frozenset({"no-store", "private", "no-cache", "must-revalidate", "proxy-revalidate"})
# Tazelik süresi yönergeleri: değeri sıfır ya da geçersizse yanıt zaten bayattır.
_FRESHNESS_DIRECTIVES = frozenset({"max-age", "s-maxage"})
# Koşullu ve aralık istekleri tam bir 200 ile yanıtlanamaz (304 / 206 beklenir); önbelleğe uğramazlar.
_BYPASS_REQUEST_HEADERS = ("range", "if-range", "if-none-match", "if-modified-since", "if-match", "if-unmodified-since")
# Saklama kararını etkileyen yanıt başlıkları.
REJECTION_HEADERS = ("set-cookie", "cache-control", "pragma", "expires", "vary", "content-type", "content-length")
_EVENT_STREAM_MEDIA_TYPE = "text/event-stream"
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")
_DIGITS = re.compile(r"[0-9]+")
_ZEROS = re.compile(r"0+")
# Yalnızca IMF-fixdate (RFC 9110) kabul edilir; iki dilin esnek tarih ayrıştırıcıları birbirinden farklıdır.
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
_IMF_FIXDATE = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), ([0-9]{2}) (" + "|".join(_MONTHS) + r") ([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) GMT"
)
# Bundan uzun (baştaki sıfırlar hariç) bir uzunluk her sınırın üstündedir; sayıya çevrilmeden reddedilir.
_MAX_LENGTH_DIGITS = 15
# `encodeURIComponent` ile aynı küme: harf, rakam ve `-_.!~*'()` dışındaki her şey yüzde-kodlanır.
_UNRESERVED = "!*'()"
_OWS = " \t"
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _no_headers(_name: str) -> Optional[str]:
    return None


def _encode(text: str) -> str:
    return quote(text, safe=_UNRESERVED)


def _ascii_lower(text: str) -> str:
    """Yalnızca ASCII harfleri küçültür: Unicode büyük/küçük harf kuralları dilden dile değişebilir."""
    return text.translate(_ASCII_LOWER)


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def assert_positive_integer(value: Any, name: str) -> None:
    """Kurulumda doğrulama: geçersiz süre/sınır sessizce "sonsuz" ya da "sınırsız" anlamına gelmemeli."""
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise TypeError(f"[VibeShield] {name} must be a positive integer")


def assert_cache_ttl(value: Any, name: str) -> None:
    """Süre: pozitif, sonlu ve en çok bir yıl (saniye). Daha büyüğü sonlu bir son tarih vermeyebilir."""
    is_number = isinstance(value, (int, float)) and not isinstance(value, bool)
    # Karşılaştırma NaN, sonsuz ve `float`a sığmayan tamsayılar için de güvenlidir (istisna fırlatmaz).
    if not is_number or not (0 < value <= MAX_CACHE_TTL_SECONDS):
        raise TypeError(f"[VibeShield] {name} must be a positive number of seconds, at most {MAX_CACHE_TTL_SECONDS} (one year)")


def normalize_credential_headers(value: Any, name: str) -> List[str]:
    """
    Kimlik bilgisi başlık listesini doğrular ve küçük harfli, tekil, sıralı biçime getirir.
    Boş liste kuralı sessizce kapatırdı; reddedilir.
    """
    invalid = TypeError(f"[VibeShield] {name} must be a non-empty list of HTTP header names")
    if not isinstance(value, (list, tuple)) or len(value) == 0:
        raise invalid
    names = []
    for item in value:
        if not isinstance(item, str) or not _HEADER_NAME.fullmatch(_ascii_lower(item)):
            raise invalid
        names.append(_ascii_lower(item))
    return sorted(set(names))


def build_cache_key(method: str, host: str, path: str, query: str) -> str:
    """
    Varsayılan anahtar: `METHOD:host:path?name=value&...`.

    Her parça yüzde-kodlanır, bu yüzden ayraçlar (`:`, `?`, `&`, `=`, `#`) yalnızca ayraç olarak görünür
    ve farklı istekler aynı anahtara düşemez (`?a=1%26b%3D2` ile `?a=1&b=2` ayrıdır). Parametreler
    ada göre sıralanır; aynı adlı parametreler geliş sırasını korur (`?x=1&x=2` ile `?x=2&x=1` ayrıdır).
    Kodlanamayan metin (eşi olmayan vekil kod noktası) `UnicodeEncodeError` fırlatır; çağıran isteği
    önbelleğe almaz.
    """
    pairs = [(_encode(name), _encode(value)) for name, value in parse_qsl(query, keep_blank_values=True)]
    # Kodlanmış adlar ASCII'dir: karşılaştırma her iki dilde aynı sırayı verir. `sort` kararlıdır.
    pairs.sort(key=lambda pair: pair[0])
    encoded_path = "/".join(_encode(segment) for segment in path.split("/"))
    encoded_query = "&".join(f"{name}={value}" for name, value in pairs)
    base = f"{_encode(method)}:{_encode(_ascii_lower(host))}:{encoded_path}"
    return f"{base}?{encoded_query}" if encoded_query else base


def _header_digest(names: Iterable[str], headers: HeaderLookup) -> str:
    """
    Adı verilen başlıkların özeti: `ad=değer` (değer yüzde-kodlu) parçaları `&` ile birleşir, olmayan
    başlık yalnızca adıyla yazılır. Kodlama sayesinde bir değer başka bir başlığın sınırını taklit edemez.
    """
    parts = []
    for name in names:
        value = headers(name)
        parts.append(name if value is None else f"{name}={_encode(value)}")
    return _sha256_hex("&".join(parts))


def credential_digest(names: Sequence[str], headers: HeaderLookup) -> str:
    """Kimlik bilgisi başlıklarının (küçük harfli, sıralı adlar) özeti; ham değerler anahtara ya da belleğe yazılmaz."""
    return _header_digest(names, headers)


def _declares_body(headers: HeaderLookup) -> bool:
    """İstek gövde taşıyor mu? (`Transfer-Encoding` ya da sıfırdan farklı / sayı olmayan `Content-Length`.)"""
    if headers("transfer-encoding") is not None:
        return True
    length = headers("content-length")
    if length is None:
        return False
    digits = length.strip(_OWS)
    return digits != "" and not _ZEROS.fullmatch(digits)


def request_cache_key(
    base_key: Callable[[], Any],
    headers: HeaderLookup,
    vary_by_credentials: bool,
    credential_headers: Sequence[str] = DEFAULT_CREDENTIAL_HEADERS,
) -> Optional[str]:
    """
    İsteğin önbellek anahtarı; `None` ise istek ne önbellekten yanıtlanır ne de önbelleğe yazılır.

    - Koşullu / aralık istekleri (`Range`, `If-None-Match` ...) ve gövde taşıyan istekler önbelleğe
      uğramaz: ilki tam bir 200 ile yanıtlanamaz, ikincisi gövde doğrulamasından geçmek zorundadır.
    - Kimlik bilgisi başlığı taşıyan istek varsayılan olarak önbelleğe hiç girmez (özel
      `key_generator` olsa bile): kimliğe özel yanıt başka bir kullanıcıya sunulamaz.
    - `vary_by_credentials` açıkken anahtara kimlik bilgisi başlıklarının özeti eklenir.
    - Fırlatan ya da boş/metin olmayan anahtar üreten `key_generator`: istek önbelleğe alınmaz.

    `credential_headers`: küçük harfli, sıralı adlar (`normalize_credential_headers`).
    """
    if any(headers(name) is not None for name in _BYPASS_REQUEST_HEADERS) or _declares_body(headers):
        return None

    has_credentials = any(headers(name) is not None for name in credential_headers)
    if has_credentials and not vary_by_credentials:
        return None

    try:
        base = base_key()
    except Exception:
        return None
    if not isinstance(base, str) or base == "":
        return None
    if not vary_by_credentials:
        return base
    # Sonek her zaman eklenir: kimliksiz bir isteğin anahtarı kimlikli bir anahtarla çakışamaz.
    return f"{base}#{credential_digest(credential_headers, headers) if has_credentials else '-'}"


def _listed_tokens(value: Optional[str]) -> List[str]:
    if value is None:
        return []
    tokens = (_ascii_lower(token.strip(_OWS)) for token in value.split(","))
    return [token for token in tokens if token != ""]


def vary_header_names(vary: Optional[str]) -> Optional[List[str]]:
    """`Vary` başlığındaki adlar (küçük harf, tekil, sıralı). `*` ya da geçersiz ad varsa `None`."""
    names = sorted(set(_listed_tokens(vary)))
    return names if all(name != "*" and _HEADER_NAME.fullmatch(name) for name in names) else None


def vary_signature(names: Iterable[str], headers: Optional[HeaderLookup] = None) -> str:
    """
    `Vary` ile adı geçen istek başlıklarının özeti. Saklanan yanıt yalnızca aynı özeti veren isteğe
    sunulur; ham başlık değerleri (ör. `Vary: Cookie`) bellekte tutulmaz.
    """
    return _header_digest(names, headers or _no_headers)


def _exceeds_limit(declared_length: str, limit: int) -> bool:
    if not _DIGITS.fullmatch(declared_length):
        return False
    significant = declared_length.lstrip("0")
    return len(significant) > _MAX_LENGTH_DIGITS or int(significant or "0") > limit


def _days_from_civil(year: int, month: int, day: int) -> int:
    """1970-01-01'den bu yana gün sayısı (proleptik Gregoryen takvim); tamsayı aritmetiği iki dilde aynıdır."""
    y = year - 1 if month <= 2 else year
    era = y // 400
    year_of_era = y - era * 400
    day_of_year = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    day_of_era = year_of_era * 365 + year_of_era // 4 - year_of_era // 100 + day_of_year
    return era * 146097 + day_of_era - 719468


def parse_http_date(value: str) -> Optional[int]:
    """IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) -> epoch milisaniye; başka her biçim `None`."""
    match = _IMF_FIXDATE.fullmatch(value.strip(_OWS))
    if not match:
        return None
    day, year, hour, minute, second = (int(match.group(index)) for index in (1, 3, 4, 5, 6))
    if day < 1 or day > 31 or hour > 23 or minute > 59 or second > 60:
        return None
    days = _days_from_civil(year, _MONTHS.index(match.group(2)) + 1, day)
    return (days * 86400 + hour * 3600 + minute * 60 + second) * 1000


def _directive_value(directive: str) -> Optional[str]:
    """`ad=değer` yönergesinin değeri: OWS ve çevreleyen çift tırnaklar atılır; `=` yoksa `None`."""
    name, separator, value = directive.partition("=")
    if not separator:
        return None
    value = value.strip(_OWS)
    if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    return value


def cache_rejection(status: int, headers: HeaderLookup, max_entry_bytes: int, now_ms: Optional[float] = None) -> Optional[str]:
    """
    Yanıt neden saklanamaz? Saklanabiliyorsa `None`.

    Yalnızca `200`; `Set-Cookie` taşımayan; `Cache-Control` içinde `no-store` / `private` / `no-cache` /
    `must-revalidate` / `proxy-revalidate` ya da sıfır (veya geçersiz) `max-age` / `s-maxage` bulunmayan;
    `Pragma: no-cache` olmayan; `Expires` tarihi geçmemiş (tazelik süresi `max-age` ile verilmediyse);
    `Vary: *` olmayan; olay akışı (SSE) olmayan ve bildirilen uzunluğu sınırı aşmayan yanıtlar.

    `now_ms`: `Expires` karşılaştırması için duvar saati (epoch milisaniye).
    """
    if status != 200:
        return "status"
    if headers("set-cookie") is not None:
        return "set-cookie"

    has_freshness = False
    for directive in _listed_tokens(headers("cache-control")):
        name = directive.split("=")[0].strip(_OWS)
        if name in _UNCACHEABLE_DIRECTIVES:
            return "cache-control"
        if name in _FRESHNESS_DIRECTIVES:
            has_freshness = True
            value = _directive_value(directive)
            if value is None or not _DIGITS.fullmatch(value) or _ZEROS.fullmatch(value):
                return "cache-control"
    if any(directive.split("=")[0].strip(_OWS) == "no-cache" for directive in _listed_tokens(headers("pragma"))):
        return "pragma"

    expires = headers("expires")
    if expires is not None and not has_freshness:
        # `max-age` varsa `Expires` yok sayılır (RFC 9111); yoksa geçmiş ya da okunamayan tarih bayat demektir.
        expires_at = parse_http_date(expires)
        if expires_at is None or expires_at <= (time.time() * 1000 if now_ms is None else now_ms):
            return "expires"

    if vary_header_names(headers("vary")) is None:
        return "vary"
    media = _ascii_lower((headers("content-type") or "").split(";")[0].strip(_OWS))
    if media == _EVENT_STREAM_MEDIA_TYPE:
        return "content-type"
    if _exceeds_limit((headers("content-length") or "").strip(_OWS), max_entry_bytes):
        return "content-length"
    return None


def header_map(headers: Iterable[Tuple[Any, Any]]) -> Dict[str, str]:
    """
    `(ad, değer)` listesinden (ASGI bayt ya da WSGI metin) küçük harfli adlarla bir sözlük kurar;
    aynı adlı başlıkların değerleri ", " ile birleşir.
    """
    def text(value: Any) -> str:
        # latin-1 her baytı çözer: bozuk başlık baytları istisna fırlatamaz.
        return value.decode("latin-1") if isinstance(value, bytes) else str(value)

    values: Dict[str, List[str]] = {}
    for name, value in headers:
        values.setdefault(_ascii_lower(text(name)), []).append(text(value))
    return {name: ", ".join(items) for name, items in values.items()}


def header_lookup(headers: Iterable[Tuple[Any, Any]]) -> HeaderLookup:
    """`header_map` üzerinden bir `HeaderLookup` (adlar küçük harfle sorulur)."""
    return header_map(headers).get
