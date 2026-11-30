"""
Yanıt önbelleğinin çatıdan bağımsız kararları: anahtar, kimlik bilgisi kuralı, `Vary` eşleşmesi ve
"bu yanıt saklanabilir mi". TypeScript karşılığı `cache-policy.ts`; ikisi `test-vectors/cache-key.json`
ile aynı sonuca sabitlenir.
"""

import hashlib
import math
import re
from typing import Any, Callable, Iterable, List, Optional, Tuple
from urllib.parse import parse_qsl, quote

DEFAULT_CACHE_LIMIT = 500
DEFAULT_CACHE_TTL_SECONDS = 60.0
DEFAULT_MAX_ENTRY_BYTES = 1024 * 1024

# Başlık adına (küçük harf) göre değer döner; başlık yoksa `None`. Aynı adlı başlıklar ", " ile birleşir.
HeaderLookup = Callable[[str], Optional[str]]

# Bu yönergelerden birini taşıyan yanıt paylaşılan bir önbelleğe yazılmaz.
_UNCACHEABLE_DIRECTIVES = frozenset({"no-store", "private", "no-cache"})
_EVENT_STREAM_MEDIA_TYPE = "text/event-stream"
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]+")
_DIGITS = re.compile(r"[0-9]+")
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


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def assert_positive_number(value: Any, name: str) -> None:
    """Kurulumda doğrulama: geçersiz süre/sınır sessizce "sonsuz" ya da "sınırsız" anlamına gelmemeli."""
    if not _is_number(value) or not math.isfinite(value) or value <= 0:
        raise TypeError(f"[VibeShield] {name} must be a positive finite number")


def assert_positive_integer(value: Any, name: str) -> None:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise TypeError(f"[VibeShield] {name} must be a positive integer")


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


def credential_digest(authorization: Optional[str], cookie: Optional[str]) -> str:
    """`Authorization` ve `Cookie` değerlerinin özeti; ham değerler anahtara ya da belleğe yazılmaz."""
    def part(name: str, value: Optional[str]) -> str:
        return name if value is None else f"{name}={_encode(value)}"

    return _sha256_hex(f"{part('authorization', authorization)}&{part('cookie', cookie)}")


def request_cache_key(base_key: Callable[[], Any], headers: HeaderLookup, vary_by_credentials: bool) -> Optional[str]:
    """
    İsteğin önbellek anahtarı; `None` ise istek ne önbellekten yanıtlanır ne de önbelleğe yazılır.

    - `Authorization` ya da `Cookie` taşıyan istek varsayılan olarak önbelleğe hiç girmez (özel
      `key_generator` olsa bile): kimliğe özel yanıt başka bir kullanıcıya sunulamaz.
    - `vary_by_credentials` açıkken anahtara kimlik bilgilerinin özeti eklenir.
    - Fırlatan ya da boş/metin olmayan anahtar üreten `key_generator`: istek önbelleğe alınmaz.
    """
    authorization = headers("authorization")
    cookie = headers("cookie")
    has_credentials = authorization is not None or cookie is not None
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
    return f"{base}#{credential_digest(authorization, cookie) if has_credentials else '-'}"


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
    lookup = headers or _no_headers
    parts = []
    for name in names:
        value = lookup(name)
        parts.append(name if value is None else f"{name}={_encode(value)}")
    return _sha256_hex("&".join(parts))


def _exceeds_limit(declared_length: str, limit: int) -> bool:
    if not _DIGITS.fullmatch(declared_length):
        return False
    significant = declared_length.lstrip("0")
    return len(significant) > _MAX_LENGTH_DIGITS or int(significant or "0") > limit


def cache_rejection(status: int, headers: HeaderLookup, max_entry_bytes: int) -> Optional[str]:
    """
    Yanıt neden saklanamaz? Saklanabiliyorsa `None`.

    Yalnızca `200`; `Set-Cookie` taşımayan; `Cache-Control` içinde `no-store` / `private` / `no-cache`
    bulunmayan; `Vary: *` olmayan; olay akışı (SSE) olmayan ve bildirilen uzunluğu sınırı aşmayan yanıtlar.
    """
    if status != 200:
        return "status"
    if headers("set-cookie") is not None:
        return "set-cookie"
    directives = (directive.split("=")[0].strip(_OWS) for directive in _listed_tokens(headers("cache-control")))
    if any(directive in _UNCACHEABLE_DIRECTIVES for directive in directives):
        return "cache-control"
    if vary_header_names(headers("vary")) is None:
        return "vary"
    media = _ascii_lower((headers("content-type") or "").split(";")[0].strip(_OWS))
    if media == _EVENT_STREAM_MEDIA_TYPE:
        return "content-type"
    if _exceeds_limit((headers("content-length") or "").strip(_OWS), max_entry_bytes):
        return "content-length"
    return None


def header_lookup(headers: Iterable[Tuple[Any, Any]]) -> HeaderLookup:
    """
    `(ad, değer)` listesinden (ASGI bayt ya da WSGI metin) bir `HeaderLookup` kurar. Adlar büyük/küçük
    harfe duyarsızdır; aynı adlı başlıkların değerleri ", " ile birleşir.
    """
    def text(value: Any) -> str:
        # latin-1 her baytı çözer: bozuk başlık baytları istisna fırlatamaz.
        return value.decode("latin-1") if isinstance(value, bytes) else str(value)

    values: dict = {}
    for name, value in headers:
        values.setdefault(_ascii_lower(text(name)), []).append(text(value))
    joined = {name: ", ".join(items) for name, items in values.items()}
    return joined.get
