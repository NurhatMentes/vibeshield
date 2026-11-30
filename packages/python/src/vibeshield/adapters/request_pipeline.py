"""
ASGI ve WSGI ara katmanlarının ortak, çatıdan bağımsız istek/yanıt adımları.

Her adım burada bir kez yazılır; `middleware.py` içindeki sınıflar yalnızca kendi protokollerinin
okuma/yazma ayrıntılarını bilir.

Fail-closed ilkeleri:
- Temizlenemeyen ya da doğrulanamayan gövde uygulamaya İLETİLMEZ (400).
- multipart ve `{` / `[` ile başlamayan diğer gövdeler (ikili veri) okunmadan, bayt bayt aynen geçer;
  JSON, form ve JSON gibi başlayan gövdeler belleğe alınıp temizlenir.
- Şema tanımlıyken JSON olmayan gövde reddedilir.
"""

import json
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple
from urllib.parse import parse_qsl, urlencode

from ..core.cache.cache import VibeShieldCache
from ..core.errors.errors import handle_exception
from ..core.errors.audit_log import end_audit_timer, log_audit, log_performance_warning, start_audit_timer
from ..core.validation.request_validation import (
    INVALID_JSON_BODY,
    JsonBody,
    assert_valid_source_schemas,
    is_json_content_type,
    media_type,
    parse_json_strict,
    read_json_body,
    validate_query_pairs,
    validate_sources,
    validation_error_body,
)
from ..core.sanitization.sanitizer import VibeShieldSanitizationError, sanitize, sanitize_query_pairs
from ..core.crypto.crypto import process_crypto_fields

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024

# Uygulamanın imza doğrulaması için ham gövdeye ulaştığı anahtar (ASGI `scope`, WSGI `environ`).
RAW_BODY_KEY = "vibeshield.raw_body"

# Global cache instance
global_cache = VibeShieldCache()

_FORM_MEDIA_TYPE = "application/x-www-form-urlencoded"
_EVENT_STREAM_MEDIA_TYPE = "text/event-stream"

# Gövde nasıl ele alınır?
BUFFER = "buffer"   # JSON / form: belleğe alınır ve işlenir
PEEK = "peek"       # diğer tipler: ilk anlamlı bayta bakılır; `{` / `[` ise belleğe alınır
STREAM = "stream"   # multipart (ve şema varken JSON olmayan her şey): okunmadan akar

# JSON metninin başında anlam taşımayan baytlar: bir BOM, ardından boşluklar ve UTF-16/32 dolgu sıfırları.
_BYTE_ORDER_MARKS = (b"\xef\xbb\xbf", b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")
_JSON_LEADING_BYTES = b" \t\r\n\x00"


class RequestRejected(Exception):
    """İstek uygulamaya iletilmeden bu durum kodu ve JSON gövdesiyle yanıtlanır."""

    def __init__(self, status: int, payload: Dict[str, Any]):
        super().__init__(payload.get("message", ""))
        self.status = status
        self.payload = payload


def _bad_request(message: str, errors: Optional[List[Dict[str, Any]]] = None) -> RequestRejected:
    return RequestRejected(400, validation_error_body(errors or [], message))


def _payload_too_large(limit: int) -> RequestRejected:
    return RequestRejected(413, {
        "status": "error",
        "error": "Payload Too Large",
        "message": f"Request body exceeds the limit of {limit} bytes",
        "errors": [],
    })


class MiddlewareOptions:
    """Ara katman seçenekleri; kurulumda bir kez doğrulanır, böylece hatalar istek anına kalmaz."""

    def __init__(
        self,
        cache_enabled: bool = False,
        cache_ttl: float = 60.0,
        key_generator: Optional[Callable[[Dict[str, str]], str]] = None,
        crypto_secret: Optional[str] = None,
        crypto_fields: Optional[List[str]] = None,
        validation_schema: Optional[Dict[str, Any]] = None,
        logging: Optional[Mapping[str, Any]] = None,
        query_schema: Optional[Dict[str, Any]] = None,
        max_body_bytes: Optional[int] = DEFAULT_MAX_BODY_BYTES,
    ):
        if logging is not None and not isinstance(logging, Mapping):
            raise TypeError('logging must be a dict such as {"audit": True, "performance_threshold_ms": 200}')
        if max_body_bytes is not None and (
            isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0
        ):
            raise TypeError("max_body_bytes must be a positive integer or None (no limit)")
        assert_valid_source_schemas({"body": validation_schema, "query": query_schema})
        if crypto_fields and not (isinstance(crypto_secret, str) and crypto_secret):
            # Anahtarsız alan listesi alanları sessizce düz metin bırakırdı.
            raise TypeError("crypto_fields is set but crypto_secret is not a non-empty str")

        self.cache_enabled = cache_enabled
        self.cache_ttl = cache_ttl
        self.key_generator = key_generator
        self.crypto_secret = crypto_secret
        self.crypto_fields = crypto_fields or []
        self.validation_schema = validation_schema
        self.query_schema = query_schema
        self.logging = logging
        self.max_body_bytes = max_body_bytes

    @property
    def crypto_active(self) -> bool:
        return bool(self.crypto_secret and self.crypto_fields)

    def exceeds_limit(self, size: int) -> bool:
        return self.max_body_bytes is not None and size > self.max_body_bytes

    def check_body_size(self, size: int) -> None:
        if self.exceeds_limit(size):
            raise _payload_too_large(self.max_body_bytes)


# ---------------------------------------------------------------------------
# İstek tarafı
# ---------------------------------------------------------------------------

def parse_content_length(value: Optional[str]) -> Optional[int]:
    """Sayısal olmayan Content-Length 400'dür; başlık yoksa `None` döner."""
    if value is None or value == "":
        return None
    text = value.strip()
    if not text.isascii() or not text.isdigit():
        raise _bad_request("Invalid Content-Length header")
    return int(text)


def decode_query_string(raw: bytes) -> str:
    """Geçerli UTF-8 olmayan ham sorgu baytları 400'dür (istisna maskelemeden kaçamaz)."""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _bad_request("Malformed query string") from None


def decode_wsgi_text(value: str) -> str:
    """
    WSGI metinleri (PEP 3333) baytların latin-1 görünümüdür: `é` iki karakter (`Ã©`) olarak gelir.
    Asıl UTF-8 metne çevrilir; geçerli UTF-8 değilse 400.
    """
    try:
        return decode_query_string(value.encode("latin-1"))
    except UnicodeEncodeError:
        # latin-1 dışı karakter taşıyan değer zaten çözülmüş metindir (sınama ortamları).
        return value


def encode_wsgi_text(value: str) -> str:
    """`decode_wsgi_text` işleminin tersi: metni WSGI'nin beklediği latin-1 görünümüne çevirir."""
    return value.encode("utf-8").decode("latin-1")


def reject_ambiguous_framing(content_length: Optional[int], transfer_encoding: Optional[str]) -> None:
    """
    Hem Content-Length hem `Transfer-Encoding: chunked` taşıyan istek reddedilir: hangisinin geçerli
    olduğu katmandan katmana değişir (istek kaçakçılığı); ara katman bir uzunluğa, çatı ötekine bakarsa
    gövde işlenmeden geçer.
    """
    if content_length is not None and transfer_encoding and "chunked" in transfer_encoding.lower():
        raise _bad_request("Content-Length and Transfer-Encoding: chunked cannot be combined")


def looks_like_json(prefix: bytes) -> Optional[bool]:
    """
    İlk anlamlı bayt `{` ya da `[` mi? Henüz yalnızca boşluk/BOM görüldüyse `None` döner
    (karar için daha fazla veri gerekir).
    """
    for mark in _BYTE_ORDER_MARKS:
        if prefix.startswith(mark):
            prefix = prefix[len(mark):]
            break
    stripped = prefix.lstrip(_JSON_LEADING_BYTES)
    if not stripped:
        return None
    return stripped[:1] in (b"{", b"[")


def _query_pairs_of(validated: Dict[str, Any]) -> List[Tuple[str, str]]:
    pairs = []
    for key, value in validated.items():
        for item in value if isinstance(value, list) else [value]:
            if item is None:
                continue
            if isinstance(item, bool):
                item = "true" if item else "false"
            pairs.append((key, str(item)))
    return pairs


def process_query(query_string: str, options: MiddlewareOptions) -> str:
    """
    Sorgu dizesini temizler ve `query_schema` varsa doğrular. Şema tanımlıyken uygulamaya yalnızca
    şemadaki parametreler ulaşır. Hiçbir şey değişmediyse özgün metin aynen döner.
    """
    if not query_string and options.query_schema is None:
        return query_string
    pairs = parse_qsl(query_string, keep_blank_values=True)
    sanitized = sanitize_query_pairs(pairs)

    if options.query_schema is not None:
        result = validate_query_pairs(sanitized, options.query_schema)
        if not result["valid"]:
            raise _bad_request_from("query", result["errors"])
        return urlencode(_query_pairs_of(result["sanitized_data"]))

    return query_string if sanitized == pairs else urlencode(sanitized)


def _bad_request_from(source: str, errors: List[Dict[str, Any]]) -> RequestRejected:
    return RequestRejected(400, validation_error_body({"source": source, **error} for error in errors))


def body_strategy(content_type: Optional[str], options: MiddlewareOptions) -> str:
    """
    Gövdenin nasıl ele alınacağını seçer.

    - JSON bildirilen gövdeler ve formlar belleğe alınır (`BUFFER`).
    - Şema tanımlıyken başka hiçbir tip kabul edilmez; okunmadan reddedilir (`STREAM` + denetim).
    - multipart okunmadan akar (`STREAM`).
    - Geri kalan her tipte ilk anlamlı bayta bakılır (`PEEK`): çatılar `request.json()` /
      `get_json(force=True)` ile içerik tipine bakmadan JSON ayrıştırabildiği için `{` ya da `[`
      ile başlayan gövde belleğe alınıp temizlenir; diğerleri bayt bayt akmaya devam eder.
    """
    if is_json_content_type(content_type):
        return BUFFER
    if options.validation_schema is not None:
        return STREAM
    kind = media_type(content_type)
    if kind == _FORM_MEDIA_TYPE:
        return BUFFER
    if kind.startswith("multipart/"):
        return STREAM
    return PEEK


def is_cacheable_content_type(content_type: Optional[str]) -> bool:
    """Olay akışları (SSE) bitmeyen yanıtlardır; asla önbelleğe alınmaz."""
    return media_type(content_type) != _EVENT_STREAM_MEDIA_TYPE


def headers_as(headers: List[Tuple[Any, Any]], as_bytes: bool) -> List[Tuple[Any, Any]]:
    """Önbellekteki başlıkları protokolün beklediği türe çevirir (ASGI bayt, WSGI metin)."""
    def convert(value: Any) -> Any:
        if as_bytes:
            return value if isinstance(value, bytes) else str(value).encode("latin-1")
        return value.decode("latin-1") if isinstance(value, bytes) else str(value)

    return [(convert(name), convert(value)) for name, value in headers]


def check_unbuffered_body(method: str, content_type: Optional[str], has_body: bool, options: MiddlewareOptions) -> None:
    """Belleğe alınmayan (JSON olmayan) gövde, şema tanımlıysa reddedilir."""
    if options.validation_schema is None:
        return
    body = read_json_body(method, content_type, b"\x00" if has_body else b"", options.validation_schema)
    if body.kind == "invalid":
        raise _bad_request_from("body", [{"field": "", "message": body.message}])


def _sanitize_form(raw: bytes) -> bytes:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _bad_request("Malformed form body") from None
    pairs = parse_qsl(text, keep_blank_values=True)
    sanitized = sanitize_query_pairs(pairs)
    return raw if sanitized == pairs else urlencode(sanitized).encode("utf-8")


def _read_unvalidated_json(raw: bytes, content_type: Optional[str]) -> Optional[JsonBody]:
    """Şema yokken: JSON içerik tipi bozuksa reddedilir; JSON bildirilmemiş gövde JSON değilse aynen geçer."""
    declared_json = is_json_content_type(content_type)
    try:
        data, duplicates = parse_json_strict(raw)
    except ValueError:
        if declared_json:
            raise _bad_request_from("body", [{"field": "", "message": INVALID_JSON_BODY}]) from None
        return None
    if not declared_json and not isinstance(data, (dict, list)):
        return None
    return JsonBody("json", data=data, has_duplicate_keys=duplicates)


def process_body(raw: bytes, content_type: Optional[str], method: str, options: MiddlewareOptions) -> bytes:
    """
    Belleğe alınmış gövdeyi işler: temizle -> doğrula -> şifrele. Uygulamaya iletilecek baytları
    döner; hiçbir şey değişmediyse özgün baytlar aynen döner (imzalar geçerli kalır).
    Hata durumunda `RequestRejected` fırlatır; temizlenmemiş gövde asla iletilmez.
    """
    schema = options.validation_schema
    if schema is not None:
        body: Optional[JsonBody] = read_json_body(method, content_type, raw, schema)
        if body.kind == "absent":
            return raw
        if body.kind == "invalid":
            raise _bad_request_from("body", [{"field": "", "message": body.message}])
    else:
        if not raw:
            return raw
        if media_type(content_type) == _FORM_MEDIA_TYPE:
            return _sanitize_form(raw)
        body = _read_unvalidated_json(raw, content_type)
        if body is None:
            return raw

    try:
        clean = sanitize(body.data)
    except VibeShieldSanitizationError as error:
        raise _bad_request(str(error)) from None

    if schema is not None:
        # Önce temizle, sonra doğrula: şema, uygulamanın göreceği veriye uygulanır.
        errors, validated = validate_sources({"body": schema}, {"body": JsonBody("json", data=clean)})
        if errors:
            raise RequestRejected(400, validation_error_body(errors))
        clean = validated["body"]

    changed = body.has_duplicate_keys or clean != body.data
    try:
        if options.crypto_active:
            clean = process_crypto_fields(clean, options.crypto_fields, True, options.crypto_secret)
            changed = True
        if not changed:
            return raw
        return json.dumps(clean, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except VibeShieldSanitizationError as error:
        raise _bad_request(str(error)) from None
    except UnicodeEncodeError:
        # Eşi olmayan vekil kod noktası (`"\ud800"`): UTF-8 olarak yazılamaz (ne şifrelenebilir ne de
        # yeniden yazılabilir); geçerli metin değildir.
        raise _bad_request_from("body", [{"field": "", "message": INVALID_JSON_BODY}]) from None


# ---------------------------------------------------------------------------
# Yanıt tarafı
# ---------------------------------------------------------------------------

def json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload).encode("utf-8")


def masked_error_body(error: BaseException) -> bytes:
    """Hatayı (temizlenmiş iz ile) loglar ve istemciye gidecek maskeli gövdeyi döner."""
    masked_payload, _tracking_id = handle_exception(error)
    return json_bytes(masked_payload)


def rejection_for(error: BaseException) -> Optional[RequestRejected]:
    """Uygulama içinden yükselen, istemci kaynaklı hatalar (ör. temizlenemeyen rota parametresi)."""
    if isinstance(error, RequestRejected):
        return error
    if isinstance(error, VibeShieldSanitizationError):
        return _bad_request(str(error))
    return None


def decrypt_json_response(body: bytes, content_type: Optional[str], options: MiddlewareOptions) -> Optional[bytes]:
    """Şifreli alanları çözer; yanıt JSON değilse ya da çözülemiyorsa `None` döner (gövde aynen kalır)."""
    if not options.crypto_active or not is_json_content_type(content_type):
        return None
    try:
        data = json.loads(body.decode("utf-8"))
        decrypted = process_crypto_fields(data, options.crypto_fields, False, options.crypto_secret)
        return json.dumps(decrypted).encode("utf-8")
    except Exception:
        return None


def with_content_length(headers: List[Tuple[Any, Any]], length: int) -> List[Tuple[Any, Any]]:
    """`content-length` başlığını yeni uzunlukla değiştirir (ASGI bayt, WSGI metin başlıkları)."""
    result = []
    for name, value in headers:
        if name.lower() in (b"content-length", "content-length"):
            value = str(length).encode("ascii") if isinstance(value, bytes) else str(length)
        result.append((name, value))
    return result


def default_key_generator(method: str, path: str, query_string: str) -> str:
    """Sort query parameters alphabetically for consistent cache keys."""
    if not query_string:
        return f"{method}:{path}"
    pairs = parse_qsl(query_string, keep_blank_values=True)
    sorted_pairs = sorted(pairs, key=lambda x: (x[0], x[1]))
    sorted_params = "&".join(f"{k}={v}" for k, v in sorted_pairs)
    return f"{method}:{path}?{sorted_params}"


def cache_key_for(options: MiddlewareOptions, method: str, path: str, query_string: str) -> Optional[str]:
    """Yalnızca önbellek açıkken ve GET isteklerinde anahtar üretir."""
    if not options.cache_enabled or method != "GET":
        return None
    if options.key_generator:
        try:
            return options.key_generator({"method": method, "path": path, "query_string": query_string})
        except Exception:
            pass
    return default_key_generator(method, path, query_string)


class AuditLog:
    """Bir isteğin denetim/performans kaydı; `logging` seçeneği yoksa hiçbir şey yapmaz."""

    def __init__(self, options: MiddlewareOptions, method: str, path: str):
        self._logging = options.logging
        self._method = method
        self._path = path
        self._started = start_audit_timer() if self._logging else None

    def record(self, status: int, check_threshold: bool = True) -> None:
        if not self._logging or self._started is None:
            return
        duration_ms = end_audit_timer(self._started)
        if self._logging.get("audit"):
            log_audit(self._method, self._path, status, duration_ms)
        threshold = self._logging.get("performance_threshold_ms")
        if check_threshold and threshold and duration_ms > threshold:
            log_performance_warning(self._method, self._path, duration_ms, threshold)
