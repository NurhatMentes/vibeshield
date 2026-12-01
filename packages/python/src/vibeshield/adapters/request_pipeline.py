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
import logging
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, urlencode

from ..core.cache.cache import CachedResponse, CacheReservation, VibeShieldCache
from ..core.cache.cache_policy import (
    DEFAULT_CACHE_LIMIT,
    DEFAULT_CACHE_TTL_SECONDS,
    DEFAULT_CREDENTIAL_HEADERS,
    DEFAULT_MAX_ENTRY_BYTES,
    assert_cache_ttl,
    assert_positive_integer,
    build_cache_key,
    cache_rejection,
    header_lookup,
    normalize_credential_headers,
    request_cache_key,
    vary_header_names,
)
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
from ..core.crypto.crypto import (
    BytesInput,
    FieldCryptoSettings,
    VibeShieldCryptoError,
    decrypt_json_text,
    encrypt_field_value,
    process_crypto_fields,
    resolve_field_crypto_settings,
)

DEFAULT_MAX_BODY_BYTES = 10 * 1024 * 1024
# Alan çözme için belleğe alınan JSON yanıtının üst sınırı.
DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024

_logger = logging.getLogger("VibeShield")

# Uygulamanın imza doğrulaması için ham gövdeye ulaştığı anahtar (ASGI `scope`, WSGI `environ`).
RAW_BODY_KEY = "vibeshield.raw_body"

# Açık paylaşım için süreç genelinde bir depo: paylaşması istenen her ara katmana `cache_store` olarak
# verilir. Hiçbir ara katman onu kendiliğinden kullanmaz.
global_cache = VibeShieldCache()

_FORM_MEDIA_TYPE = "application/x-www-form-urlencoded"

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
        cache_ttl: Optional[float] = None,
        key_generator: Optional[Callable[[Dict[str, str]], str]] = None,
        crypto_secret: Optional[BytesInput] = None,
        crypto_fields: Optional[List[str]] = None,
        validation_schema: Optional[Dict[str, Any]] = None,
        logging: Optional[Mapping[str, Any]] = None,
        query_schema: Optional[Dict[str, Any]] = None,
        max_body_bytes: Optional[int] = DEFAULT_MAX_BODY_BYTES,
        cache_limit: Optional[int] = None,
        vary_by_credentials: bool = False,
        max_entry_bytes: int = DEFAULT_MAX_ENTRY_BYTES,
        cache_store: Optional[VibeShieldCache] = None,
        credential_headers: Sequence[str] = DEFAULT_CREDENTIAL_HEADERS,
        crypto_allow_plaintext: bool = True,
        crypto_allow_legacy_ciphertext: bool = False,
        crypto_max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    ):
        if logging is not None and not isinstance(logging, Mapping):
            raise TypeError('logging must be a dict such as {"audit": True, "performance_threshold_ms": 200}')
        for key in logging or ():
            if key not in ("audit", "performance_threshold_ms"):
                raise TypeError(f"unknown logging option: {key}")
        if max_body_bytes is not None and (
            isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0
        ):
            raise TypeError("max_body_bytes must be a positive integer or None (no limit)")
        assert_valid_source_schemas({"body": validation_schema, "query": query_schema})
        self.crypto_settings = _resolve_crypto(
            crypto_secret, crypto_fields, crypto_allow_plaintext, crypto_allow_legacy_ciphertext
        )
        self.crypto_options = {
            "allow_plaintext": crypto_allow_plaintext,
            "allow_legacy_ciphertext": crypto_allow_legacy_ciphertext,
        }
        assert_positive_integer(crypto_max_response_bytes, "crypto_max_response_bytes")
        self.crypto_max_response_bytes = crypto_max_response_bytes

        self.cache = _resolve_cache(cache_enabled, cache_ttl, cache_limit, cache_store)
        if not isinstance(vary_by_credentials, bool):
            raise TypeError("[VibeShield] vary_by_credentials must be a bool")
        assert_positive_integer(max_entry_bytes, "max_entry_bytes")
        if key_generator is not None and not callable(key_generator):
            raise TypeError("[VibeShield] key_generator must be callable")

        self.cache_enabled = cache_enabled
        # `None`: deponun kendi süresi geçerlidir (paylaşılan `cache_store`).
        self.cache_ttl = cache_ttl
        self.vary_by_credentials = vary_by_credentials
        self.credential_headers = normalize_credential_headers(credential_headers, "credential_headers")
        self.max_entry_bytes = max_entry_bytes
        self.key_generator = key_generator
        self.crypto_secret = crypto_secret
        self.crypto_fields = list(crypto_fields or [])
        self.validation_schema = validation_schema
        self.query_schema = query_schema
        self.logging = logging
        self.max_body_bytes = max_body_bytes

    @property
    def crypto_active(self) -> bool:
        return self.crypto_settings is not None

    def exceeds_limit(self, size: int) -> bool:
        return self.max_body_bytes is not None and size > self.max_body_bytes

    def check_body_size(self, size: int) -> None:
        if self.exceeds_limit(size):
            raise _payload_too_large(self.max_body_bytes)


def _resolve_crypto(
    secret: Any, fields: Any, allow_plaintext: Any, allow_legacy_ciphertext: Any
) -> Optional[FieldCryptoSettings]:
    """
    Şifreleme seçeneklerini kurulumda doğrular ve ayarları döner (alan yoksa şifreleme kapalıdır: `None`;
    anahtar aranmaz). Alan listesi kullanılamaz bir anahtarla verilirse alanlar sessizce düz metin
    kalırdı; reddedilir.
    """
    if fields is not None and (
        not isinstance(fields, (list, tuple)) or any(not isinstance(name, str) or not name for name in fields)
    ):
        raise TypeError("[VibeShield] crypto_fields must be a list of non-empty strings")
    for name, value in (
        ("crypto_allow_plaintext", allow_plaintext),
        ("crypto_allow_legacy_ciphertext", allow_legacy_ciphertext),
    ):
        if not isinstance(value, bool):
            raise TypeError(f"[VibeShield] {name} must be a bool")
    if not fields:
        return None
    try:
        return resolve_field_crypto_settings(fields, secret, allow_plaintext, allow_legacy_ciphertext)
    except VibeShieldCryptoError:
        raise TypeError(
            "[VibeShield] crypto_fields is set but crypto_secret is not a str of at least 32 characters "
            "(or bytes of at least 32 bytes)"
        ) from None


def _resolve_cache(enabled: Any, ttl: Any, limit: Any, store: Any) -> Optional[VibeShieldCache]:
    """
    Önbellek seçeneklerini doğrular ve önbellek açıksa depoyu döner (kapalıysa `None`).

    Her ara katman örneği kendi deposunu kurar: bir uygulamanın yanıtı, aynı yolu kullanan başka bir
    uygulamaya sunulamaz. Paylaşım yalnızca açıkça verilen `cache_store` ile olur. Uygulanamayan
    seçenek (`NaN` / negatif / bir yıldan uzun süre, sıfır sınır ...) sessizce yok sayılmaz, `TypeError` fırlatır.
    """
    if not isinstance(enabled, bool):
        raise TypeError("[VibeShield] cache_enabled must be a bool")
    if ttl is not None:
        assert_cache_ttl(ttl, "cache_ttl")
    if limit is not None:
        assert_positive_integer(limit, "cache_limit")
    if store is not None and not isinstance(store, VibeShieldCache):
        raise TypeError("[VibeShield] cache_store must be a VibeShieldCache instance")
    if store is not None and limit is not None:
        raise TypeError("[VibeShield] cache_limit cannot be combined with cache_store (the store has its own limit)")
    if not enabled:
        return None
    if store is not None:
        return store
    return VibeShieldCache(
        DEFAULT_CACHE_LIMIT if limit is None else limit,
        DEFAULT_CACHE_TTL_SECONDS if ttl is None else ttl,
    )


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
    - Geri kalan her tipte (multipart dahil) ilk anlamlı bayta bakılır (`PEEK`): çatılar `request.json()` /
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
    # multipart de buraya düşer: `multipart/form-data` diye etiketlenmiş bir JSON gövdesi eskiden
    # temizlenmeden ve şifrelenmeden geçiyordu. Gerçek multipart gövdesi `--sınır` ile başlar ve akar.
    return PEEK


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


def _sanitize_form(raw: bytes, options: MiddlewareOptions) -> bytes:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise _bad_request("Malformed form body") from None
    pairs = parse_qsl(text, keep_blank_values=True)
    sanitized = sanitize_query_pairs(pairs)
    settings = options.crypto_settings
    if settings is not None and any(name in settings.fields for name, _value in sanitized):
        # Adı şifreli alan listesinde olan form alanları da şifrelenir (JSON gövdesiyle aynı kural).
        sanitized = [
            (name, encrypt_field_value(value, name, settings) if name in settings.fields else value)
            for name, value in sanitized
        ]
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


def _encrypt_request_fields(data: Any, options: MiddlewareOptions) -> Any:
    try:
        return process_crypto_fields(data, options.crypto_fields, True, options.crypto_secret, **options.crypto_options)
    except VibeShieldCryptoError as error:
        if error.code == "invalid_plaintext":
            # Eşi olmayan vekil kod noktası UTF-8 olarak yazılamaz: istemci hatasıdır (400).
            raise _bad_request_from("body", [{"field": "", "message": INVALID_JSON_BODY}]) from None
        raise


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
        is_form = media_type(content_type) == _FORM_MEDIA_TYPE
        # Form diye etiketlenmiş bir JSON gövdesi de (çatılar içerik tipine bakmadan ayrıştırır) JSON
        # olarak temizlenir ve şifrelenir; aksi halde düz metin olarak saklanırdı.
        body = _read_unvalidated_json(raw, content_type) if not is_form or looks_like_json(raw) else None
        if body is None:
            return _sanitize_form(raw, options) if is_form else raw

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
            clean = _encrypt_request_fields(clean, options)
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
    """
    JSON yanıtındaki şifreli alanları çözer ve yeni gövdeyi döner. Hiçbir değer çözülmediyse (yanıt JSON
    değil, ayrıştırılamıyor ya da şifreli değer taşımıyor) `None` döner ve özgün baytlar aynen kalır.
    Çözülen değerler metinde yerinde değiştirilir; geri kalan her şey (anahtarlar, büyük sayılar, sıra)
    korunur. `crypto_allow_plaintext=False` iken çözülemeyen alan `VibeShieldCryptoError` fırlatır:
    çağıran bunu maskeli 500 olarak yanıtlar.
    """
    if not options.crypto_active or not is_json_content_type(content_type):
        return None
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        return None
    result = decrypt_json_text(text, options.crypto_settings)
    if result is None or result.decrypted == 0:
        return None
    return result.text.encode("utf-8")


class ResponseTooLarge(Exception):
    """JSON yanıtı `crypto_max_response_bytes` sınırını aşıyor ve düz metne izin yok: maskeli 500."""


def oversized_response(options: MiddlewareOptions) -> None:
    """Sınırı aşan JSON yanıtı: katı kipte hata; aksi halde uyarı yazılır ve yanıt çözülmeden iletilir."""
    limit = options.crypto_max_response_bytes
    if not options.crypto_settings.allow_plaintext:
        raise ResponseTooLarge(f"response exceeds crypto_max_response_bytes ({limit})")
    _logger.error(
        "[VibeShield] crypto: JSON response larger than crypto_max_response_bytes (%d) was passed through "
        "without field decryption", limit,
    )


def buffers_response(options: MiddlewareOptions, content_type: Optional[str], content_length: Any) -> bool:
    """
    Yanıt, alanları çözmek için belleğe alınacak mı? Yalnızca şifreleme açıkken ve JSON yanıtlarda.
    Bildirilen uzunluğu sınırı aşan yanıt belleğe alınmaz (bkz. `oversized_response`).
    """
    if not options.crypto_active or not is_json_content_type(content_type):
        return False
    if isinstance(content_length, bytes):
        content_length = content_length.decode("latin-1")
    declared = str(content_length).strip() if content_length is not None else ""
    if declared.isascii() and declared.isdigit() and int(declared) > options.crypto_max_response_bytes:
        oversized_response(options)
        return False
    return True


def with_content_length(headers: List[Tuple[Any, Any]], length: int) -> List[Tuple[Any, Any]]:
    """`content-length` başlığını yeni uzunlukla değiştirir (ASGI bayt, WSGI metin başlıkları)."""
    result = []
    for name, value in headers:
        if name.lower() in (b"content-length", "content-length"):
            value = str(length).encode("ascii") if isinstance(value, bytes) else str(length)
        result.append((name, value))
    return result


def cache_key_for(
    options: MiddlewareOptions, method: str, host: str, path: str, query_string: str, request_headers: Mapping[str, str]
) -> Optional[str]:
    """
    Yalnızca önbellek açıkken ve GET isteklerinde anahtar üretir. `None`: istek ne önbellekten
    yanıtlanır ne de önbelleğe yazılır (kimlik bilgisi, gövde ya da koşul başlığı taşıyan istek;
    anahtar üretemeyen `key_generator`).

    `path` uygulamanın bağlandığı öneki de içermelidir (WSGI `SCRIPT_NAME`, ASGI `root_path`);
    `request_headers` küçük harfli adlarla istek başlıklarıdır. `key_generator` bunları salt okunur
    bir eşlem olarak `headers` anahtarında görür.
    """
    if options.cache is None or method != "GET":
        return None

    def base_key() -> Any:
        if options.key_generator:
            return options.key_generator({
                "method": method,
                "host": host,
                "path": path,
                "query_string": query_string,
                "headers": MappingProxyType(dict(request_headers)),
            })
        return build_cache_key("GET", host, path, query_string)

    return request_cache_key(base_key, request_headers.get, options.vary_by_credentials, options.credential_headers)


def cached_response_for(options: MiddlewareOptions, cache_key: Optional[str], request_headers: Mapping[str, str]) -> Optional[CachedResponse]:
    if cache_key is None or options.cache is None:
        return None
    return options.cache.get(cache_key, request_headers.get)


class CacheCapture:
    """
    Yanıt istemciye akarken önbellek kopyasını biriktirir; iki protokol de aynı kuralları kullanır.

    - `start`: durum kodu ve başlıklar saklamaya uygun mu (bkz. `cache_rejection`) kararını verir.
    - `add`: geçen her parçayı kopyalar. Yer ilk parçada ayrılır (hiç okunmayan yanıt yer tutmaz);
      `max_entry_bytes` aşılırsa ya da ayrılan yerin süresi dolarsa biriktirme hemen bırakılır.
    - `commit`: yalnızca yanıt eksiksiz üretildiğinde çağrılır ve girdiyi yazar.
    - `abandon`: yarım kalan / hata veren yanıtın kopyasını atar ve yeri bırakır.
    """

    def __init__(self, options: MiddlewareOptions, cache_key: Optional[str], request_headers: Mapping[str, str]):
        self._options = options
        self._key = cache_key if options.cache is not None else None
        self._request_headers = request_headers
        self._eligible = False
        self._status_line: Optional[str] = None
        self._reservation: Optional[CacheReservation] = None
        self._chunks: List[bytes] = []
        self._size = 0

    @property
    def active(self) -> bool:
        return self._eligible

    def start(self, status: int, headers: List[Tuple[Any, Any]], status_line: Optional[str] = None) -> None:
        self.abandon()
        if self._key is None:
            return
        self._eligible = cache_rejection(status, header_lookup(headers), self._options.max_entry_bytes) is None
        self._status_line = status_line

    def _reserved(self) -> bool:
        """Yer ayrılmış ve hâlâ geçerli mi? Değilse biriktirme bırakılır."""
        if not self._eligible:
            return False
        if self._reservation is None:
            self._reservation = self._options.cache.reserve(self._options.cache_ttl)
        if self._reservation is None or not self._reservation.alive:
            self.abandon()
            return False
        return True

    def add(self, chunk: bytes) -> None:
        if not self._reserved():
            return
        self._size += len(chunk)
        if self._size > self._options.max_entry_bytes:
            self.abandon()
        else:
            self._chunks.append(bytes(chunk))

    def commit(self, status: int, headers: List[Tuple[Any, Any]], body: Optional[bytes] = None) -> None:
        """`body` verilirse biriktirilen parçaların yerine o saklanır (çözülmüş JSON yanıt)."""
        if not self._reserved():
            return
        if body is None:
            body = b"".join(self._chunks)
        # Karar, gönderilen son başlıklarla yeniden verilir (başlangıçtan beri değişmiş olabilirler).
        lookup = header_lookup(headers)
        vary_names = vary_header_names(lookup("vary"))
        storable = cache_rejection(status, lookup, self._options.max_entry_bytes) is None and vary_names is not None
        if storable and len(body) <= self._options.max_entry_bytes:
            entry = CachedResponse(status, list(headers), body, self._status_line)
            self._reservation.commit(self._key, entry, vary_names, self._request_headers.get)
        self.abandon()

    def abandon(self) -> None:
        if self._reservation is not None:
            self._reservation.release()
        self._reservation = None
        self._eligible = False
        self._chunks = []
        self._size = 0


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
