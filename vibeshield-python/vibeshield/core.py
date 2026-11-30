"""
ASGI (FastAPI / Starlette) ve WSGI (Flask) ara katmanları.

Bu dosya yalnızca protokol ayrıntılarını (gövdeyi okuma, yanıtı yazma) içerir; temizleme,
doğrulama, şifreleme ve önbellek kararları `request_pipeline.py` içinde ortaktır.

Uygulama ham gövdeye (imza doğrulaması için) şuradan ulaşır:
- ASGI: `request.scope["vibeshield.raw_body"]`
- WSGI: `request.environ["vibeshield.raw_body"]`
Anahtar yalnızca ara katmanın belleğe aldığı gövdeler (JSON, form, düz metin) için vardır;
multipart ve ikili gövdeler zaten değiştirilmeden akar.
"""

import io
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional

from .cache import CachedResponse
from .request_pipeline import (
    DEFAULT_MAX_BODY_BYTES,
    RAW_BODY_KEY,
    AuditLog,
    MiddlewareOptions,
    RequestRejected,
    cache_key_for,
    check_unbuffered_body,
    decode_query_string,
    decrypt_json_response,
    default_key_generator,
    global_cache,
    is_buffered_content_type,
    json_bytes,
    masked_error_body,
    parse_content_length,
    process_body,
    process_query,
    rejection_for,
    with_content_length,
)
from .sanitizer import sanitize

__all__ = [
    "VibeShieldASGIMiddleware",
    "VibeShieldWSGIMiddleware",
    "protect_flask_app",
    "global_cache",
    "default_key_generator",
    "RAW_BODY_KEY",
    "DEFAULT_MAX_BODY_BYTES",
]

_STATUS_PHRASES = {400: "Bad Request", 413: "Payload Too Large", 500: "Internal Server Error"}
_WSGI_READ_CHUNK = 64 * 1024


class _VibeShieldMiddleware:
    """İki ara katmanın ortak kurulumu: seçenekler bir kez doğrulanır."""

    def __init__(
        self,
        app,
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
        self.app = app
        self.options = MiddlewareOptions(
            cache_enabled=cache_enabled,
            cache_ttl=cache_ttl,
            key_generator=key_generator,
            crypto_secret=crypto_secret,
            crypto_fields=crypto_fields,
            validation_schema=validation_schema,
            logging=logging,
            query_schema=query_schema,
            max_body_bytes=max_body_bytes,
        )


# ---------------------------------------------------------------------------
# ASGI
# ---------------------------------------------------------------------------

class _ClientDisconnected(Exception):
    """İstemci gövdeyi göndermeden bağlantıyı kapattı; yanıtlanacak kimse yok."""


class _PathParamSanitizingScope(dict):
    """
    Rota parametreleri ara katman çalışırken henüz yoktur; yönlendirici onları sonradan `scope`
    içine yazar. Bu sözlük, `path_params` yazıldığı anda değerleri temizler.

    Yazılanlar sunucunun asıl `scope` sözlüğüne de yansıtılır: dıştaki ara katmanlar (izleme,
    hata raporlama) yönlendiricinin eklediği `endpoint`, `route`, `state` gibi alanları görmeye
    devam eder.
    """

    def __init__(self, scope):
        super().__init__(scope)
        self._outer = scope
        if "path_params" in scope:
            self["path_params"] = scope["path_params"]

    def __setitem__(self, key, value):
        if key == "path_params":
            value = sanitize(value)
        super().__setitem__(key, value)
        self._outer[key] = value

    def update(self, *args, **kwargs):
        for key, value in dict(*args, **kwargs).items():
            self[key] = value

    def setdefault(self, key, default=None):
        if key not in self:
            self[key] = default
        return self[key]


class _ReplayReceive:
    """Önce elde tutulan iletileri, ardından sunucunun asıl `receive` çağrısını verir."""

    def __init__(self, pending: List[Dict[str, Any]], receive):
        self._pending = pending
        self._receive = receive

    async def __call__(self):
        if self._pending:
            return self._pending.pop(0)
        # Gövde bittikten sonra asıl kanal dinlenir: akış yanıtları kopmayı buradan öğrenir.
        return await self._receive()


async def _next_request_message(receive) -> Dict[str, Any]:
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            raise _ClientDisconnected()
        if message["type"] == "http.request":
            return message


async def _read_asgi_body(receive, options: MiddlewareOptions) -> bytes:
    chunks: List[bytes] = []
    size = 0
    while True:
        message = await _next_request_message(receive)
        chunk = message.get("body", b"")
        size += len(chunk)
        options.check_body_size(size)
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


def _asgi_header(headers: List[Any], name: bytes) -> Optional[str]:
    for key, value in headers:
        if key.lower() == name:
            # latin-1 her baytı çözer: bozuk başlık baytları istisna fırlatamaz.
            return value.decode("latin-1")
    return None


class _AsgiResponder:
    """`http.response.start` iletisinin en fazla bir kez gönderilmesini sağlar."""

    def __init__(self, send):
        self._send = send
        self.started = False

    async def send(self, message):
        if message["type"] == "http.response.start":
            self.started = True
        await self._send(message)

    async def respond(self, status: int, headers: List[Any], body: bytes) -> None:
        await self.send({"type": "http.response.start", "status": status, "headers": headers})
        await self.send({"type": "http.response.body", "body": body, "more_body": False})

    async def respond_json(self, status: int, body: bytes) -> None:
        headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode("ascii"))]
        await self.respond(status, headers, body)


class VibeShieldASGIMiddleware(_VibeShieldMiddleware):
    """
    ASGI Middleware for FastAPI / Starlette.
    Provides plug-and-play sanitization, validation, error masking, caching, and transparent field encryption.

    Options: `validation_schema` (JSON body), `query_schema` (query string, every method),
    `max_body_bytes` (default 10 MiB; larger buffered bodies get 413), `cache_enabled`, `cache_ttl`,
    `key_generator`, `crypto_secret`, `crypto_fields`, `logging`.
    """

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        options = self.options
        method = scope.get("method", "GET")
        path = scope.get("path", "")
        audit = AuditLog(options, method, path)
        responder = _AsgiResponder(send)
        scope = _PathParamSanitizingScope(scope)

        try:
            # 1. Sorgu: temizle (+ query_schema)
            query_string = process_query(decode_query_string(scope.get("query_string", b"")), options)
            scope["query_string"] = query_string.encode("utf-8")

            # 2. Önbellek (yalnızca GET)
            cache_key = cache_key_for(options, method, path, query_string)
            cached = global_cache.get(cache_key) if cache_key else None
            if cached:
                audit.record(cached.status, check_threshold=False)
                await responder.respond(cached.status, cached.headers, cached.body)
                return

            # 3. Gövde: her metotta, gövde taşıyan her istek
            receive = await self._prepare_body(scope, receive, method)
        except _ClientDisconnected:
            return
        except Exception as error:
            await self._respond_error(responder, audit, error)
            return

        # 4. Uygulama: şifreleme ya da önbellek gerekiyorsa yanıt biriktirilir
        buffering = options.crypto_active
        capture = buffering or cache_key is not None
        response: Dict[str, Any] = {"status": 200, "headers": []}
        body_chunks: List[bytes] = []

        async def app_send(message):
            if message["type"] == "http.response.start":
                response["status"] = message.get("status", 200)
                response["headers"] = list(message.get("headers", []))
            elif message["type"] == "http.response.body" and capture:
                body_chunks.append(message.get("body", b""))
            if not buffering:
                await responder.send(message)

        try:
            await self.app(scope, receive, app_send)
        except Exception as error:
            await self._respond_error(responder, audit, error)
            return

        full_body = b"".join(body_chunks)
        if buffering:
            decrypted = decrypt_json_response(full_body, _asgi_header(response["headers"], b"content-type"), options)
            if decrypted is not None:
                full_body = decrypted
                response["headers"] = with_content_length(response["headers"], len(full_body))
            await responder.respond(response["status"], response["headers"], full_body)

        if cache_key and response["status"] == 200:
            global_cache.set(cache_key, CachedResponse(200, response["headers"], full_body), options.cache_ttl)
        audit.record(response["status"])

    async def _prepare_body(self, scope, receive, method: str):
        """Gövdeyi işler ve uygulamaya verilecek `receive` çağrısını döner."""
        options = self.options
        headers = scope.get("headers") or []
        content_type = _asgi_header(headers, b"content-type")
        content_length = parse_content_length(_asgi_header(headers, b"content-length"))

        if not is_buffered_content_type(content_type):
            # multipart / ikili veri: okunmaz, değiştirilmez. Yalnızca şema varken ilk iletiye bakılır.
            if options.validation_schema is None:
                return receive
            first = await _next_request_message(receive)
            has_body = bool(first.get("body")) or bool(first.get("more_body", False))
            check_unbuffered_body(method, content_type, has_body, options)
            return _ReplayReceive([first], receive)

        if content_length is not None:
            options.check_body_size(content_length)
        raw = await _read_asgi_body(receive, options)
        processed = process_body(raw, content_type, method, options)

        scope[RAW_BODY_KEY] = raw
        if processed is not raw:
            scope["headers"] = with_content_length(headers, len(processed))
        return _ReplayReceive([{"type": "http.request", "body": processed, "more_body": False}], receive)

    async def _respond_error(self, responder: _AsgiResponder, audit: AuditLog, error: BaseException) -> None:
        rejection = rejection_for(error)
        status = rejection.status if rejection else 500
        body = json_bytes(rejection.payload) if rejection else masked_error_body(error)
        audit.record(status, check_threshold=rejection is None)
        # Yanıt başladıysa ikinci bir `http.response.start` gönderilemez; bağlantıyı sunucu kapatır.
        if not responder.started:
            await responder.respond_json(status, body)


# ---------------------------------------------------------------------------
# WSGI
# ---------------------------------------------------------------------------

def _wsgi_has_unknown_length_body(environ) -> bool:
    """Parçalı (chunked) gövde: uzunluk bilinmez, sunucu akışın sonunu kendisi işaretler."""
    return bool(environ.get("wsgi.input_terminated")) or "chunked" in environ.get("HTTP_TRANSFER_ENCODING", "").lower()


def _read_wsgi_body(environ, content_length: Optional[int], options: MiddlewareOptions) -> bytes:
    stream = environ["wsgi.input"]
    if content_length is not None:
        options.check_body_size(content_length)
        return stream.read(content_length) if content_length > 0 else b""
    if not _wsgi_has_unknown_length_body(environ):
        return b""
    chunks: List[bytes] = []
    size = 0
    while True:
        chunk = stream.read(_WSGI_READ_CHUNK)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        options.check_body_size(size)
        chunks.append(chunk)


def _status_line(status: int) -> str:
    return f"{status} {_STATUS_PHRASES.get(status, 'OK')}"


def _status_code(status_line: Optional[str]) -> int:
    try:
        return int((status_line or "").split()[0])
    except (ValueError, IndexError):
        return 200


class VibeShieldWSGIMiddleware(_VibeShieldMiddleware):
    """
    WSGI Middleware for Flask.
    Provides plug-and-play sanitization, validation, error masking, caching, and transparent field encryption.

    Takes the same options as `VibeShieldASGIMiddleware`. Use `protect_flask_app(app, ...)` to also
    sanitize Flask route parameters (`view_args`), which a WSGI middleware cannot see.
    """

    def __call__(self, environ, start_response):
        options = self.options
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "")
        audit = AuditLog(options, method, path)

        def respond_error(error: BaseException, exc_info=None):
            rejection = rejection_for(error)
            status = rejection.status if rejection else 500
            body = json_bytes(rejection.payload) if rejection else masked_error_body(error)
            audit.record(status, check_threshold=rejection is None)
            headers = [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
            # Başlıklar daha önce bildirildiyse PEP 3333 gereği `exc_info` ile değiştirilir.
            start_response(_status_line(status), headers, exc_info)
            return [body]

        try:
            # 1. Sorgu: temizle (+ query_schema)
            query_string = process_query(environ.get("QUERY_STRING", ""), options)
            environ["QUERY_STRING"] = query_string

            # 2. Önbellek (yalnızca GET)
            cache_key = cache_key_for(options, method, path, query_string)
            cached = global_cache.get(cache_key) if cache_key else None
            if cached:
                audit.record(cached.status, check_threshold=False)
                start_response(f"{cached.status} OK", cached.headers)
                return [cached.body]

            # 3. Gövde: her metotta, gövde taşıyan her istek
            self._prepare_body(environ, method)
        except Exception as error:
            return respond_error(error)

        # 4. Uygulama: şifreleme açıksa başlıklar çözme bitene kadar bekletilir
        buffering = options.crypto_active
        captured: Dict[str, Any] = {"status": None, "headers": [], "forwarded": False}

        def app_start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = list(response_headers)
            if buffering:
                return lambda _data: None
            captured["forwarded"] = True
            return start_response(status, response_headers, exc_info)

        try:
            response_iterable = self.app(environ, app_start_response)
            try:
                full_body = b"".join(response_iterable)
            finally:
                close = getattr(response_iterable, "close", None)
                if close:
                    close()
        except Exception as error:
            return respond_error(error, sys.exc_info() if captured["forwarded"] else None)

        if buffering:
            content_type = next((value for name, value in captured["headers"] if name.lower() == "content-type"), None)
            decrypted = decrypt_json_response(full_body, content_type, options)
            if decrypted is not None:
                full_body = decrypted
                captured["headers"] = with_content_length(captured["headers"], len(full_body))
            start_response(captured["status"], captured["headers"])

        status_code = _status_code(captured["status"])
        if cache_key and status_code == 200:
            global_cache.set(cache_key, CachedResponse(200, captured["headers"], full_body), options.cache_ttl)
        audit.record(status_code)
        return [full_body]

    def _prepare_body(self, environ, method: str) -> None:
        """Gövdeyi işler ve `wsgi.input` akışını uygulamanın okuyacağı baytlarla değiştirir."""
        options = self.options
        content_type = environ.get("CONTENT_TYPE", "")
        content_length = parse_content_length(environ.get("CONTENT_LENGTH"))

        if not is_buffered_content_type(content_type):
            # multipart / ikili veri: okunmaz, değiştirilmez.
            has_body = bool(content_length) or (content_length is None and _wsgi_has_unknown_length_body(environ))
            check_unbuffered_body(method, content_type, has_body, options)
            return

        raw = _read_wsgi_body(environ, content_length, options)
        processed = process_body(raw, content_type, method, options)

        environ[RAW_BODY_KEY] = raw
        if not raw and processed is raw:
            return
        environ["wsgi.input"] = io.BytesIO(processed)
        environ["CONTENT_LENGTH"] = str(len(processed))
        # Gövde artık bellekte ve uzunluğu belli: parçalı aktarım işaretleri kaldırılır.
        environ.pop("HTTP_TRANSFER_ENCODING", None)
        environ.pop("wsgi.input_terminated", None)


def protect_flask_app(app, **options) -> VibeShieldWSGIMiddleware:
    """
    Flask uygulamasını `VibeShieldWSGIMiddleware` ile sarar ve rota parametrelerini (`view_args`)
    görünüm çağrılmadan önce temizler. Ara katmanı döner.
    """
    middleware = VibeShieldWSGIMiddleware(app.wsgi_app, **options)
    app.wsgi_app = middleware

    @app.url_value_preprocessor
    def _sanitize_view_args(_endpoint, values):
        if values:
            values.update(sanitize(dict(values)))

    return middleware
