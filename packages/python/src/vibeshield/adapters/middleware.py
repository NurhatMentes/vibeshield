"""
ASGI (FastAPI / Starlette) ve WSGI (Flask) ara katmanları.

Bu dosya yalnızca protokol ayrıntılarını (gövdeyi okuma, yanıtı yazma) içerir; temizleme,
doğrulama, şifreleme ve önbellek kararları `request_pipeline.py` içinde ortaktır.

Uygulama ham gövdeye (imza doğrulaması için) şuradan ulaşır:
- ASGI: `request.scope["vibeshield.raw_body"]`
- WSGI: `request.environ["vibeshield.raw_body"]`
Anahtar yalnızca ara katmanın belleğe aldığı gövdeler (JSON, form, `{` / `[` ile başlayan
gövdeler) için vardır; multipart ve ikili gövdeler zaten değiştirilmeden akar.

Yanıtlar akış halinde iletilir. Yalnızca gerektiğinde biriktirilir: şifreli alanların çözülmesi
için JSON yanıtlar, önbellek için GET yanıtları.
"""

import io
import sys
from typing import Any, Callable, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Union

from ..core.cache.cache import VibeShieldCache
from ..core.cache.cache_policy import DEFAULT_CREDENTIAL_HEADERS, DEFAULT_MAX_ENTRY_BYTES, build_cache_key, header_map
from .request_pipeline import (
    BUFFER,
    DEFAULT_MAX_BODY_BYTES,
    PEEK,
    RAW_BODY_KEY,
    AuditLog,
    CacheCapture,
    MiddlewareOptions,
    RequestRejected,
    body_strategy,
    cache_key_for,
    cached_response_for,
    check_unbuffered_body,
    decode_query_string,
    decode_wsgi_text,
    buffers_response,
    decrypt_json_response,
    oversized_response,
    DEFAULT_MAX_RESPONSE_BYTES,
    encode_wsgi_text,
    global_cache,
    headers_as,
    json_bytes,
    looks_like_json,
    masked_error_body,
    parse_content_length,
    process_body,
    process_query,
    reject_ambiguous_framing,
    rejection_for,
    with_content_length,
)
from ..core.validation.request_validation import is_json_content_type
from ..core.sanitization.sanitizer import sanitize

__all__ = [
    "VibeShieldASGIMiddleware",
    "VibeShieldWSGIMiddleware",
    "protect_flask_app",
    "global_cache",
    "build_cache_key",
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
        cache_ttl: Optional[float] = None,
        key_generator: Optional[Callable[[Dict[str, str]], str]] = None,
        crypto_secret: Optional[Union[str, bytes, bytearray]] = None,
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
            cache_limit=cache_limit,
            vary_by_credentials=vary_by_credentials,
            max_entry_bytes=max_entry_bytes,
            cache_store=cache_store,
            credential_headers=credential_headers,
            crypto_allow_plaintext=crypto_allow_plaintext,
            crypto_allow_legacy_ciphertext=crypto_allow_legacy_ciphertext,
            crypto_max_response_bytes=crypto_max_response_bytes,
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


async def _read_asgi_body(receive, options: MiddlewareOptions, prefix: bytes = b"", more_body: bool = True) -> bytes:
    """Gövdenin kalanını boyut sınırı altında okur (`prefix`: daha önce okunan baytlar)."""
    chunks: List[bytes] = [prefix]
    size = len(prefix)
    options.check_body_size(size)
    while more_body:
        message = await _next_request_message(receive)
        chunk = message.get("body", b"")
        size += len(chunk)
        options.check_body_size(size)
        chunks.append(chunk)
        more_body = message.get("more_body", False)
    return b"".join(chunks)


def _asgi_header(headers: List[Any], name: bytes) -> Optional[str]:
    for key, value in headers:
        if key.lower() == name:
            # latin-1 her baytı çözer: bozuk başlık baytları istisna fırlatamaz.
            return value.decode("latin-1")
    return None


def _asgi_host(scope, request_headers: Mapping[str, str]) -> str:
    """
    Önbellek anahtarındaki sunucu adı: `Host` başlığı, yoksa sunucunun dinlediği adres.
    `X-Forwarded-Host` bilerek okunmaz: güvenilir bir vekil başlığı düzelticisi varsa ara katman onun
    İÇİNDE durmalıdır, böylece uygulamayla aynı sunucu adını görür.
    """
    host = request_headers.get("host")
    if host is not None:
        return host
    server = scope.get("server")
    return f"{server[0]}:{server[1]}" if server else ""


def _asgi_full_path(scope, path: str) -> str:
    """Uygulamanın bağlandığı önek (`root_path`) anahtarın parçasıdır: iki önek aynı girdiyi paylaşamaz."""
    root_path = scope.get("root_path") or ""
    if not isinstance(root_path, str) or not root_path:
        return path
    # Güncel ASGI sunucuları (uvicorn, Starlette Mount) `path` içinde öneki zaten taşır; eski
    # davranışta `path` önekten sonrasını verir. Önek iki kez eklenmemelidir.
    prefix = root_path.rstrip("/")
    if path == prefix or path.startswith(prefix + "/"):
        return path
    return f"{prefix}{path}"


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


class _AsgiResponseRelay:
    """
    Uygulamanın yanıt iletilerini istemciye aktarır.

    - Varsayılan: her ileti hemen iletilir (akış yanıtları, SSE, arka plan görevleri etkilenmez).
    - Şifreleme açıkken JSON yanıtlar son gövde iletisine kadar biriktirilir, alanları çözülür ve
      o anda gönderilir (uygulamanın dönmesi beklenmez).
    - Önbellek için gövde ayrıca kopyalanır (`CacheCapture`: yalnızca saklanabilir yanıtlar, en çok
      `max_entry_bytes`); yalnızca son ileti (`more_body=False`) görülürse saklanır.
    """

    def __init__(self, responder: _AsgiResponder, options: MiddlewareOptions, capture: CacheCapture, audit: AuditLog):
        self._responder = responder
        self._options = options
        self._capture = capture
        self._audit = audit
        self._start: Optional[Dict[str, Any]] = None
        self._chunks: List[bytes] = []
        self._buffering = False
        self._buffered_size = 0
        self._failed = False
        self.complete = False

    async def __call__(self, message):
        if self._failed:
            return  # maskeli 500 gönderildi; uygulamanın kalan iletileri atılır
        kind = message["type"]
        if kind == "http.response.start":
            await self._on_start(message)
        elif kind == "http.response.body":
            await self._on_body(message)
        else:
            # Bilinmeyen ileti (ör. `http.response.pathsend`): gövde elimizde değildir. Tutulanlar
            # olduğu gibi gönderilir ve yanıtın kalanı dokunulmadan akar.
            await self.release()
            self._capture.abandon()
            await self._responder.send(message)

    async def _on_start(self, message) -> None:
        self._start = {**message, "headers": list(message.get("headers", []))}
        content_type = _asgi_header(self._start["headers"], b"content-type")
        try:
            self._buffering = buffers_response(
                self._options, content_type, _asgi_header(self._start["headers"], b"content-length")
            )
        except Exception as error:
            await self._fail(error)
            return
        self._buffered_size = 0
        self._capture.start(self._start.get("status", 200), self._start["headers"])
        if not self._buffering:
            await self._responder.send(message)

    async def _on_body(self, message) -> None:
        final = not message.get("more_body", False)
        if not self._buffering:
            self._capture.add(message.get("body", b""))
            await self._responder.send(message)
            if final:
                self._finish(self._start["headers"] if self._start else [])
            return
        self._chunks.append(message.get("body", b""))
        self._buffered_size += len(self._chunks[-1])
        if self._buffered_size > self._options.crypto_max_response_bytes:
            # Sınırı aşan (ya da bitmeyen) yanıt belleğe alınmaz: çözülmeden akmaya devam eder.
            try:
                oversized_response(self._options)
            except Exception as error:
                await self._fail(error)
                return
            await self.release()
            self._capture.abandon()
            if final:
                await self._responder.send({"type": "http.response.body", "body": b"", "more_body": False})
                self._finish(self._start["headers"])
            return
        if final:
            body = b"".join(self._chunks)
            headers = self._start["headers"]
            try:
                decrypted = decrypt_json_response(body, _asgi_header(headers, b"content-type"), self._options)
            except Exception as error:
                await self._fail(error)
                return
            if decrypted is not None:
                body = decrypted
                headers = with_content_length(headers, len(body))
            self._buffering = False
            await self._responder.respond(self._start.get("status", 200), headers, body)
            self._finish(headers, body)

    async def _fail(self, error: BaseException) -> None:
        """
        Yanıt çözülemedi: tutulan (hiç gönderilmemiş) yanıt atılır ve maskeli 500 gönderilir. Bu,
        uygulamanın `send` içinden yükselen hatayı yutup yutmamasına bağlı bırakılmaz.
        """
        self._buffering = False
        self._failed = True
        self._chunks = []
        self.complete = True
        self._capture.abandon()
        body = masked_error_body(error)
        self._audit.record(500)
        await self._responder.respond_json(500, body)

    def _finish(self, headers: List[Any], body: Optional[bytes] = None) -> None:
        self.complete = True
        status = self._start.get("status", 200) if self._start else 200
        self._capture.commit(status, headers, body)
        self._audit.record(status)

    async def release(self) -> None:
        """Biriktirilen (henüz gönderilmemiş) başlangıç ve gövdeyi çözmeden iletir; biriktirmeyi bırakır."""
        if not self._buffering:
            return
        self._buffering = False
        await self._responder.send(self._start)
        if self._chunks:
            await self._responder.send({"type": "http.response.body", "body": b"".join(self._chunks), "more_body": True})
            self._chunks = []


class VibeShieldASGIMiddleware(_VibeShieldMiddleware):
    """
    ASGI Middleware for FastAPI / Starlette.
    Provides plug-and-play sanitization, validation, error masking, caching, and transparent field encryption.

    Options: `validation_schema` (JSON body), `query_schema` (query string, every method),
    `max_body_bytes` (default 10 MiB; larger buffered bodies get 413), `crypto_secret` (str of at
    least 32 characters or 32 bytes), `crypto_fields`, `crypto_allow_plaintext`,
    `crypto_allow_legacy_ciphertext`, `crypto_max_response_bytes`, `logging`, and the cache options `cache_enabled`, `cache_ttl`
    (seconds, default 60, at most one
    year), `cache_limit` (entries, default 500), `max_entry_bytes` (default 1 MiB),
    `vary_by_credentials`, `credential_headers`, `key_generator` and `cache_store`.

    Each middleware instance owns its cache; pass the same `VibeShieldCache` as `cache_store` to share
    entries. Only complete, fresh `200` `GET` responses without `Set-Cookie`, `Cache-Control: no-store |
    private | no-cache` or `Vary: *` are stored. A request carrying a credential header
    (`credential_headers`: `Authorization`, `Cookie`, `X-Api-Key`, ...) bypasses the cache unless
    `vary_by_credentials=True`; requests with a body, `Range` or a conditional header always bypass it.
    Invalid cache options raise `TypeError`.

    The key uses the `Host` header the middleware sees. Behind a trusted proxy-header fixer
    (`ProxyHeadersMiddleware`, werkzeug `ProxyFix`) put this middleware INSIDE it, so that it sees the
    same host as the application.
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
            # 1. Sorgu: temizle (+ query_schema). Önbellekten ÖNCE: geçersiz sorgu önbellekten yanıtlanmaz.
            query_string = process_query(decode_query_string(scope.get("query_string", b"")), options)
            scope["query_string"] = query_string.encode("utf-8")

            # 2. Önbellek (yalnızca GET). İsabet de denetim/performans kaydından geçer.
            # Başlık dizini yalnızca önbellek açıkken kurulur.
            request_headers = header_map((scope.get("headers") or []) if options.cache is not None else [])
            cache_key = cache_key_for(
                options, method, _asgi_host(scope, request_headers), _asgi_full_path(scope, path), query_string, request_headers
            )
            cached = cached_response_for(options, cache_key, request_headers)
            if cached:
                audit.record(cached.status)
                await responder.respond(cached.status, headers_as(cached.headers, as_bytes=True), cached.body)
                return

            # 3. Gövde: her metotta, gövde taşıyan her istek
            receive = await self._prepare_body(scope, receive, method)
        except _ClientDisconnected:
            return
        except Exception as error:
            await self._respond_error(responder, audit, error)
            return

        # 4. Uygulama
        capture = CacheCapture(options, cache_key, request_headers)
        relay = _AsgiResponseRelay(responder, options, capture, audit)
        try:
            await self.app(scope, receive, relay)
            # Uygulama yanıtı tamamlamadan döndüyse elde tutulan kısım olduğu gibi bırakılır;
            # hiç başlangıç iletisi yoksa hiçbir şey uydurulmaz.
            await relay.release()
        except Exception as error:
            await self._respond_error(responder, audit, error)
        finally:
            capture.abandon()  # tamamlanmayan yanıtın kopyası ve ayrılan yeri bırakılır

    async def _prepare_body(self, scope, receive, method: str):
        """Gövdeyi işler ve uygulamaya verilecek `receive` çağrısını döner."""
        options = self.options
        headers = scope.get("headers") or []
        content_type = _asgi_header(headers, b"content-type")
        content_length = parse_content_length(_asgi_header(headers, b"content-length"))
        reject_ambiguous_framing(content_length, _asgi_header(headers, b"transfer-encoding"))
        strategy = body_strategy(content_type, options)

        prefix = b""
        more_body = True
        if strategy != BUFFER:
            if strategy != PEEK and options.validation_schema is None:
                return receive  # multipart: okunmaz, değiştirilmez
            # İlk anlamlı bayta kadar okunur; okunan iletiler gerekirse aynen geri verilir.
            pending: List[Dict[str, Any]] = []
            verdict: Optional[bool] = None
            while verdict is None and more_body:
                message = await _next_request_message(receive)
                pending.append(message)
                prefix += message.get("body", b"")
                more_body = message.get("more_body", False)
                verdict = looks_like_json(prefix) if strategy == PEEK else False
                if verdict is not False:
                    # Sınır yalnızca belleğe alınan (JSON olabilecek) gövdeye uygulanır.
                    options.check_body_size(len(prefix))
            if strategy != PEEK:
                check_unbuffered_body(method, content_type, bool(prefix) or more_body, options)
            if verdict is not True:
                return _ReplayReceive(pending, receive)

        if content_length is not None:
            options.check_body_size(content_length)
        raw = await _read_asgi_body(receive, options, prefix, more_body)
        processed = process_body(raw, content_type, method, options)

        scope[RAW_BODY_KEY] = raw
        if processed is not raw:
            scope["headers"] = with_content_length(headers, len(processed))
        return _ReplayReceive([{"type": "http.request", "body": processed, "more_body": False}], receive)

    async def _respond_error(self, responder: _AsgiResponder, audit: AuditLog, error: BaseException) -> None:
        rejection = rejection_for(error)
        status = rejection.status if rejection else 500
        body = json_bytes(rejection.payload) if rejection else masked_error_body(error)
        # Yanıt başladıysa (ya da tamamlandıysa: arka plan görevi hatası) ikinci bir
        # `http.response.start` gönderilemez; hata yalnızca loglanır.
        if not responder.started:
            audit.record(status, check_threshold=rejection is None)
            await responder.respond_json(status, body)


# ---------------------------------------------------------------------------
# WSGI
# ---------------------------------------------------------------------------

class _PrefixedStream:
    """Bakmak için okunan baytları asıl akışın önüne geri koyar; gövde belleğe alınmadan akar."""

    def __init__(self, prefix: bytes, stream):
        self._prefix = io.BytesIO(prefix)
        self._stream = stream

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            return self._prefix.read() + self._stream.read()
        data = self._prefix.read(size)
        return data if data else self._stream.read(size)

    def readline(self, size: int = -1) -> bytes:
        limited = size is not None and size >= 0
        line = self._prefix.readline(size if limited else -1)
        if line.endswith(b"\n") or (limited and len(line) >= size):
            return line
        if limited:
            return line + self._stream.readline(size - len(line))
        return line + self._stream.readline()

    def readlines(self, hint: int = -1) -> List[bytes]:
        return list(self)

    def __iter__(self) -> Iterator[bytes]:
        while True:
            line = self.readline()
            if not line:
                return
            yield line


def _wsgi_has_unknown_length_body(environ) -> bool:
    """Parçalı (chunked) gövde: uzunluk bilinmez, sunucu akışın sonunu kendisi işaretler."""
    return bool(environ.get("wsgi.input_terminated")) or "chunked" in environ.get("HTTP_TRANSFER_ENCODING", "").lower()


def _read_wsgi_body(environ, content_length: Optional[int], options: MiddlewareOptions, prefix: bytes = b"") -> bytes:
    """Gövdenin kalanını boyut sınırı altında okur (`prefix`: bakmak için daha önce okunan baytlar)."""
    stream = environ["wsgi.input"]
    if content_length is not None:
        options.check_body_size(content_length)
        remaining = content_length - len(prefix)
        return prefix + (stream.read(remaining) if remaining > 0 else b"")
    if not _wsgi_has_unknown_length_body(environ):
        return prefix
    chunks: List[bytes] = [prefix]
    size = len(prefix)
    while True:
        chunk = stream.read(_WSGI_READ_CHUNK)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        options.check_body_size(size)
        chunks.append(chunk)


def _peek_wsgi_body(environ, content_length: Optional[int], options: MiddlewareOptions) -> "tuple":
    """İlk anlamlı bayta kadar okur; `(okunan baytlar, JSON gibi mi)` döner."""
    stream = environ["wsgi.input"]
    if content_length is None and not _wsgi_has_unknown_length_body(environ):
        return b"", False
    prefix = b""
    while True:
        want = _WSGI_READ_CHUNK if content_length is None else min(_WSGI_READ_CHUNK, content_length - len(prefix))
        chunk = stream.read(want) if want > 0 else b""
        prefix += chunk
        verdict = looks_like_json(prefix)
        if verdict is not False:
            # Sınır yalnızca belleğe alınan (JSON olabilecek) gövdeye uygulanır.
            options.check_body_size(len(prefix))
        if verdict is not None or not chunk:
            return prefix, bool(verdict)


def _status_line(status: int) -> str:
    return f"{status} {_STATUS_PHRASES.get(status, 'OK')}"


def _status_code(status_line: Optional[str]) -> int:
    try:
        return int((status_line or "").split()[0])
    except (ValueError, IndexError):
        return 200


def _strict_status_code(status_line: Any) -> int:
    """
    Önbellek kararı için durum kodu: yalnızca `"200 OK"` biçimindeki (üç ASCII rakam, ardından boşluk
    ya da son) satırlar kabul edilir. Bozuk bir satır 200 sayılmaz (0 döner: saklanmaz).
    """
    if not isinstance(status_line, str) or len(status_line) < 3:
        return 0
    code = status_line[:3]
    if not (code.isascii() and code.isdigit()) or status_line[3:4] not in ("", " "):
        return 0
    return int(code)


def _wsgi_header(headers: List[Any], name: str) -> Optional[str]:
    return next((value for key, value in headers if key.lower() == name), None)


def _wsgi_request_headers(environ) -> Dict[str, str]:
    """
    İstek başlıklarını `environ` içinden küçük harfli adlarla toplar (`HTTP_*`, ayrıca boş olmayan
    `CONTENT_TYPE` / `CONTENT_LENGTH`: PEP 3333 bunları başlık yokken boş metin olarak verebilir).
    """
    headers: Dict[str, str] = {}
    for variable, value in environ.items():
        if not isinstance(variable, str) or not isinstance(value, str):
            continue
        if variable.startswith("HTTP_"):
            headers[variable[5:].replace("_", "-").lower()] = value
        elif variable in ("CONTENT_TYPE", "CONTENT_LENGTH") and value != "":
            headers[variable.replace("_", "-").lower()] = value
    return headers


def _wsgi_host(environ) -> str:
    """
    Önbellek anahtarındaki sunucu adı: `Host` başlığı, yoksa sunucunun adı ve kapısı (PEP 3333).
    `X-Forwarded-Host` bilerek okunmaz: güvenilir bir vekil başlığı düzelticisi (`ProxyFix`) varsa ara
    katman onun İÇİNDE durmalıdır, böylece uygulamayla aynı sunucu adını görür.
    """
    host = environ.get("HTTP_HOST")
    if isinstance(host, str):
        return host
    return f"{environ.get('SERVER_NAME', '')}:{environ.get('SERVER_PORT', '')}"


def _wsgi_full_path(environ, path: str) -> str:
    """Uygulamanın bağlandığı önek (`SCRIPT_NAME`) anahtarın parçasıdır: iki önek aynı girdiyi paylaşamaz."""
    script_name = environ.get("SCRIPT_NAME") or ""
    return f"{script_name}{path}" if isinstance(script_name, str) else path


class VibeShieldWSGIMiddleware(_VibeShieldMiddleware):
    """
    WSGI Middleware for Flask.
    Provides plug-and-play sanitization, validation, error masking, caching, and transparent field encryption.

    Takes the same options as `VibeShieldASGIMiddleware`. Use `protect_flask_app(app, ...)` to also
    sanitize Flask route parameters (`view_args`), which a WSGI middleware cannot see.
    """

    def __call__(self, environ, start_response) -> Iterable[bytes]:
        options = self.options
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "")
        audit = AuditLog(options, method, path)

        def respond_error(error: BaseException, exc_info=None) -> List[bytes]:
            rejection = rejection_for(error)
            status = rejection.status if rejection else 500
            body = json_bytes(rejection.payload) if rejection else masked_error_body(error)
            audit.record(status, check_threshold=rejection is None)
            headers = [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
            # Başlıklar daha önce bildirildiyse PEP 3333 gereği `exc_info` ile değiştirilir.
            start_response(_status_line(status), headers, exc_info)
            return [body]

        try:
            # 1. Sorgu: temizle (+ query_schema). Önbellekten ÖNCE: geçersiz sorgu önbellekten yanıtlanmaz.
            query_string = process_query(decode_wsgi_text(environ.get("QUERY_STRING", "")), options)
            environ["QUERY_STRING"] = encode_wsgi_text(query_string)

            # 2. Önbellek (yalnızca GET). İsabet de denetim/performans kaydından geçer.
            request_headers = _wsgi_request_headers(environ) if options.cache is not None else {}
            cache_key = cache_key_for(
                options, method, _wsgi_host(environ), _wsgi_full_path(environ, path), query_string, request_headers
            )
            cached = cached_response_for(options, cache_key, request_headers)
            if cached:
                audit.record(cached.status)
                # Uygulamanın özgün durum satırı yinelenir (ASGI'den gelen girdide yoktur).
                start_response(cached.status_line or _status_line(cached.status), headers_as(cached.headers, as_bytes=False))
                return [cached.body]

            # 3. Gövde: her metotta, gövde taşıyan her istek
            self._prepare_body(environ, method)
        except Exception as error:
            return respond_error(error)

        # 4. Uygulama. Yanıt akış halinde iletilir; yalnızca şifreli JSON yanıtlar (çözmek için)
        #    biriktirilir, önbellek için gövde ayrıca kopyalanır.
        capture = CacheCapture(options, cache_key, request_headers)
        state: Dict[str, Any] = {"status": None, "headers": [], "forwarded": False, "buffering": False, "written": []}

        def app_start_response(status, response_headers, exc_info=None):
            state["status"] = status
            state["headers"] = list(response_headers)
            content_type = _wsgi_header(state["headers"], "content-type")
            state["buffering"] = buffers_response(options, content_type, _wsgi_header(state["headers"], "content-length"))
            capture.start(_strict_status_code(status), state["headers"], status if isinstance(status, str) else None)
            if state["buffering"]:
                # `write()` ile yazılan veri de gövdenin parçasıdır; atılmaz, biriktirilir. Biriktirme
                # bırakıldıysa (sınır aşıldı) doğrudan sunucuya yazılır.
                def buffering_write(data: bytes):
                    if state["buffering"]:
                        state["written"].append(data)
                    else:
                        state["write"](data)

                return buffering_write
            state["forwarded"] = True
            write = start_response(status, response_headers, exc_info)

            def capturing_write(data: bytes):
                # `write()` ile yazılan veri de gövdenin parçasıdır: önbellek kopyasında eksik kalmamalı.
                capture.add(data)
                return write(data)

            return capturing_write

        try:
            response_iterable = self.app(environ, app_start_response)
        except Exception as error:
            return respond_error(error, sys.exc_info() if state["forwarded"] else None)

        return self._relay(response_iterable, state, start_response, respond_error, capture, audit)

    def _relay(self, response_iterable, state, start_response, respond_error, capture: CacheCapture, audit) -> Iterator[bytes]:
        """Uygulamanın yanıtını parça parça iletir (SSE ve sonsuz üreteçler tek blokta toplanmaz)."""
        options = self.options
        buffered: List[bytes] = []
        buffered_size = 0
        sent_any = False
        try:
            for chunk in response_iterable:
                if state["buffering"]:
                    buffered.append(chunk)
                    buffered_size += len(chunk)
                    if buffered_size + sum(map(len, state["written"])) > options.crypto_max_response_bytes:
                        # Sınırı aşan (ya da bitmeyen) yanıt belleğe alınmaz: çözülmeden akmaya devam eder.
                        oversized_response(options)
                        state["buffering"] = False
                        state["forwarded"] = True
                        state["write"] = start_response(state["status"], state["headers"])
                        capture.abandon()
                        sent_any = True
                        yield b"".join(state["written"]) + b"".join(buffered)
                        buffered = []
                else:
                    capture.add(chunk)
                    sent_any = sent_any or bool(chunk)
                    yield chunk

            headers = state["headers"]
            body: Optional[bytes] = None
            if state["buffering"]:
                body = b"".join(state["written"]) + b"".join(buffered)
                decrypted = decrypt_json_response(body, _wsgi_header(headers, "content-type"), options)
                if decrypted is not None:
                    body = decrypted
                    headers = with_content_length(headers, len(body))
                start_response(state["status"], headers)
                sent_any = True
                yield body

            status_code = _status_code(state["status"])
            capture.commit(status_code, headers, body)
            audit.record(status_code)
        except GeneratorExit:
            raise  # sunucu yanıtı yarıda kesti (istemci koptu): önbelleğe yazılmaz
        except Exception as error:
            if sent_any:
                # Gövdenin bir kısmı gitti: durum kodu değiştirilemez, hata yalnızca loglanır.
                masked_error_body(error)
                audit.record(_status_code(state["status"]))
            else:
                yield from respond_error(error, sys.exc_info() if state["forwarded"] else None)
        finally:
            capture.abandon()  # tamamlanmayan yanıtın kopyası ve ayrılan yeri bırakılır
            close = getattr(response_iterable, "close", None)
            if close:
                close()

    def _prepare_body(self, environ, method: str) -> None:
        """Gövdeyi işler ve `wsgi.input` akışını uygulamanın okuyacağı baytlarla değiştirir."""
        options = self.options
        content_type = environ.get("CONTENT_TYPE", "")
        content_length = parse_content_length(environ.get("CONTENT_LENGTH"))
        reject_ambiguous_framing(content_length, environ.get("HTTP_TRANSFER_ENCODING"))
        strategy = body_strategy(content_type, options)

        prefix = b""
        if strategy == PEEK:
            prefix, is_json = _peek_wsgi_body(environ, content_length, options)
            if not is_json:
                if prefix:
                    environ["wsgi.input"] = _PrefixedStream(prefix, environ["wsgi.input"])
                return
        elif strategy != BUFFER:
            # multipart / şema varken JSON olmayan gövde: okunmaz, değiştirilmez.
            has_body = bool(content_length) or (content_length is None and _wsgi_has_unknown_length_body(environ))
            check_unbuffered_body(method, content_type, has_body, options)
            return

        raw = _read_wsgi_body(environ, content_length, options, prefix)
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
