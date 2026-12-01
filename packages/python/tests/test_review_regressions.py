"""
İkinci inceleme turunda bulunan açıkların regresyon testleri (P1–P12 ve her iki dile ortak
F2, F3, F5, F7, F8, F10, F11). Senaryolar gerçek FastAPI / Flask uygulamaları, elle kurulan
ASGI iletileri ve gerçek bir werkzeug sunucusu üzerinden çalışır.
"""

import asyncio
import io
import json
import socket
import threading
import time

import pytest
from flask import Flask, jsonify, request as flask_request
from werkzeug.serving import make_server
from werkzeug.test import create_environ, run_wsgi_app

from test_middleware_pipeline import (  # noqa: F401  (make: pytest fixture)
    JSON,
    Recorder,
    _record_start_response,
    _scope,
    make,
    post_json,
    scripted_receive,
)
from vibeshield import (
    VibeShieldASGIMiddleware,
    VibeShieldSanitizationError,
    VibeShieldWSGIMiddleware,
    protect_flask_app,
    validate_query_pairs,
    validate_schema,
)
from vibeshield.core.cache.cache import CachedResponse, VibeShieldCache
from vibeshield.core.cache.cache_policy import build_cache_key
from vibeshield.adapters.middleware import global_cache
from vibeshield.adapters.request_validator import validate_request
from vibeshield.core.validation.schema_validator import MAX_VALIDATION_ERRORS, _anchor_dollar
from vibeshield.core.crypto.crypto import process_crypto_fields

SECRET = "a-test-secret-key-of-32-bytes!!!"
REQUIRED_SCHEMA = {"name": {"type": "string", "required": True}}
OPTIONAL_SCHEMA = {"name": {"type": "string"}}


# ---------------------------------------------------------------------------
# P1: ambiguous framing (Content-Length together with Transfer-Encoding: chunked)
# ---------------------------------------------------------------------------

def _raw_http(port: int, data: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as connection:
        connection.sendall(data)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    return b"".join(chunks)


@pytest.fixture
def werkzeug_server():
    servers = []

    def start(**options) -> int:
        app = Flask(__name__)

        @app.route("/e", methods=["POST", "DELETE", "PUT"])
        def echo():
            return jsonify(got=flask_request.get_json(force=True, silent=True))

        protect_flask_app(app, **options)
        server = make_server("127.0.0.1", 0, app, threaded=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_port

    yield start
    for server in servers:
        server.shutdown()


HOSTILE = b'{"$where":"1","a":"<script>x</script>b"}'
CHUNKED = b"%x\r\n" % len(HOSTILE) + HOSTILE + b"\r\n0\r\n\r\n"


def _chunked_request(method: bytes, extra_headers: bytes = b"") -> bytes:
    return (
        method + b" /e HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\n"
        + extra_headers + b"Transfer-Encoding: chunked\r\n\r\n" + CHUNKED
    )


@pytest.mark.parametrize("method", [b"POST", b"DELETE"])
def test_real_server_chunked_body_is_sanitized(werkzeug_server, method):
    response = _raw_http(werkzeug_server(), _chunked_request(method))
    assert response.startswith(b"HTTP/1.1 200")
    assert json.loads(response.split(b"\r\n\r\n", 1)[1]) == {"got": {"a": "b"}}


@pytest.mark.parametrize("method", [b"POST", b"DELETE"])
@pytest.mark.parametrize("content_length", [b"0", b"2", b"40"])
def test_real_server_content_length_with_chunked_is_rejected(werkzeug_server, method, content_length):
    """Eskiden `Content-Length: 0` esas alınıyor, werkzeug ise parçalı gövdeyi Flask'a temizlenmeden veriyordu."""
    for options in ({}, {"validation_schema": REQUIRED_SCHEMA}):
        response = _raw_http(werkzeug_server(**options), _chunked_request(method, b"Content-Length: " + content_length + b"\r\n"))
        assert response.startswith(b"HTTP/1.1 400")
        assert b"$where" not in response and b"script" not in response


def test_real_server_chunked_body_is_validated(werkzeug_server):
    response = _raw_http(werkzeug_server(validation_schema=REQUIRED_SCHEMA), _chunked_request(b"DELETE"))
    assert response.startswith(b"HTTP/1.1 400")


@pytest.mark.asyncio
async def test_asgi_content_length_with_chunked_is_rejected():
    called = []

    async def app(scope, receive, send):
        called.append(True)

    headers = [(b"content-type", b"application/json"), (b"content-length", b"0"), (b"transfer-encoding", b"Chunked")]
    send = Recorder()
    await VibeShieldASGIMiddleware(app)(_scope(headers=headers), scripted_receive([{"type": "http.request", "body": HOSTILE}]), send)
    assert send.starts[0]["status"] == 400
    assert called == []


def test_wsgi_unknown_length_body_is_read_to_eof_under_the_cap():
    def app(environ, start_response):
        start_response("200 OK", [])
        return [environ["wsgi.input"].read()]

    def environ(body):
        env = create_environ("/x", method="POST", input_stream=io.BytesIO(body), content_type="application/json")
        env.pop("CONTENT_LENGTH", None)
        env["wsgi.input_terminated"] = True
        return env

    app_iter, status, _ = run_wsgi_app(VibeShieldWSGIMiddleware(app), environ(HOSTILE))
    assert json.loads(b"".join(app_iter)) == {"a": "b"}
    _, status, _ = run_wsgi_app(VibeShieldWSGIMiddleware(app, max_body_bytes=8), environ(HOSTILE))
    assert status.startswith("413")


# ---------------------------------------------------------------------------
# P3: WSGI responses are streamed, not joined
# ---------------------------------------------------------------------------

def test_wsgi_streaming_response_is_not_buffered():
    closed = []

    class Endless:
        def __iter__(self):
            count = 0
            while True:
                count += 1
                yield b"data: %d\n\n" % count

        def close(self):
            closed.append(True)

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/event-stream")])
        return Endless()

    calls, start_response = _record_start_response()
    for options in ({}, {"cache_enabled": True}, {"crypto_secret": SECRET, "crypto_fields": ["ssn"]}):
        global_cache.clear()
        stream = iter(VibeShieldWSGIMiddleware(app, **options)(create_environ("/sse"), start_response))
        assert [next(stream), next(stream), next(stream)] == [b"data: 1\n\n", b"data: 2\n\n", b"data: 3\n\n"]
        stream.close()
    assert closed == [True, True, True]
    assert [status for status, _ in calls] == ["200 OK"] * 3


def test_wsgi_chunks_arrive_as_the_application_produces_them():
    produced = []

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            for index in range(3):
                produced.append(index)
                yield b"chunk%d" % index

        return generate()

    _, start_response = _record_start_response()
    stream = iter(VibeShieldWSGIMiddleware(app)(create_environ("/x"), start_response))
    assert next(stream) == b"chunk0"
    assert produced == [0]
    assert list(stream) == [b"chunk1", b"chunk2"]


# ---------------------------------------------------------------------------
# P4: cache stores complete responses only, never SSE, and converts header types
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_asgi_partial_response_is_not_cached():
    """İstemci akışın ortasında koparsa yarım gövde önbelleğe yazılıp sonraki istemciye sunulmamalı."""
    global_cache.clear()
    calls = []

    async def app(scope, receive, send):
        calls.append(True)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"part-1,", "more_body": True})
        if len(calls) == 1:
            return  # istemci koptu: son ileti hiç gönderilmedi
        await send({"type": "http.response.body", "body": b"part-2", "more_body": False})

    middleware = VibeShieldASGIMiddleware(app, cache_enabled=True)

    async def get():
        send = Recorder()
        await middleware(_scope("GET", headers=[], path="/report"), scripted_receive([{"type": "http.request", "body": b""}]), send)
        return send.body

    assert await get() == b"part-1,"
    assert await get() == b"part-1,part-2"   # uygulama yeniden çağrıldı
    assert await get() == b"part-1,part-2"   # artık önbellekten
    assert len(calls) == 2


def test_wsgi_partial_response_is_not_cached():
    global_cache.clear()
    calls = []

    def app(environ, start_response):
        calls.append(True)
        start_response("200 OK", [("Content-Type", "text/plain")])
        return iter([b"part-1,", b"part-2"])

    middleware = VibeShieldWSGIMiddleware(app, cache_enabled=True)
    _, start_response = _record_start_response()
    stream = iter(middleware(create_environ("/report"), start_response))
    assert next(stream) == b"part-1,"
    stream.close()  # sunucu yanıtı yarıda kesti

    assert b"".join(middleware(create_environ("/report"), start_response)) == b"part-1,part-2"
    assert b"".join(middleware(create_environ("/report"), start_response)) == b"part-1,part-2"
    assert len(calls) == 2


def test_wsgi_failed_response_is_not_cached():
    global_cache.clear()
    calls = []

    def app(environ, start_response):
        calls.append(True)
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            yield b"part-1,"
            if len(calls) == 1:
                raise RuntimeError("boom")
            yield b"part-2"

        return generate()

    middleware = VibeShieldWSGIMiddleware(app, cache_enabled=True)
    _, start_response = _record_start_response()
    assert b"".join(middleware(create_environ("/r"), start_response)) == b"part-1,"
    assert b"".join(middleware(create_environ("/r"), start_response)) == b"part-1,part-2"
    assert len(calls) == 2


def test_event_streams_are_never_cached(make):
    harness = make(cache_enabled=True)
    assert harness.request("GET", "/echo?a=1")[0] == 200
    assert harness.request("GET", "/echo?a=1")[0] == 200
    assert harness.calls == 1  # sıradan GET önbelleğe alınır

    global_cache.clear()
    calls = []

    def sse(environ, start_response):
        calls.append(True)
        start_response("200 OK", [("Content-Type", "text/event-stream; charset=utf-8")])
        return [b"data: 1\n\n"]

    middleware = VibeShieldWSGIMiddleware(sse, cache_enabled=True)
    _, start_response = _record_start_response()
    for _ in range(2):
        assert b"".join(middleware(create_environ("/sse"), start_response)) == b"data: 1\n\n"
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_asgi_event_streams_are_never_cached():
    global_cache.clear()
    calls = []

    async def app(scope, receive, send):
        calls.append(True)
        await send({"type": "http.response.start", "status": 200, "headers": [(b"Content-Type", b"Text/Event-Stream")]})
        await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": False})

    middleware = VibeShieldASGIMiddleware(app, cache_enabled=True)
    for _ in range(2):
        await middleware(_scope("GET", headers=[], path="/sse"), scripted_receive([{"type": "http.request", "body": b""}]), Recorder())
    assert len(calls) == 2


@pytest.mark.asyncio
async def test_cached_headers_match_the_protocol():
    """WSGI `start_response` metin, ASGI bayt başlık ister; önbellek ikisi arasında paylaşılabilir."""
    # Paylaşım açıkça verilen `cache_store` ile olur; anahtar varsayılan anahtardır (sunucu adı dahil).
    store = VibeShieldCache()
    store.set(build_cache_key("GET", "localhost", "/shared", ""), CachedResponse(200, [(b"content-type", b"text/plain"), ("x-mixed", b"1")], b"cached"), 60)

    calls = []

    def start_response(status, headers, exc_info=None):
        calls.append((status, headers))

    body = VibeShieldWSGIMiddleware(lambda *a: None, cache_enabled=True, cache_store=store)(create_environ("/shared"), start_response)
    assert body == [b"cached"]
    assert calls == [("200 OK", [("content-type", "text/plain"), ("x-mixed", "1")])]

    send = Recorder()
    middleware = VibeShieldASGIMiddleware(None, cache_enabled=True, cache_store=store)
    await middleware(_scope("GET", headers=[(b"host", b"localhost")], path="/shared"), scripted_receive([]), send)
    assert send.starts[0]["headers"] == [(b"content-type", b"text/plain"), (b"x-mixed", b"1")]
    assert send.body == b"cached"


# ---------------------------------------------------------------------------
# P5: every body the framework would parse as JSON is sanitized
# ---------------------------------------------------------------------------

HOSTILE_OBJECT = {"a": {"$ne": 1}, "b": "<script>x</script>ok"}
CLEAN_OBJECT = {"a": {}, "b": "ok"}


@pytest.mark.parametrize("content_type", [
    "application/a+b+json", "application/*+json", "application/x y+json", "APPLICATION/Vnd.Custom+JSON; v=1",
])
def test_loose_json_media_types_are_sanitized_and_validated(make, content_type):
    harness = make()
    status, data = post_json(harness, HOSTILE_OBJECT, content_type=content_type)
    assert status == 200
    assert json.loads(data["body"]) == CLEAN_OBJECT

    strict = make(validation_schema={"age": {"type": "number", "max": 120}})
    assert post_json(strict, {"age": 99999}, content_type=content_type)[0] == 400
    assert post_json(strict, {"age": 30}, content_type=content_type)[0] == 200


@pytest.mark.parametrize("content_type", [
    "application/octet-stream", "text/xml", "application/x-ndjson", "application/jsonp", "text/x+json", "image/png", "weird", None,
])
@pytest.mark.parametrize("prefix", [b"", b" \r\n\t", b"\xef\xbb\xbf"])
def test_json_shaped_bodies_are_sanitized_whatever_the_content_type(make, content_type, prefix):
    """`await request.json()` / `get_json(force=True)` içerik tipine bakmaz; ara katman da bakmamalı."""
    harness = make()
    headers = {"Content-Type": content_type} if content_type else {}
    for payload, expected in ((HOSTILE_OBJECT, CLEAN_OBJECT), ([{"$where": "1", "k": "<b>v</b>"}], [{"k": "v"}])):
        status, data = harness.request("POST", content=prefix + json.dumps(payload).encode("utf-8"), headers=headers)
        assert status == 200
        assert json.loads(data["body"]) == expected


def test_json_shaped_utf16_body_is_sanitized(make):
    harness = make()
    status, data = harness.request("POST", content=json.dumps(HOSTILE_OBJECT).encode("utf-16"), headers={"Content-Type": "text/plain"})
    assert json.loads(bytes.fromhex(data["hex"])) == CLEAN_OBJECT


@pytest.mark.parametrize("body", [b"{not json at all", b"[1, 2", b'{"a": 1} trailing', b"{\x00\xff\xfe binary"])
def test_brace_prefixed_bodies_that_are_not_json_pass_byte_for_byte(make, body):
    harness = make()
    status, data = harness.request("POST", content=body, headers={"Content-Type": "application/octet-stream"})
    assert status == 200
    assert data["hex"] == body.hex()


def test_json_shaped_body_over_the_limit_gets_413_but_other_bodies_stream(make):
    harness = make(max_body_bytes=64)
    binary = b"\x89PNG" + b"x" * 500
    assert harness.request("POST", content=binary, headers={"Content-Type": "image/png"})[0] == 200
    status, _ = harness.request("POST", content=b'{"a": "' + b"x" * 500 + b'"}', headers={"Content-Type": "image/png"})
    assert status == 413
    assert harness.request("POST", content=b"  " + b"x" * 500, headers={"Content-Type": "text/plain"})[0] == 200


def test_multipart_starting_with_a_brace_is_treated_like_any_other_json_looking_body(make):
    """
    F1 (crypto review): a body labelled multipart that starts with `{` used to be forwarded unread, so a
    JSON body with that label skipped sanitisation and field encryption. It is now peeked like every
    other type: buffered (and therefore limited), sanitised when it is JSON, replayed untouched when not.
    """
    headers = {"Content-Type": "multipart/form-data; boundary=x"}
    body = b'{"$where": 1}' + b"x" * 100
    assert make(max_body_bytes=16).request("POST", content=body, headers=headers)[0] == 413
    status, data = make().request("POST", content=body, headers=headers)
    assert status == 200 and data["hex"] == body.hex()  # JSON değil: aynen geçer
    status, data = make().request("POST", content=b'{"$where": 1, "a": "<b>x</b>"}', headers=headers)
    assert status == 200 and json.loads(data["body"]) == {"a": "x"}
    # Gerçek multipart gövdesi (`--sınır`) sınırdan etkilenmez ve okunmaz.
    real = b"--x\r\n\r\n" + b'{"$where": 1}' * 20 + b"\r\n--x--"
    status, data = make(max_body_bytes=16).request("POST", content=real, headers=headers)
    assert status == 200 and data["hex"] == real.hex()


@pytest.mark.asyncio
async def test_asgi_peek_spans_chunks_and_replays_them_untouched():
    seen = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            seen.append(message.get("body"))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    def chunks(*bodies):
        return [{"type": "http.request", "body": body, "more_body": index < len(bodies) - 1} for index, body in enumerate(bodies)]

    headers = [(b"content-type", b"application/octet-stream")]
    # yalnızca boşluk taşıyan ilk parçalar: karar sonraki parçada verilir
    await VibeShieldASGIMiddleware(app)(_scope(headers=headers), scripted_receive(chunks(b" \n", b"\t", b'{"$ne": 1, "a"', b': "<b>x</b>"}')), Recorder())
    assert seen == [b'{"a": "x"}']

    seen.clear()
    await VibeShieldASGIMiddleware(app)(_scope(headers=headers), scripted_receive(chunks(b"  ", b"PK\x03\x04", b"{rest}")), Recorder())
    assert seen == [b"  ", b"PK\x03\x04", b"{rest}"]


def test_wsgi_peeked_stream_supports_every_read_style():
    body = b"line one\nline two\nline three"
    results = {}

    def app(environ, start_response):
        stream = environ["wsgi.input"]
        results["readline"] = stream.readline()
        results["sized"] = stream.read(4)
        results["rest"] = stream.read()
        start_response("200 OK", [])
        return [b""]

    environ = create_environ("/x", method="POST", input_stream=io.BytesIO(body), content_type="text/plain")
    run_wsgi_app(VibeShieldWSGIMiddleware(app), environ)
    assert results == {"readline": b"line one\n", "sized": b"line", "rest": b" two\nline three"}


# ---------------------------------------------------------------------------
# P6 / P10: response handling with crypto enabled
# ---------------------------------------------------------------------------

CRYPTO = {"crypto_secret": SECRET, "crypto_fields": ["ssn"]}
JSON_START = {"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]}


@pytest.mark.asyncio
async def test_asgi_crypto_response_is_released_before_the_application_returns():
    """BackgroundTasks yanıtı geciktirmemeli; başarısız bir arka plan görevi 200'ü 500'e çevirmemeli."""
    send = Recorder()
    observed = {}

    async def app(scope, receive, send_message):
        await send_message(JSON_START)
        await send_message({"type": "http.response.body", "body": b'{"ok": true}', "more_body": False})
        observed["sent_before_background_task"] = [message["type"] for message in send.messages]
        raise RuntimeError("background task failed")

    await VibeShieldASGIMiddleware(app, **CRYPTO)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert observed["sent_before_background_task"] == ["http.response.start", "http.response.body"]
    assert [start["status"] for start in send.starts] == [200]
    assert send.body == b'{"ok": true}'


@pytest.mark.asyncio
async def test_asgi_crypto_does_not_buffer_non_json_streams():
    send = Recorder()
    progress = []

    async def app(scope, receive, send_message):
        await send_message({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/event-stream")]})
        for index in range(3):
            await send_message({"type": "http.response.body", "body": b"data: %d\n\n" % index, "more_body": True})
            progress.append(len(send.messages))
        await send_message({"type": "http.response.body", "body": b"", "more_body": False})

    await VibeShieldASGIMiddleware(app, **CRYPTO)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert progress == [2, 3, 4]


@pytest.mark.asyncio
async def test_asgi_crypto_still_decrypts_chunked_json_responses():
    encrypted = process_crypto_fields({"ssn": "123-45-6789", "name": "Ada"}, ["ssn"], True, SECRET)
    payload = json.dumps(encrypted).encode("utf-8")

    async def app(scope, receive, send_message):
        await send_message({**JSON_START, "headers": [(b"content-type", b"application/problem+json"), (b"content-length", str(len(payload)).encode())]})
        await send_message({"type": "http.response.body", "body": payload[:10], "more_body": True})
        await send_message({"type": "http.response.body", "body": payload[10:], "more_body": False})

    send = Recorder()
    await VibeShieldASGIMiddleware(app, **CRYPTO)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert json.loads(send.body) == {"ssn": "123-45-6789", "name": "Ada"}
    assert dict(send.starts[0]["headers"])[b"content-length"] == str(len(send.body)).encode()
    assert len(send.starts) == 1


@pytest.mark.asyncio
async def test_asgi_crypto_forwards_unknown_message_types():
    """`http.response.pathsend` gibi iletiler biriktirme sırasında atılmamalı."""
    async def app(scope, receive, send_message):
        await send_message(JSON_START)
        await send_message({"type": "http.response.body", "body": b'{"partial":', "more_body": True})
        await send_message({"type": "http.response.pathsend", "path": "/srv/file.json"})

    send = Recorder()
    await VibeShieldASGIMiddleware(app, **CRYPTO)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert [message["type"] for message in send.messages] == ["http.response.start", "http.response.body", "http.response.pathsend"]
    assert send.messages[1] == {"type": "http.response.body", "body": b'{"partial":', "more_body": True}
    assert send.messages[2]["path"] == "/srv/file.json"


@pytest.mark.asyncio
@pytest.mark.parametrize("options", [{}, CRYPTO, {"cache_enabled": True}])
async def test_asgi_silent_application_gets_no_fabricated_response(options):
    global_cache.clear()

    async def app(scope, receive, send_message):
        return None

    send = Recorder()
    await VibeShieldASGIMiddleware(app, **options)(_scope("GET", headers=[], path="/silent"), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert send.messages == []


@pytest.mark.asyncio
async def test_asgi_crypto_start_without_final_body_is_passed_on_as_is():
    async def app(scope, receive, send_message):
        await send_message(JSON_START)
        await send_message({"type": "http.response.body", "body": b"[1,", "more_body": True})

    send = Recorder()
    await VibeShieldASGIMiddleware(app, **CRYPTO)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert send.messages == [JSON_START, {"type": "http.response.body", "body": b"[1,", "more_body": True}]


def test_wsgi_crypto_keeps_data_written_through_write():
    encrypted = process_crypto_fields({"ssn": "123-45-6789"}, ["ssn"], True, SECRET)
    payload = json.dumps(encrypted).encode("utf-8")

    def app(environ, start_response):
        write = start_response("200 OK", [("Content-Type", "application/json")])
        write(payload[:7])
        return [payload[7:]]

    calls, start_response = _record_start_response()
    body = b"".join(VibeShieldWSGIMiddleware(app, **CRYPTO)(create_environ("/x"), start_response))
    assert json.loads(body) == {"ssn": "123-45-6789"}
    assert [status for status, _ in calls] == ["200 OK"]


def test_wsgi_crypto_does_not_buffer_non_json_streams():
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])

        def endless():
            while True:
                yield b"tick"

        return endless()

    _, start_response = _record_start_response()
    stream = iter(VibeShieldWSGIMiddleware(app, **CRYPTO)(create_environ("/x"), start_response))
    assert [next(stream), next(stream)] == [b"tick", b"tick"]
    stream.close()


# ---------------------------------------------------------------------------
# P8: raw non-ASCII in the WSGI query string
# ---------------------------------------------------------------------------

def _latin1_view(text: str) -> str:
    return text.encode("utf-8").decode("latin-1")


def _query_seen_by_app(query_string: str, **options):
    seen = {}

    def app(environ, start_response):
        seen["query"] = environ["QUERY_STRING"]
        start_response("200 OK", [])
        return [b""]

    environ = create_environ("/x")
    environ["QUERY_STRING"] = query_string
    app_iter, status, _ = run_wsgi_app(VibeShieldWSGIMiddleware(app, **options), environ)
    return status, seen.get("query"), b"".join(app_iter)


def test_wsgi_raw_non_ascii_query_is_not_double_encoded():
    raw = _latin1_view("q=é&x=1")
    assert _query_seen_by_app(raw) == ("200 OK", raw, b"")

    # temizleme sorguyu değiştirdiğinde değer bir kez (UTF-8 olarak) kodlanır: é -> %C3%A9
    status, query, _ = _query_seen_by_app(_latin1_view("q=é<b>x</b>"))
    assert query == "q=%C3%A9x"


def test_wsgi_query_schema_counts_characters_not_bytes():
    schema = {"q": {"type": "string", "max": 1}}
    status, query, _ = _query_seen_by_app(_latin1_view("q=é"), query_schema=schema)
    assert status == "200 OK" and query == "q=%C3%A9"
    assert _query_seen_by_app(_latin1_view("q=éé"), query_schema=schema)[0].startswith("400")


def test_wsgi_undecodable_query_is_a_400():
    status, query, body = _query_seen_by_app("q=\xff\xfe")
    assert status.startswith("400") and query is None
    assert json.loads(body)["message"] == "Malformed query string"


# ---------------------------------------------------------------------------
# P11: a schema with a required field needs a body on every method but GET / HEAD / OPTIONS
# ---------------------------------------------------------------------------

def test_required_schema_rejects_bodiless_delete(make):
    harness = make(validation_schema=REQUIRED_SCHEMA)
    status, data = harness.request("DELETE", headers=JSON)
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]
    assert harness.request("DELETE")[0] == 400
    assert harness.calls == 0

    assert harness.request("GET")[0] == 200
    assert post_json(harness, {"name": "x"}, method="DELETE")[0] == 200


def test_optional_only_schema_still_allows_bodiless_delete(make):
    harness = make(validation_schema=OPTIONAL_SCHEMA)
    assert harness.request("DELETE")[0] == 200
    assert harness.request("POST", headers=JSON)[0] == 400


@pytest.mark.parametrize("method,expected", [("GET", 200), ("HEAD", 200), ("OPTIONS", 200), ("DELETE", 400), ("PROPFIND", 400), ("POST", 400)])
def test_wsgi_bodiless_methods_with_a_required_schema(method, expected):
    def app(environ, start_response):
        start_response("200 OK", [])
        return [b""]

    middleware = VibeShieldWSGIMiddleware(app, validation_schema=REQUIRED_SCHEMA)
    _, status, _ = run_wsgi_app(middleware, create_environ("/x", method=method))
    assert int(status.split()[0]) == expected


def test_decorator_rejects_bodiless_delete_when_a_field_is_required():
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient

    fastapi_app = FastAPI()

    @fastapi_app.delete("/required")
    @validate_request(REQUIRED_SCHEMA)
    async def required(request: Request):
        return {"ran": True}

    @fastapi_app.delete("/optional")
    @validate_request(OPTIONAL_SCHEMA)
    async def optional(request: Request):
        return {"ran": True}

    client = TestClient(fastapi_app)
    assert client.delete("/required").status_code == 400
    assert client.delete("/optional").status_code == 200

    flask_app = Flask(__name__)

    @flask_app.route("/required", methods=["DELETE", "GET"])
    @validate_request(REQUIRED_SCHEMA)
    def flask_required():
        return jsonify(ran=True)

    flask_client = flask_app.test_client()
    assert flask_client.delete("/required").status_code == 400
    assert flask_client.get("/required").status_code == 200


# ---------------------------------------------------------------------------
# F5 / P2: errors are capped and validation stops working once the cap is hit
# ---------------------------------------------------------------------------

def test_error_cap_stops_the_walk():
    schema = {"v": {"type": "array", "elementSchema": {"type": "number"}}}
    data = {"v": ["x"] * 500_000}
    start = time.perf_counter()
    result = validate_schema(data, schema)
    elapsed = time.perf_counter() - start
    assert len(result["errors"]) == MAX_VALIDATION_ERRORS + 1 == 101
    assert result["errors"][-1] == {"field": "", "message": "Too many validation errors"}
    assert elapsed < 0.05

    unknown = validate_schema({f"k{index}": 1 for index in range(100_000)}, {"a": {"type": "string"}})
    assert len(unknown["errors"]) == 101

    query = validate_query_pairs([("ids", "x")] * 100_000, {"ids": {"type": "array", "elementSchema": {"type": "number"}}})
    assert len(query["errors"]) == 101

    freeform = validate_schema({"o": [float("inf")] * 100_000}, {"o": {"type": "array"}})
    assert len(freeform["errors"]) == 101


def test_huge_invalid_array_gets_a_small_400(make):
    harness = make(validation_schema={"v": {"type": "array", "elementSchema": {"type": "number"}}})
    body = b'{"v": [' + b'"x",' * 200_000 + b'"x"]}'
    if harness.kind == "asgi":
        response = harness.client.post("/echo", content=body, headers=JSON)
        size = len(response.content)
        status = response.status_code
    else:
        response = harness.client.post("/echo", data=body, headers=JSON)
        size, status = len(response.data), response.status_code
    assert status == 400
    assert size < 20_000


# ---------------------------------------------------------------------------
# F8 / P9: the submitted key is not echoed in the message and long paths are truncated
# ---------------------------------------------------------------------------

def test_megabyte_key_does_not_produce_a_megabyte_response(make):
    harness = make(validation_schema=OPTIONAL_SCHEMA)
    key = "k" * 1_000_000
    body = json.dumps({key: 1}).encode("utf-8")
    response = harness.client.post("/echo", **({"content": body} if harness.kind == "asgi" else {"data": body}), headers=JSON)
    payload = response.content if harness.kind == "asgi" else response.data
    assert len(payload) < 1_000
    assert json.loads(payload)["errors"] == [{"source": "body", "field": "k" * 100 + "…", "message": "Unknown field is not allowed"}]


# ---------------------------------------------------------------------------
# F10 / P12: non-finite numbers, number formatting, `[]…]` classes
# ---------------------------------------------------------------------------

HUGE = "1" + "0" * 400


def test_numbers_outside_the_double_range_are_not_numbers():
    schema = {"n": {"type": "number"}}
    for value, name in ((10 ** 400, "Infinity"), (-(10 ** 400), "-Infinity"), (float("inf"), "Infinity"), (float("nan"), "NaN")):
        result = validate_schema({"n": value}, schema)
        assert result["errors"] == [{"field": "n", "message": f"Expected type number, got {name}", "expected": "number"}]
    assert validate_schema({"n": 2 ** 1023}, schema)["valid"] is True
    assert validate_schema({"n": 10 ** 400}, {"n": {"type": "string"}})["errors"][0]["message"] == "Expected type string, got Infinity"


@pytest.mark.parametrize("value", [float("inf"), float("-inf"), float("nan"), 10 ** 400])
def test_non_finite_numbers_are_rejected_inside_freeform_values(value):
    for data, schema, field in (
        ({"m": {"x": value}}, {"m": {"type": "object"}}, "m.x"),
        ({"m": [1, [value]]}, {"m": {"type": "array"}}, "m[1][0]"),
        ({"m": {"a": [{"b": value}]}}, {"m": {"type": "object"}}, "m.a[0].b"),
    ):
        result = validate_schema(data, schema)
        assert result["errors"] == [{"field": field, "message": "Number must be finite"}]
        assert result["sanitized_data"] is None


def test_huge_integer_in_a_request_body_is_rejected(make):
    harness = make(validation_schema={"n": {"type": "number"}, "m": {"type": "object"}})
    status, data = post_json(harness, ('{"n": %s}' % HUGE).encode())
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "n", "message": "Expected type number, got Infinity"}]
    status, data = post_json(harness, ('{"m": {"x": %s}}' % HUGE).encode())
    assert data["errors"] == [{"source": "body", "field": "m.x", "message": "Number must be finite"}]
    assert harness.calls == 0


def test_bounds_are_written_like_javascript_writes_them():
    def message(rule):
        return validate_schema({"v": 5}, {"v": rule})["errors"][0]["message"]

    assert message({"type": "number", "min": 1e21}) == "Value must be at least 1e+21"
    assert message({"type": "number", "min": 10 ** 21}) == "Value must be at least 1e+21"
    assert message({"type": "number", "min": 10 ** 20}) == "Value must be at least 100000000000000000000"
    assert message({"type": "number", "max": 1e-7}) == "Value must be at most 1e-7"
    assert message({"type": "number", "max": 0.000001}) == "Value must be at most 0.000001"
    assert message({"type": "number", "max": -2.5e-10}) == "Value must be at most -2.5e-10"
    assert message({"type": "number", "min": 123456789.125}) == "Value must be at least 123456789.125"
    assert message({"type": "number", "enum": [1.0, 1e300, -0.0]}) == "Value must be one of: [1, 1e+300, 0]"


def test_pattern_class_that_starts_with_a_closing_bracket():
    assert _anchor_dollar(r"^[]$]+$") == r"^[]$]+\Z"
    assert _anchor_dollar(r"^[^]$]+$") == r"^[^]$]+\Z"
    assert _anchor_dollar(r"[a]$|[$]") == r"[a]\Z|[$]"
    schema = {"v": {"type": "string", "pattern": r"^[]$]+$"}}
    assert validate_schema({"v": "]$]"}, schema)["valid"] is True
    assert validate_schema({"v": "]$]\n"}, schema)["valid"] is False
    assert validate_schema({"v": "a"}, schema)["valid"] is False
    negated = {"v": {"type": "string", "pattern": r"^[^]$]+$"}}
    assert validate_schema({"v": "abc"}, negated)["valid"] is True
    assert validate_schema({"v": "a]"}, negated)["valid"] is False
    assert validate_schema({"v": "abc\n"}, negated)["valid"] is True  # satır sonu sınıfın içindedir


# ---------------------------------------------------------------------------
# P7: string patterns use ASCII classes like JavaScript
# ---------------------------------------------------------------------------

def test_string_patterns_are_ascii_and_compiled_patterns_keep_their_flags():
    import re

    assert validate_schema({"v": "１２３４"}, {"v": {"type": "string", "pattern": r"^\d{4}$"}})["valid"] is False
    assert validate_schema({"v": "1234"}, {"v": {"type": "string", "pattern": r"^\d{4}$"}})["valid"] is True
    assert validate_schema({"v": "café"}, {"v": {"type": "string", "pattern": r"^\w+$"}})["valid"] is False
    assert validate_schema({"v": "a b"}, {"v": {"type": "string", "pattern": r"^a\sb$"}})["valid"] is False
    # çağıranın derlediği desen kendi bayraklarıyla çalışır
    assert validate_schema({"v": "１２３４"}, {"v": {"type": "string", "pattern": re.compile(r"^\d{4}$")}})["valid"] is True
    assert validate_schema({"v": "１２３４"}, {"v": {"type": "string", "pattern": re.compile(r"^\d{4}$", re.ASCII)}})["valid"] is False


# ---------------------------------------------------------------------------
# F2 / F3: crypto key handling and option check
# ---------------------------------------------------------------------------

def test_crypto_fields_drop_prototype_keys_and_bound_the_depth():
    data = {"name": "a", "__proto__": {"admin": True}, "nested": {"constructor": 1, "prototype": 2, "ssn": "1"}}
    result = process_crypto_fields(data, ["ssn"], True, SECRET)
    assert set(result) == {"name", "nested"}
    assert set(result["nested"]) == {"ssn"} and result["nested"]["ssn"].startswith("vs2:")

    deep = "x"
    for _ in range(400):
        deep = [deep]
    with pytest.raises(VibeShieldSanitizationError):
        process_crypto_fields(deep, ["ssn"], True, SECRET)
    ok = "x"
    for _ in range(200):
        ok = {"n": ok}
    assert process_crypto_fields(ok, ["ssn"], True, SECRET) == ok


def test_lone_surrogate_in_an_encrypted_field_is_a_400(make):
    harness = make(crypto_secret=SECRET, crypto_fields=["ssn"])
    status, data = post_json(harness, b'{"ssn": "\\ud800"}')
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]
    assert harness.calls == 0


@pytest.mark.parametrize("secret", ["", None, b"bytes-shorter-than-32-bytes", "a" * 31, 12345, object()])
def test_crypto_fields_without_a_usable_secret_fail_at_construction(secret):
    for cls in (VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware):
        with pytest.raises(TypeError, match="crypto_secret"):
            cls(lambda *args: None, crypto_secret=secret, crypto_fields=["ssn"])
        # alan listesi yoksa şifreleme kapalıdır; anahtar aranmaz
        assert cls(lambda *args: None, crypto_secret=secret, crypto_fields=[]).options.crypto_active is False


# ---------------------------------------------------------------------------
# F11: query validation runs before the cache lookup
# ---------------------------------------------------------------------------

def test_invalid_query_is_not_answered_from_the_cache(make):
    harness = make(cache_enabled=True, key_generator=lambda request: "fixed-key", query_schema={"p": {"type": "number", "min": 1}})
    assert harness.request("GET", "/echo?p=1")[0] == 200
    assert harness.request("GET", "/echo?p=2")[0] == 200   # önbellekten (anahtar sorguyu içermiyor)
    assert harness.calls == 1
    status, data = harness.request("GET", "/echo?p=notnum")
    assert status == 400
    assert data["errors"] == [{"source": "query", "field": "p", "message": "Expected type number, got string"}]


# ---------------------------------------------------------------------------
# F7: deceptive characters (the full table is in the shared vectors)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fmt,value", [
    ("url", "http://\ud800"), ("url", "http://a／b.com"), ("url", "http://exa​mple.com"), ("url", "http://h.com/‮"),
    ("email", "a\ud800@b.co"), ("email", "a‮@b.co"),
])
def test_deceptive_characters_are_rejected(fmt, value):
    assert validate_schema({"v": value}, {"v": {"type": "string", "format": fmt}})["valid"] is False
