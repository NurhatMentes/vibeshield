"""
ASGI / WSGI ara katmanlarının bütünleşik testleri. Aynı senaryolar gerçek FastAPI
(`TestClient`) ve Flask (`test_client`) uygulamaları üzerinden çalıştırılır; protokole özgü
durumlar (kopan bağlantı, parçalı gövde, çift yanıt başlangıcı) elle kurulan `receive` /
`environ` ile sınanır.
"""

import asyncio
import hashlib
import hmac
import io
import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from flask import Flask, jsonify, request as flask_request
from werkzeug.test import create_environ, run_wsgi_app

from vibeshield import RAW_BODY_KEY, VibeShieldASGIMiddleware, VibeShieldSchemaError, VibeShieldWSGIMiddleware, protect_flask_app
from vibeshield.adapters.middleware import global_cache
from vibeshield.adapters.request_pipeline import DEFAULT_MAX_BODY_BYTES

METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]
JSON = {"Content-Type": "application/json"}


def _echo_payload(body: bytes, headers, raw, query_pairs):
    return {
        "body": body.decode("utf-8", "replace"),
        "hex": body.hex(),
        "content_length": headers.get("content-length"),
        "raw": None if raw is None else raw.decode("utf-8", "replace"),
        "raw_hex": None if raw is None else raw.hex(),
        "query": [list(pair) for pair in query_pairs],
    }


class Harness:
    """Aynı uç noktaları iki çatıda kurar ve tek tip bir `request()` sunar."""

    def __init__(self, kind: str, **options):
        self.kind = kind
        self.calls = 0
        if kind == "asgi":
            app = FastAPI()
            app.add_middleware(VibeShieldASGIMiddleware, **options)

            @app.api_route("/echo", methods=METHODS)
            async def echo(request: Request):
                self.calls += 1
                body = await request.body()
                return _echo_payload(body, request.headers, request.scope.get(RAW_BODY_KEY), request.query_params.multi_items())

            @app.get("/item/{name}")
            async def item(name: str, request: Request):
                return {"name": name, "from_request": request.path_params["name"]}

            self.client = TestClient(app, raise_server_exceptions=False)
        else:
            app = Flask(__name__)
            protect_flask_app(app, **options)

            @app.route("/echo", methods=METHODS)
            def echo():
                self.calls += 1
                body = flask_request.get_data()
                headers = {key.lower(): value for key, value in flask_request.headers.items()}
                return jsonify(_echo_payload(body, headers, flask_request.environ.get(RAW_BODY_KEY), flask_request.args.items(multi=True)))

            @app.route("/item/<path:name>")
            def item(name):
                return jsonify({"name": name, "from_request": flask_request.view_args["name"]})

            self.client = app.test_client()

    def request(self, method: str, path: str = "/echo", content: bytes = None, headers: dict = None):
        if self.kind == "asgi":
            response = self.client.request(method, path, content=content, headers=headers)
            return response.status_code, response.json()
        response = self.client.open(path, method=method, data=content, headers=headers)
        return response.status_code, response.get_json()


@pytest.fixture(params=["asgi", "wsgi"])
def make(request):
    global_cache.clear()
    return lambda **options: Harness(request.param, **options)


def post_json(harness: Harness, data, method: str = "POST", content_type: str = "application/json", path: str = "/echo"):
    content = data if isinstance(data, bytes) else json.dumps(data).encode("utf-8")
    return harness.request(method, path, content=content, headers={"Content-Type": content_type})


# ---------------------------------------------------------------------------
# Body sanitization: every method, every JSON content type (P-15, P-04, G-05, G-06)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_body_is_sanitized_for_every_method(make, method):
    harness = make()
    status, data = post_json(harness, {"id": {"$gt": ""}, "x": "<script>alert(1)</script>ok"}, method=method)
    assert status == 200
    assert json.loads(data["body"]) == {"id": {}, "x": "ok"}


@pytest.mark.parametrize("content_type", [
    "Application/JSON",
    "application/json; charset=utf-8",
    "APPLICATION/JSON;CHARSET=UTF-8",
    "application/vnd.api+json",
    "application/problem+json",
])
def test_json_content_type_variants_are_processed(make, content_type):
    harness = make()
    status, data = post_json(harness, {"age": 5, "$where": "1", "x": "<b>y</b>"}, content_type=content_type)
    assert status == 200
    assert json.loads(data["body"]) == {"age": 5, "x": "y"}

    strict = make(validation_schema={"age": {"type": "number", "max": 120}})
    status, _ = post_json(strict, {"age": 99999}, content_type=content_type)
    assert status == 400
    assert strict.calls == 0


def test_utf16_json_body_is_sanitized(make):
    harness = make()
    status, data = post_json(harness, json.dumps({"$where": "1", "ok": "ü"}).encode("utf-16"))
    assert status == 200
    assert json.loads(bytes.fromhex(data["hex"])) == {"ok": "ü"}


@pytest.mark.parametrize("content_type", ["text/plain", "text/plain; charset=utf-8", None])
def test_json_sent_with_a_wrong_content_type_is_still_sanitized(make, content_type):
    harness = make()
    headers = {"Content-Type": content_type} if content_type else {}
    status, data = harness.request("POST", content=b'{"a": {"$ne": 1}, "b": "<i>x</i>"}', headers=headers)
    assert status == 200
    assert json.loads(data["body"]) == {"a": {}, "b": "x"}


def test_plain_text_that_is_not_json_passes_unchanged(make):
    harness = make()
    text = "5 < 10 and <b>bold</b> -- O'Brien \n\"quoted\" 42".encode("utf-8")
    for body in (text, b"123", b'"just a json string <b>"', b"{not json"):
        status, data = harness.request("POST", content=body, headers={"Content-Type": "text/plain"})
        assert status == 200
        assert data["hex"] == body.hex()


def test_urlencoded_form_is_sanitized(make):
    harness = make()
    status, data = harness.request(
        "POST", content=b"name=%3Cb%3EAda%3C%2Fb%3E&%24where=1&user%5B%24ne%5D=x&ok=1&empty=",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert status == 200
    assert data["body"] == "name=Ada&ok=1&empty="
    assert data["content_length"] == str(len(data["body"]))

    clean = b"a=1&b=two+words&c=%C3%BC"
    status, data = harness.request("POST", content=clean, headers={"Content-Type": "Application/X-WWW-Form-Urlencoded"})
    assert data["hex"] == clean.hex()


# ---------------------------------------------------------------------------
# Binary and multipart bodies pass byte-for-byte (P-06, G-08)
# ---------------------------------------------------------------------------

BINARY = bytes(range(256)) + b"--<script>alert(1)</script>--\xff\xfe\x00"


@pytest.mark.parametrize("content_type", [
    "application/octet-stream",
    "image/png",
    "multipart/form-data; boundary=----vibeshield",
    "application/x-protobuf",
    "text/csv",
])
def test_non_json_bodies_pass_byte_for_byte(make, content_type):
    harness = make()
    status, data = harness.request("POST", content=BINARY, headers={"Content-Type": content_type})
    assert status == 200
    assert data["hex"] == BINARY.hex()
    assert data["content_length"] == str(len(BINARY))
    # Belleğe alınmayan gövdenin kopyası tutulmaz.
    assert data["raw"] is None


def test_flask_multipart_upload_survives():
    app = Flask(__name__)
    protect_flask_app(app)

    @app.route("/upload", methods=["POST"])
    def upload():
        uploaded = flask_request.files["file"]
        return jsonify({"field": flask_request.form["field"], "filename": uploaded.filename, "hex": uploaded.read().hex()})

    payload = b"\x89PNG\r\n\x1a\n--<b>\x00\xff binary"
    response = app.test_client().post(
        "/upload", data={"field": "5 < 10 -- ok", "file": (io.BytesIO(payload), "photo.png")}, content_type="multipart/form-data",
    )
    assert response.status_code == 200
    assert response.get_json() == {"field": "5 < 10 -- ok", "filename": "photo.png", "hex": payload.hex()}


def test_large_multipart_is_not_limited_by_max_body_bytes(make):
    harness = make(max_body_bytes=1024)
    body = b"x" * 5000
    status, data = harness.request("POST", content=body, headers={"Content-Type": "multipart/form-data; boundary=x"})
    assert status == 200
    assert len(data["body"]) == 5000


# ---------------------------------------------------------------------------
# Fail closed: nothing unsanitized is forwarded (P-10)
# ---------------------------------------------------------------------------

def _nested(depth: int, leaf):
    value = leaf
    for _ in range(depth):
        value = {"pad": value}
    return value


@pytest.mark.parametrize("depth", [100, 1500, 20000])
def test_too_deep_body_is_rejected_not_forwarded(make, depth):
    harness = make()
    body = ('{"pad":' * depth + '{"$ne": 1}' + "}" * depth).encode("utf-8")
    status, data = post_json(harness, body)
    assert status == 400
    assert data["status"] == "error"
    assert harness.calls == 0


@pytest.mark.parametrize("body", [b'{"a": 1,}', b"{", b"not json", b'{"a": NaN}', b'{"a": Infinity}', b'{"a": -Infinity}', b'{"a": 1e999}', b"\xff\xfe\xfd"])
def test_malformed_json_is_rejected(make, body):
    harness = make()
    status, data = post_json(harness, body)
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]
    assert harness.calls == 0


def test_encryption_failure_is_a_masked_500_and_never_forwards_plaintext(make, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("key service unavailable")

    monkeypatch.setattr("vibeshield.adapters.request_pipeline.process_crypto_fields", broken)
    harness = make(crypto_secret="a-test-secret-key-of-32-bytes!!!", crypto_fields=["ssn"])
    status, data = post_json(harness, {"ssn": "123-45-6789"})
    assert status == 500
    assert data["error"] == "Internal Server Error"
    assert "123-45-6789" not in json.dumps(data)
    assert harness.calls == 0


def test_lone_surrogate_in_a_rewritten_body_is_a_400_not_a_500(make):
    harness = make()
    status, data = post_json(harness, b'{"a": "\\ud800", "$where": 1}')
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]
    assert harness.calls == 0


def test_duplicate_keys_are_collapsed_before_forwarding(make):
    harness = make()
    status, data = post_json(harness, b'{"role": "admin", "role": "user"}')
    assert status == 200
    assert data["body"] == '{"role": "user"}'


# ---------------------------------------------------------------------------
# Raw body stays available; clean bodies are forwarded untouched (P-27, G-09, P-46)
# ---------------------------------------------------------------------------

def test_clean_json_is_forwarded_byte_for_byte_so_signatures_verify(make):
    harness = make()
    payload = '{"id":"evt_1","amount":10.50,"name":"Zoë",  "note":"5 < 10 -- O\'Brien"}'.encode("utf-8")
    signature = hmac.new(b"whsec", payload, hashlib.sha256).hexdigest()
    status, data = post_json(harness, payload)
    assert status == 200
    assert data["hex"] == payload.hex()
    assert data["raw_hex"] == payload.hex()
    assert hmac.new(b"whsec", bytes.fromhex(data["hex"]), hashlib.sha256).hexdigest() == signature


def test_raw_body_is_exposed_when_the_body_was_rewritten(make):
    harness = make()
    payload = b'{"id": "evt_1",   "html": "<b>x</b>", "$set": 1}'
    status, data = post_json(harness, payload)
    assert status == 200
    assert json.loads(data["body"]) == {"id": "evt_1", "html": "x"}
    assert data["raw_hex"] == payload.hex()


def test_content_length_matches_the_rewritten_body(make):
    harness = make()
    status, data = post_json(harness, {"keep": "ü", "$drop": "x" * 50, "tag": "<b>y</b>"})
    assert status == 200
    assert data["content_length"] == str(len(bytes.fromhex(data["hex"])))
    assert json.loads(data["body"]) == {"keep": "ü", "tag": "y"}


def test_non_ascii_text_is_not_escaped_when_rewritten(make):
    harness = make()
    _, data = post_json(harness, {"name": "Zoë <b>x</b>"})
    assert data["body"] == '{"name": "Zoë x"}'


# ---------------------------------------------------------------------------
# Query keys and path parameters (P-16, G-04)
# ---------------------------------------------------------------------------

def test_query_keys_are_sanitized(make):
    harness = make()
    status, data = harness.request("GET", "/echo?user[$ne]=x&$where=1&%3Cscript%3Ek%3C/script%3E=v&ok=1&q=%3Cb%3Ehi%3C/b%3E&a.$gt=1")
    assert status == 200
    assert data["query"] == [["ok", "1"], ["q", "hi"]]


def test_harmless_query_is_left_untouched(make):
    harness = make()
    status, data = harness.request("GET", "/echo?a=1&b=two%20words&empty=&a=2")
    # werkzeug aynı anahtarın değerlerini yan yana verir; sıra karşılaştırılmaz.
    assert sorted(data["query"]) == [["a", "1"], ["a", "2"], ["b", "two words"], ["empty", ""]]


def test_path_parameters_are_sanitized(make):
    harness = make()
    status, data = harness.request("GET", "/item/%3Cimg%20src=x%20onerror=alert(1)%3Eabc")
    assert status == 200
    assert data == {"name": "abc", "from_request": "abc"}

    status, data = harness.request("GET", "/item/plain-value")
    assert data == {"name": "plain-value", "from_request": "plain-value"}


# ---------------------------------------------------------------------------
# validation_schema: one strict engine, fail closed (P-28, G-07)
# ---------------------------------------------------------------------------

SCHEMA = {
    "role": {"type": "string", "enum": ["user"]},
    "id": {"type": "string", "format": "uuid"},
    "code": {"type": "string", "pattern": r"^\d+$"},
    "name": {"type": "string", "trim": True, "max": 5},
}


def test_every_declared_rule_is_enforced(make):
    harness = make(validation_schema=SCHEMA)
    status, data = post_json(harness, {"role": "superadmin", "id": "not-a-uuid", "code": "zzz", "name": "abcdefgh"})
    assert status == 400
    assert data == {
        "status": "error",
        "error": "Bad Request",
        "message": "Schema validation failed",
        "errors": [
            {"source": "body", "field": "role", "message": "Value must be one of: [user]"},
            {"source": "body", "field": "id", "message": "Invalid uuid format"},
            {"source": "body", "field": "code", "message": "Value does not match pattern"},
            {"source": "body", "field": "name", "message": "Length must be at most 5"},
        ],
    }
    assert harness.calls == 0


def test_unknown_fields_are_rejected_and_validated_data_is_forwarded(make):
    harness = make(validation_schema=SCHEMA)
    status, data = post_json(harness, {"name": "ok", "isAdmin": True})
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "isAdmin", "message": "Unknown field is not allowed"}]

    status, data = post_json(harness, {"name": "  <b>Ada</b>  ", "code": "42"})
    assert status == 200
    assert json.loads(data["body"]) == {"code": "42", "name": "Ada"}


def test_validation_runs_after_sanitizing_and_before_encrypting(make):
    harness = make(
        validation_schema={"name": {"type": "string", "max": 5}, "ssn": {"type": "string", "max": 11}},
        crypto_secret="a-test-secret-key-of-32-bytes!!!", crypto_fields=["ssn"],
    )
    status, data = post_json(harness, {"name": "<b>a'b'c</b>", "ssn": "123-45-6789"})
    assert status == 200
    forwarded = json.loads(data["body"])
    assert forwarded["name"] == "a'b'c"
    assert forwarded["ssn"] != "123-45-6789" and len(forwarded["ssn"]) > 11


@pytest.mark.parametrize("content,headers", [
    (b"age=notnum", {"Content-Type": "application/x-www-form-urlencoded"}),
    (b'{"name": "ok"}', {"Content-Type": "text/plain"}),
    (b'{"name": "ok"}', {}),
    (b"--x\r\n\r\n--x--", {"Content-Type": "multipart/form-data; boundary=x"}),
    (b"\x00\x01", {"Content-Type": "application/octet-stream"}),
    (b'{"name": "ok",}', JSON),
    (b"[1]", JSON),
    (b"null", JSON),
    (b'"text"', JSON),
])
def test_schema_rejects_anything_that_is_not_a_json_object(make, content, headers):
    harness = make(validation_schema=SCHEMA)
    status, data = harness.request("POST", content=content, headers=headers)
    assert status == 400
    assert data["errors"][0]["source"] == "body"
    assert harness.calls == 0


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH"])
def test_schema_rejects_a_missing_body(make, method):
    harness = make(validation_schema=SCHEMA)
    for headers in (JSON, {}):
        status, data = harness.request(method, headers=headers)
        assert status == 400
        assert data["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]
    # (werkzeug boş multipart isteğine sınır satırı ekler; her iki durumda da yanıt 400'dür)
    assert harness.request(method, headers={"Content-Type": "multipart/form-data; boundary=x"})[0] == 400
    assert harness.calls == 0


def test_schema_does_not_block_bodiless_get_and_delete(make):
    harness = make(validation_schema=SCHEMA)
    assert harness.request("GET")[0] == 200
    assert harness.request("DELETE")[0] == 200
    status, _ = post_json(harness, {"role": "admin"}, method="DELETE")
    assert status == 400


def test_validation_errors_never_echo_submitted_values(make):
    harness = make(validation_schema={"password": {"type": "string", "min": 12}, "pin": {"type": "number", "max": 9999}})
    status, data = post_json(harness, {"password": "hunter2", "pin": 123456, "token": "tok_live_abc"})
    assert status == 400
    text = json.dumps(data)
    for secret in ("hunter2", "123456", "tok_live_abc"):
        assert secret not in text
    assert all(sorted(error) == ["field", "message", "source"] for error in data["errors"])


def test_unenforceable_schema_fails_at_construction():
    for cls in (VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware):
        with pytest.raises(VibeShieldSchemaError):
            cls(lambda *args: None, validation_schema={"n": {"type": "integer"}})
        with pytest.raises(VibeShieldSchemaError):
            cls(lambda *args: None, query_schema={"n": {"type": "string", "format": "slug"}})


# ---------------------------------------------------------------------------
# query_schema (design decision 7)
# ---------------------------------------------------------------------------

QUERY_SCHEMA = {
    "page": {"type": "number", "min": 1},
    "limit": {"type": "number", "min": 1, "max": 100},
    "active": {"type": "boolean"},
    "tags": {"type": "array", "elementSchema": {"type": "string"}},
}


def test_query_schema_rejects_invalid_values_for_every_method(make):
    harness = make(query_schema=QUERY_SCHEMA)
    status, data = harness.request("GET", "/echo?page=-5&limit=99999")
    assert status == 400
    assert data["errors"] == [
        {"source": "query", "field": "page", "message": "Value must be at least 1"},
        {"source": "query", "field": "limit", "message": "Value must be at most 100"},
    ]
    for method in ("POST", "DELETE", "PUT"):
        assert harness.request(method, "/echo?page=abc")[0] == 400
    assert harness.request("GET", "/echo?page=1&page=2")[0] == 400
    assert harness.calls == 0


def test_query_schema_coerces_and_whitelists(make):
    harness = make(query_schema=QUERY_SCHEMA)
    status, data = harness.request("GET", "/echo?utm_source=news&page=2&active=true&tags=a&tags=b&limit=10")
    assert status == 200
    assert data["query"] == [["page", "2"], ["limit", "10"], ["active", "true"], ["tags", "a"], ["tags", "b"]]


def test_validation_schema_alone_does_not_validate_the_query(make):
    harness = make(validation_schema={"page": {"type": "number", "min": 1}})
    assert harness.request("GET", "/echo?page=-5")[0] == 200


# ---------------------------------------------------------------------------
# max_body_bytes
# ---------------------------------------------------------------------------

def test_default_body_limit_is_10_mib():
    assert DEFAULT_MAX_BODY_BYTES == 10 * 1024 * 1024
    assert VibeShieldASGIMiddleware(lambda *args: None).options.max_body_bytes == DEFAULT_MAX_BODY_BYTES


def test_buffered_body_over_the_limit_gets_413(make):
    harness = make(max_body_bytes=64)
    status, data = post_json(harness, {"data": "x" * 100})
    assert status == 413
    assert data["error"] == "Payload Too Large"
    assert harness.calls == 0

    status, _ = harness.request("POST", content=b"a=" + b"x" * 100, headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert status == 413
    assert post_json(harness, {"data": "x" * 10})[0] == 200


@pytest.mark.parametrize("value", [0, -1, "10", 1.5, True])
def test_max_body_bytes_must_be_a_positive_integer(value):
    with pytest.raises(TypeError):
        VibeShieldASGIMiddleware(lambda *args: None, max_body_bytes=value)
    assert VibeShieldWSGIMiddleware(lambda *args: None, max_body_bytes=None).options.max_body_bytes is None


# ---------------------------------------------------------------------------
# Option validation (P-36) and audit logging
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [True, "audit", ["audit"], 1])
def test_logging_option_type_is_checked_at_construction(value):
    for cls in (VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware):
        with pytest.raises(TypeError, match="logging must be a dict"):
            cls(lambda *args: None, logging=value)


def test_audit_log_records_rejections(make, capsys):
    harness = make(validation_schema=SCHEMA, logging={"audit": True})
    post_json(harness, {"role": "admin"})
    post_json(harness, {"role": "user"})
    output = capsys.readouterr().out
    assert "POST /echo - Status: 400" in output
    assert "POST /echo - Status: 200" in output


# ---------------------------------------------------------------------------
# ASGI protocol details
# ---------------------------------------------------------------------------

def _scope(method="POST", headers=None, query_string=b"", path="/x"):
    return {
        "type": "http", "method": method, "path": path, "query_string": query_string,
        "headers": headers if headers is not None else [(b"content-type", b"application/json")],
    }


class Recorder:
    def __init__(self):
        self.messages = []

    async def __call__(self, message):
        self.messages.append(message)

    @property
    def starts(self):
        return [message for message in self.messages if message["type"] == "http.response.start"]

    @property
    def body(self):
        return b"".join(message.get("body", b"") for message in self.messages if message["type"] == "http.response.body")


def scripted_receive(messages, limit=50):
    """Sıradaki iletiyi verir; liste bitince uvicorn gibi durmadan `http.disconnect` döner."""
    state = {"calls": 0}

    async def receive():
        state["calls"] += 1
        if state["calls"] > limit:
            raise AssertionError("middleware kept calling receive() after the client disconnected")
        if messages:
            return messages.pop(0)
        return {"type": "http.disconnect"}

    receive.state = state
    return receive


async def _echo_app(scope, receive, send):
    message = await receive()
    body = message.get("body", b"")
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/octet-stream")]})
    await send({"type": "http.response.body", "body": body, "more_body": False})


@pytest.mark.asyncio
async def test_asgi_stops_reading_when_the_client_disconnects():
    """P-01: gövde yarıdayken kopan bağlantıda döngü sonsuza dek dönmemeli."""
    app_called = []

    async def app(scope, receive, send):
        app_called.append(True)

    middleware = VibeShieldASGIMiddleware(app)
    receive = scripted_receive([{"type": "http.request", "body": b'{"a"', "more_body": True}])
    send = Recorder()
    await asyncio.wait_for(middleware(_scope(), receive, send), timeout=2)

    assert receive.state["calls"] == 2
    assert app_called == []
    assert send.messages == []


@pytest.mark.asyncio
async def test_asgi_disconnect_before_any_body():
    middleware = VibeShieldASGIMiddleware(_echo_app, validation_schema={"a": {"type": "string"}})
    for headers in ([(b"content-type", b"application/json")], [(b"content-type", b"multipart/form-data; boundary=x")]):
        receive = scripted_receive([])
        send = Recorder()
        await asyncio.wait_for(middleware(_scope(headers=headers), receive, send), timeout=2)
        assert receive.state["calls"] == 1
        assert send.messages == []


@pytest.mark.asyncio
async def test_asgi_joins_chunked_request_bodies():
    middleware = VibeShieldASGIMiddleware(_echo_app)
    receive = scripted_receive([
        {"type": "http.request", "body": b'{"a": "<b>', "more_body": True},
        {"type": "http.request", "body": b'x</b>", "$ne"', "more_body": True},
        {"type": "http.request", "body": b": 1}", "more_body": False},
    ])
    send = Recorder()
    await middleware(_scope(), receive, send)
    assert json.loads(send.body) == {"a": "x"}


@pytest.mark.asyncio
async def test_asgi_app_can_wait_for_disconnect_after_the_body():
    """Gövde verildikten sonra `receive`, sunucunun asıl kanalına devreder (akış yanıtları için)."""
    seen = []

    async def app(scope, receive, send):
        seen.append(await receive())
        seen.append(await receive())
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    receive = scripted_receive([{"type": "http.request", "body": b'{"a": 1}', "more_body": False}])
    await VibeShieldASGIMiddleware(app)(_scope(), receive, Recorder())
    assert seen == [{"type": "http.request", "body": b'{"a": 1}', "more_body": False}, {"type": "http.disconnect"}]


@pytest.mark.asyncio
async def test_asgi_passthrough_bodies_are_streamed_not_buffered():
    chunks = []

    async def app(scope, receive, send):
        while True:
            message = await receive()
            chunks.append(message.get("body"))
            if not message.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    receive = scripted_receive([
        {"type": "http.request", "body": b"\xff\x00", "more_body": True},
        {"type": "http.request", "body": b"<b>", "more_body": False},
    ])
    scope = _scope(headers=[(b"content-type", b"application/octet-stream")])
    await VibeShieldASGIMiddleware(app, max_body_bytes=1)(scope, receive, Recorder())
    assert chunks == [b"\xff\x00", b"<b>"]


@pytest.mark.asyncio
async def test_asgi_body_limit_applies_while_streaming_without_content_length():
    middleware = VibeShieldASGIMiddleware(_echo_app, max_body_bytes=14)
    receive = scripted_receive([
        {"type": "http.request", "body": b'{"a": "1234', "more_body": True},
        {"type": "http.request", "body": b'5678"}', "more_body": True},
        {"type": "http.request", "body": b"never read", "more_body": False},
    ])
    send = Recorder()
    await middleware(_scope(), receive, send)
    assert send.starts[0]["status"] == 413
    assert receive.state["calls"] == 2


@pytest.mark.asyncio
async def test_asgi_content_length_header_is_rewritten_in_scope():
    """P-46: uygulamanın gördüğü başlık, yeniden yazılan gövdenin uzunluğudur."""
    seen = {}

    async def app(scope, receive, send):
        seen["headers"] = dict(scope["headers"])
        seen["body"] = (await receive())["body"]
        seen["raw"] = scope[RAW_BODY_KEY]
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    body = b'{"keep": 1, "$where": "sleep(1)"}'
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())]
    original_scope = _scope(headers=headers)
    await VibeShieldASGIMiddleware(app)(original_scope, scripted_receive([{"type": "http.request", "body": body}]), Recorder())
    assert seen["body"] == b'{"keep": 1}'
    assert seen["headers"][b"content-length"] == b"11"
    assert seen["raw"] == body


@pytest.mark.asyncio
@pytest.mark.parametrize("scope_patch,expected_message", [
    ({"query_string": b"a=\xff"}, "Malformed query string"),
    ({"headers": [(b"content-type", b"application/json"), (b"content-length", b"abc")]}, "Invalid Content-Length header"),
])
async def test_asgi_undecodable_input_is_a_400_not_a_crash(scope_patch, expected_message):
    """P-35"""
    scope = _scope()
    scope.update(scope_patch)
    send = Recorder()
    await VibeShieldASGIMiddleware(_echo_app)(scope, scripted_receive([{"type": "http.request", "body": b"{}"}]), send)
    assert send.starts[0]["status"] == 400
    assert json.loads(send.body)["message"] == expected_message


@pytest.mark.asyncio
async def test_asgi_non_latin_header_bytes_do_not_crash():
    scope = _scope(headers=[(b"content-type", b"application/json"), (b"x-odd", b"\xff\xfe")])
    send = Recorder()
    await VibeShieldASGIMiddleware(_echo_app)(scope, scripted_receive([{"type": "http.request", "body": b'{"a": 1}'}]), send)
    assert send.starts[0]["status"] == 200


@pytest.mark.asyncio
async def test_asgi_error_after_response_start_sends_no_second_start():
    """P-26"""
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"partial", "more_body": True})
        raise RuntimeError("boom after start")

    send = Recorder()
    await VibeShieldASGIMiddleware(app)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert [message["type"] for message in send.messages] == ["http.response.start", "http.response.body"]
    assert send.starts[0]["status"] == 200


@pytest.mark.asyncio
async def test_asgi_error_before_response_start_sends_one_masked_500():
    async def app(scope, receive, send):
        raise RuntimeError("secret detail")

    send = Recorder()
    await VibeShieldASGIMiddleware(app)(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert [start["status"] for start in send.starts] == [500]
    assert b"secret detail" not in send.body


@pytest.mark.asyncio
async def test_asgi_crypto_mode_error_sends_a_complete_500():
    """P-26: şifreleme kipinde eskiden yalnızca gövde gönderiliyordu (başlangıç iletisi yoktu)."""
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        raise RuntimeError("boom")

    send = Recorder()
    middleware = VibeShieldASGIMiddleware(app, crypto_secret="a-test-secret-key-of-32-bytes!!!", crypto_fields=["ssn"])
    await middleware(_scope("GET", headers=[]), scripted_receive([{"type": "http.request", "body": b""}]), send)
    assert [message["type"] for message in send.messages] == ["http.response.start", "http.response.body"]
    assert send.starts[0]["status"] == 500
    assert json.loads(send.body)["error"] == "Internal Server Error"


@pytest.mark.asyncio
async def test_asgi_non_http_scopes_are_passed_through():
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["type"])

    await VibeShieldASGIMiddleware(app)({"type": "lifespan"}, None, None)
    assert seen == ["lifespan"]


@pytest.mark.asyncio
async def test_asgi_router_writes_are_sanitized_and_reach_the_server_scope():
    """Yönlendiricinin `scope` içine yazdıkları temizlenir ve dıştaki ara katmanlara da görünür."""
    seen = {}

    async def app(scope, receive, send):
        scope.update({"endpoint": "E", "path_params": {"name": "<b>x</b>", "n": 5, "$op": "y"}})
        scope["route"] = "R"
        scope.setdefault("state", {})["k"] = 1
        seen["path_params"] = scope["path_params"]
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    outer = _scope("GET", headers=[])
    await VibeShieldASGIMiddleware(app)(outer, scripted_receive([{"type": "http.request", "body": b""}]), Recorder())
    assert seen["path_params"] == {"name": "x", "n": 5}
    assert outer["path_params"] == {"name": "x", "n": 5}
    assert (outer["endpoint"], outer["route"], outer["state"]) == ("E", "R", {"k": 1})


def test_asgi_encrypts_requests_and_decrypts_responses_end_to_end():
    app = FastAPI()
    app.add_middleware(VibeShieldASGIMiddleware, crypto_secret="a-test-secret-key-of-32-bytes!!!", crypto_fields=["ssn"])
    stored = {}

    @app.post("/save")
    async def save(request: Request):
        stored.update(await request.json())
        return stored

    response = TestClient(app).post("/save", json={"ssn": "123-45-6789", "name": "Ada"})
    assert response.json() == {"ssn": "123-45-6789", "name": "Ada"}
    assert stored["ssn"].startswith("vs2:")
    assert int(response.headers["content-length"]) == len(response.content)


# ---------------------------------------------------------------------------
# WSGI protocol details
# ---------------------------------------------------------------------------

def _wsgi_echo(environ, start_response):
    body = environ["wsgi.input"].read()
    start_response("200 OK", [("Content-Type", "application/octet-stream"), ("X-Length", environ.get("CONTENT_LENGTH", ""))])
    return [body]


def _chunked_environ(body: bytes, content_type="application/json", **extra):
    environ = create_environ("/x", method="POST", input_stream=io.BytesIO(body), content_type=content_type)
    environ.pop("CONTENT_LENGTH", None)
    environ["HTTP_TRANSFER_ENCODING"] = "chunked"
    environ["wsgi.input_terminated"] = True
    environ.update(extra)
    return environ


def test_wsgi_chunked_body_is_sanitized_and_validated():
    """P-03: uzunluğu bilinmeyen (chunked) gövde eskiden hiç işlenmiyordu."""
    body = b'{"age": 99999, "$where": "sleep(1)", "x": "<script>alert(1)</script>ok"}'
    app_iter, status, headers = run_wsgi_app(VibeShieldWSGIMiddleware(_wsgi_echo), _chunked_environ(body))
    assert status.startswith("200")
    forwarded = b"".join(app_iter)
    assert json.loads(forwarded) == {"age": 99999, "x": "ok"}
    assert headers["X-Length"] == str(len(forwarded))

    strict = VibeShieldWSGIMiddleware(_wsgi_echo, validation_schema={"age": {"type": "number", "max": 120}})
    app_iter, status, _ = run_wsgi_app(strict, _chunked_environ(b'{"age": 99999}'))
    assert status.startswith("400")


def test_wsgi_chunked_body_through_flask():
    app = Flask(__name__)
    app.wsgi_app = VibeShieldWSGIMiddleware(app.wsgi_app)

    @app.route("/x", methods=["POST"])
    def view():
        return jsonify(flask_request.get_json())

    app_iter, status, _ = run_wsgi_app(app.wsgi_app, _chunked_environ(b'{"a": {"$gt": ""}, "b": "<b>x</b>"}'))
    assert status.startswith("200")
    assert json.loads(b"".join(app_iter)) == {"a": {}, "b": "x"}


def test_wsgi_chunked_body_limit():
    middleware = VibeShieldWSGIMiddleware(_wsgi_echo, max_body_bytes=16)
    _, status, _ = run_wsgi_app(middleware, _chunked_environ(b'{"a": "' + b"x" * 100 + b'"}'))
    assert status.startswith("413")


def test_wsgi_chunked_binary_body_is_not_consumed():
    app_iter, status, _ = run_wsgi_app(VibeShieldWSGIMiddleware(_wsgi_echo), _chunked_environ(BINARY, content_type="application/octet-stream"))
    assert b"".join(app_iter) == BINARY


@pytest.mark.parametrize("content_length", ["abc", "-5", "1.5", "１２"])
def test_wsgi_non_numeric_content_length_is_a_400(content_length):
    """P-35"""
    environ = create_environ("/x", method="POST", input_stream=io.BytesIO(b"{}"), content_type="application/json")
    environ["CONTENT_LENGTH"] = content_length
    app_iter, status, _ = run_wsgi_app(VibeShieldWSGIMiddleware(_wsgi_echo), environ)
    assert status.startswith("400")
    assert json.loads(b"".join(app_iter))["message"] == "Invalid Content-Length header"


def _record_start_response():
    calls = []

    def start_response(status, headers, exc_info=None):
        calls.append((status, exc_info))
        return lambda data: None

    return calls, start_response


def test_wsgi_error_after_start_response_replaces_headers_with_exc_info():
    """P-26: ikinci `start_response` çağrısı PEP 3333 gereği `exc_info` taşımalı."""
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            yield b""  # henüz istemciye hiçbir bayt gitmedi: başlıklar hâlâ değiştirilebilir
            raise RuntimeError("secret detail")

        return generate()

    calls, start_response = _record_start_response()
    body = b"".join(VibeShieldWSGIMiddleware(app)(create_environ("/x"), start_response))
    assert [status for status, _ in calls] == ["200 OK", "500 Internal Server Error"]
    assert calls[1][1] is not None and calls[1][1][0] is RuntimeError
    assert b"secret detail" not in body and json.loads(body)["error"] == "Internal Server Error"


def test_wsgi_error_after_body_bytes_were_sent_cannot_change_the_status():
    """Yanıt akış halinde iletildiği için gönderilmiş gövdenin ardından durum kodu değiştirilemez."""
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/plain")])

        def generate():
            yield b"partial"
            raise RuntimeError("secret detail")

        return generate()

    calls, start_response = _record_start_response()
    body = b"".join(VibeShieldWSGIMiddleware(app)(create_environ("/x"), start_response))
    assert [status for status, _ in calls] == ["200 OK"]
    assert body == b"partial"


def test_wsgi_error_before_start_response_calls_it_once():
    def app(environ, start_response):
        raise RuntimeError("boom")

    calls, start_response = _record_start_response()
    VibeShieldWSGIMiddleware(app)(create_environ("/x"), start_response)
    assert calls == [("500 Internal Server Error", None)]


def test_wsgi_crypto_mode_error_calls_start_response_once():
    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "application/json")])
        raise RuntimeError("boom")

    calls, start_response = _record_start_response()
    middleware = VibeShieldWSGIMiddleware(app, crypto_secret="a-test-secret-key-of-32-bytes!!!", crypto_fields=["ssn"])
    middleware(create_environ("/x"), start_response)
    assert calls == [("500 Internal Server Error", None)]


def test_wsgi_closes_the_application_iterable():
    closed = []

    class Body:
        def __iter__(self):
            return iter([b"ok"])

        def close(self):
            closed.append(True)

    def app(environ, start_response):
        start_response("200 OK", [])
        return Body()

    calls, start_response = _record_start_response()
    assert list(VibeShieldWSGIMiddleware(app)(create_environ("/x"), start_response)) == [b"ok"]
    assert closed == [True]


def test_wsgi_get_request_environ_is_left_alone():
    seen = {}

    def app(environ, start_response):
        seen.update(environ)
        start_response("200 OK", [])
        return [b""]

    environ = create_environ("/x?a=1")
    original_stream = environ["wsgi.input"]
    run_wsgi_app(VibeShieldWSGIMiddleware(app), environ)
    assert seen["wsgi.input"] is original_stream
    assert seen["QUERY_STRING"] == "a=1"


def test_an_unknown_logging_key_fails_at_setup():
    """Same as the TypeScript wrapper: a misspelled key must not silently switch audit logging off."""
    import pytest
    from vibeshield import VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware

    for middleware in (VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware):
        with pytest.raises(TypeError, match="unknown logging option"):
            middleware(lambda *args: None, logging={"auditt": True})
        middleware(lambda *args: None, logging={"audit": True, "performance_threshold_ms": 5})
