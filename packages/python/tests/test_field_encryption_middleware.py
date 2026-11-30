"""
Saydam alan şifrelemesinin ASGI / WSGI ara katmanlarındaki davranışı: kurulum denetimi, tür korunumu,
açık hatalar (maskeli 500), yanıt yeniden yazımı. Her senaryo iki protokolde de çalışır.
"""

import base64
import json
import logging
import os
from pathlib import Path

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from flask import Flask, jsonify, request as flask_request
from starlette.testclient import TestClient as RawAsgiClient
from werkzeug.test import Client as WsgiClient

import vibeshield
from vibeshield import VibeShieldASGIMiddleware, VibeShieldWSGIMiddleware, encrypt_aes, process_crypto_fields, protect_flask_app

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "crypto.json").read_text(encoding="utf-8"))

SECRET = "a-test-secret-key-of-32-bytes!!!"
OTHER_SECRET = "another-secret-key-of-32-bytes!!"
FIELDS = ["ssn", "card", "flag", "nul", "zip"]
CRYPTO = {"crypto_secret": SECRET, "crypto_fields": FIELDS}
MIDDLEWARES = {"asgi": VibeShieldASGIMiddleware, "wsgi": VibeShieldWSGIMiddleware}


@pytest.fixture(params=["asgi", "wsgi"])
def kind(request):
    return request.param


@pytest.fixture(autouse=True)
def quiet_error_log():
    logger = logging.getLogger("VibeShield")
    previous = logger.level
    logger.setLevel(logging.CRITICAL)
    yield
    logger.setLevel(previous)


class Result:
    def __init__(self, status, headers, body):
        self.status = status
        self.headers = headers  # küçük harfli ad -> değer listesi
        self.body = body

    @property
    def text(self):
        return self.body.decode("utf-8")

    def json(self):
        return json.loads(self.body)

    def header(self, name):
        values = self.headers.get(name, [])
        return values[0] if values else None


class Served:
    """Ham bir ASGI / WSGI uygulamasını ara katmanla sarar; uygulama `respond(request_body)` ile tanımlanır."""

    def __init__(self, kind, respond, **options):
        self.seen = []
        self.chunks_requested = 0

        def produce(request_body):
            self.seen.append(request_body)
            status, headers, chunks = respond(request_body)
            return status, headers, [chunks] if isinstance(chunks, bytes) else chunks

        if kind == "asgi":
            async def app(scope, receive, send):
                body = b""
                while True:
                    message = await receive()
                    body += message.get("body", b"")
                    if not message.get("more_body"):
                        break
                status, headers, chunks = produce(body)
                raw = [(name.encode("latin-1"), value.encode("latin-1")) for name, value in headers]
                await send({"type": "http.response.start", "status": status, "headers": raw})
                chunks = list(self._counted(chunks))
                for index, chunk in enumerate(chunks):
                    await send({"type": "http.response.body", "body": chunk, "more_body": index < len(chunks) - 1})
                if not chunks:
                    await send({"type": "http.response.body", "body": b""})

            self._client = RawAsgiClient(VibeShieldASGIMiddleware(app, **options), raise_server_exceptions=False)
        else:
            def app(environ, start_response):
                length = int(environ.get("CONTENT_LENGTH") or 0)
                status, headers, chunks = produce(environ["wsgi.input"].read(length))
                start_response(f"{status} X", headers)
                return self._counted(chunks)

            self._client = WsgiClient(VibeShieldWSGIMiddleware(app, **options))
        self.kind = kind

    def _counted(self, chunks):
        for chunk in chunks:
            self.chunks_requested += 1
            yield chunk

    def request(self, method="GET", body=None, content_type="application/json"):
        headers = {"Content-Type": content_type} if body is not None else {}
        if self.kind == "asgi":
            response = self._client.request(method, "/x", content=body, headers=headers)
            collected = {}
            for name, value in response.headers.multi_items():
                collected.setdefault(name.lower(), []).append(value)
            return Result(response.status_code, collected, response.content)
        response = self._client.open("/x", method=method, data=body, headers=headers)
        collected = {}
        for name, value in response.headers.items():
            collected.setdefault(name.lower(), []).append(value)
        return Result(response.status_code, collected, response.get_data())


def json_response(payload, content_type="application/json", extra_headers=(), status=200):
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    return lambda _request: (status, [("Content-Type", content_type), *extra_headers], body)


def echo(request_body):
    return 200, [("Content-Type", "application/json")], request_body


def stored(value, field="ssn", secret=SECRET):
    return process_crypto_fields({field: value}, [field], True, secret)[field]


def assert_masked_500(result, forbidden=()):
    assert result.status == 500
    assert result.json()["message"] == "Internal Server Error"
    for value in ("DECRYPTION_FAILED", "vs2:", "gcm:", *forbidden):
        assert value not in result.text
    assert int(result.header("content-length")) == len(result.body)


# ---------------------------------------------------------------------------
# W-04 / P-34: setup
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("secret", ["", None, "a" * 31, bytes([1]) * 31, 42, os.environ.get("VIBESHIELD_TEST_UNSET_SECRET")],
                         ids=["empty", "None", "31 characters", "31 bytes", "number", "unset environment variable"])
def test_crypto_fields_need_a_usable_secret_at_setup(kind, secret):
    with pytest.raises(TypeError, match="crypto_secret is not a str of at least 32 characters"):
        MIDDLEWARES[kind](lambda *args: None, crypto_secret=secret, crypto_fields=["ssn"])


def test_the_setup_error_does_not_contain_the_secret(kind):
    with pytest.raises(TypeError) as caught:
        MIDDLEWARES[kind](lambda *args: None, crypto_secret="hunter2-short-secret", crypto_fields=["ssn"])
    assert "hunter2" not in str(caught.value)
    assert caught.value.__suppress_context__


@pytest.mark.parametrize("options", [
    {"crypto_secret": SECRET, "crypto_fields": "ssn"},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn", 5]},
    {"crypto_secret": SECRET, "crypto_fields": [""]},
    {"crypto_secret": SECRET, "crypto_fields": {"ssn": True}},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn"], "crypto_allow_plaintext": "false"},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn"], "crypto_allow_legacy_ciphertext": 0},
    {"crypto_secret": SECRET, "crypto_allow_plaintext": 1},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn"], "crypto_field": ["card"]},
], ids=["fields as a str", "non-str field", "empty field name", "fields as a dict", "non-bool allow_plaintext",
        "non-bool allow_legacy", "non-bool flag without fields", "unknown option"])
def test_invalid_crypto_options_are_rejected_instead_of_silently_not_encrypting(kind, options):
    with pytest.raises(TypeError):
        MIDDLEWARES[kind](lambda *args: None, **options)


def test_accepts_32_bytes_as_the_secret_end_to_end(kind):
    served = Served(kind, echo, crypto_secret=os.urandom(32), crypto_fields=["ssn"])
    result = served.request("POST", b'{"ssn":"123"}')
    assert json.loads(served.seen[0])["ssn"].startswith("vs2:s:")
    assert result.json() == {"ssn": "123"} and isinstance(result.json()["ssn"], str)


# ---------------------------------------------------------------------------
# K-01 / P-32 / G-34 / R28: types survive
# ---------------------------------------------------------------------------

def test_all_string_fields_come_back_as_the_same_strings(kind):
    body = {"ssn": "123456789", "card": "4111111111111111111", "flag": "true", "nul": "null", "zip": "1e3"}
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps(body).encode())
    seen = json.loads(served.seen[0])
    assert all(seen[key].startswith("vs2:s:") for key in body)
    assert json.dumps(result.json(), sort_keys=True) == json.dumps(body, sort_keys=True)


def test_a_digit_string_round_trips_as_a_string_and_a_number_as_a_number(kind):
    served = Served(kind, echo, **CRYPTO)
    assert served.request("POST", b'{"ssn":"123"}').text.replace(" ", "") == '{"ssn":"123"}'
    assert served.request("POST", b'{"ssn":123}').text.replace(" ", "") == '{"ssn":123}'


@pytest.mark.parametrize("text", ["NaN", "Infinity", "-Infinity", " 7 ", "1e5", "[1]", "{}"])
def test_strings_that_look_like_json_stay_strings_and_the_response_stays_valid_json(kind, text):
    """P-32: `"NaN"` used to come back as a bare NaN, i.e. an invalid JSON document."""
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps({"ssn": text}).encode())
    assert result.status == 200
    assert json.loads(result.text, parse_constant=lambda name: pytest.fail(f"bare {name} in the response")) == {"ssn": text}


def test_non_string_json_values_keep_their_type(kind):
    body = {"ssn": 123, "card": [4111, "4111"], "flag": True, "nul": None, "zip": {"code": "01000", "n": 1.5}, "plain": "x"}
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps(body).encode())
    seen = json.loads(served.seen[0])
    assert all(seen[key].startswith("vs2:j:") for key in FIELDS)
    assert json.dumps(result.json(), sort_keys=True) == json.dumps(body, sort_keys=True)


def test_frameworks_end_to_end():
    fastapi_app = FastAPI()
    fastapi_app.add_middleware(VibeShieldASGIMiddleware, **CRYPTO)
    seen = []

    @fastapi_app.post("/save")
    async def save(request: Request):
        seen.append(await request.json())
        return seen[-1]

    flask_app = Flask(__name__)
    protect_flask_app(flask_app, **CRYPTO)

    @flask_app.post("/save")
    def flask_save():
        seen.append(flask_request.get_json())
        return jsonify(seen[-1])

    body = {"ssn": "123", "card": 4111, "name": "Ada"}
    fastapi_response = TestClient(fastapi_app).post("/save", json=body)
    flask_response = flask_app.test_client().post("/save", json=body)
    for data in seen:
        assert data["ssn"].startswith("vs2:s:") and data["card"].startswith("vs2:j:") and data["name"] == "Ada"
    assert json.dumps(fastapi_response.json(), sort_keys=True) == json.dumps(body, sort_keys=True)
    assert json.dumps(flask_response.get_json(), sort_keys=True) == json.dumps(body, sort_keys=True)
    assert int(fastapi_response.headers["content-length"]) == len(fastapi_response.content)
    assert int(flask_response.headers["Content-Length"]) == len(flask_response.get_data())


# ---------------------------------------------------------------------------
# K-03: explicit failures
# ---------------------------------------------------------------------------

def _undecryptable_values():
    good = stored("ALICE-SSN")
    tampered = good[:-2] + ("BB" if good.endswith("AA") else "AA")
    return [tampered, "gcm:enc:AAAA:AAAA:AAAA:AAAA", "vs2:s:AAAA:AAAA:AAAA:AAAA", "vs2:", good + ":x", stored("ALICE-SSN", "ssn", OTHER_SECRET)]


@pytest.mark.parametrize("index", range(6))
def test_a_response_field_that_cannot_be_decrypted_is_a_masked_500(kind, index):
    value = _undecryptable_values()[index]
    for payload in ({"id": 1, "ssn": value}, [{"nested": {"ssn": value}}]):
        assert_masked_500(Served(kind, json_response(payload), **CRYPTO).request(), ["ALICE-SSN"])


def test_a_chunked_undecryptable_response_is_a_single_masked_500(kind):
    body = json.dumps({"ssn": "vs2:s:AAAA:AAAA:AAAA:AAAA", "pad": "x" * 100}).encode()
    chunks = [body[:10], body[10:50], body[50:]]
    served = Served(kind, lambda _request: (200, [("Content-Type", "application/json")], chunks), **CRYPTO)
    assert_masked_500(served.request())


def test_a_ciphertext_copied_into_another_encrypted_field_is_a_masked_500(kind):
    """K-05"""
    payload = {"ssn": stored("MALLORY-CARD", "card"), "card": stored("ALICE-SSN", "ssn")}
    assert_masked_500(Served(kind, json_response(payload), **CRYPTO).request(), ["ALICE-SSN", "MALLORY-CARD"])


def test_a_truncated_tag_is_a_masked_500(kind):
    """K-02 / G-33"""
    parts = stored("ALICE-SSN").split(":")
    tag = base64.urlsafe_b64decode(parts[5] + "==")[:12]
    forged = ":".join(parts[:5] + [base64.urlsafe_b64encode(tag).decode().rstrip("=")])
    assert_masked_500(Served(kind, json_response({"ssn": forged}), **CRYPTO).request(), ["ALICE-SSN"])


def test_an_encryption_failure_on_the_request_path_is_a_masked_500_and_the_application_is_not_called(kind, monkeypatch):
    def broken(_size):
        raise OSError("entropy source unavailable")

    served = Served(kind, echo, **CRYPTO)
    monkeypatch.setattr("vibeshield.core.crypto.aes.os.urandom", broken)
    result = served.request("POST", b'{"ssn":"123-45-6789"}')
    monkeypatch.undo()
    assert_masked_500(result, ["123-45-6789", "entropy"])
    assert served.seen == []


def test_a_lone_surrogate_in_an_encrypted_field_is_a_400(kind):
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", b'{"ssn":"a\\ud800"}')
    assert result.status == 400
    assert served.seen == []
    assert "ud800" not in result.text
    assert result.json()["errors"] == [{"source": "body", "field": "", "message": "Request body must be valid JSON"}]


def test_allow_plaintext(kind):
    row = {"id": 7, "ssn": "123-45-6789", "card": 4111}
    assert Served(kind, json_response(row), **CRYPTO).request().json() == row
    assert Served(kind, json_response(row), **CRYPTO, crypto_allow_plaintext=True).request().json() == row
    assert_masked_500(Served(kind, json_response(row), **CRYPTO, crypto_allow_plaintext=False).request(), ["123-45-6789"])
    # şifreli ve `None` alanlar katı kipte de geçer
    strict = Served(kind, json_response({"ssn": stored("1"), "card": None}), **CRYPTO, crypto_allow_plaintext=False).request()
    assert strict.json() == {"ssn": "1", "card": None}


def test_legacy_ciphertexts(kind):
    legacy = next(entry for entry in VECTORS["legacy"]["valid"] if entry["value"] == "123")
    options = {"crypto_secret": VECTORS["secret"], "crypto_fields": ["ssn"]}
    result = Served(kind, json_response({"ssn": legacy["ciphertext"]}), **options).request()
    assert result.text.replace(" ", "") == '{"ssn":"123"}'
    assert_masked_500(Served(kind, json_response({"ssn": legacy["ciphertext"]}), **options, crypto_allow_legacy_ciphertext=False).request())


def test_a_valid_ciphertext_for_the_field_is_not_encrypted_twice(kind):
    value = encrypt_aes("123", SECRET, context="ssn")
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps({"ssn": value}).encode())
    assert json.loads(served.seen[0])["ssn"] == value
    assert result.json() == {"ssn": "123"}


@pytest.mark.parametrize("value", ["vs2:s:AAAA:AAAA:AAAA:AAAA", "gcm:enc:AAAA:AAAA:AAAA:AAAA", "[[DECRYPTION_FAILED]]", "foreign"])
def test_a_ciphertext_look_alike_sent_by_the_client_comes_back_unchanged(kind, value):
    if value == "foreign":
        value = encrypt_aes("x", SECRET, context="card")
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps({"ssn": value}).encode())
    assert json.loads(served.seen[0])["ssn"] != value
    assert result.status == 200 and result.json() == {"ssn": value}


# ---------------------------------------------------------------------------
# W-11: response rewriting
# ---------------------------------------------------------------------------

EXPECTED = {"ssn": "123-45-6789", "name": "Çağrı 🔐"}


def _encrypted_body():
    return json.dumps(process_crypto_fields(EXPECTED, ["ssn"], True, SECRET)).encode("utf-8")


@pytest.mark.parametrize("content_type", [
    "application/json", "application/json; charset=utf-8", "application/vnd.api+json", "Application/Problem+JSON",
    'application/ld+json; profile="x"',
])
def test_decrypts_every_json_media_type(kind, content_type):
    result = Served(kind, json_response(_encrypted_body(), content_type), **CRYPTO).request()
    assert result.header("content-type") == content_type
    assert result.json() == EXPECTED


def test_replaces_a_stale_content_length_and_keeps_status_and_other_headers(kind):
    body = _encrypted_body()
    extra = [("Content-Length", str(len(body))), ("X-Request-Id", "abc"), ("Cache-Control", "no-store"),
             ("Set-Cookie", "a=1; Path=/"), ("Set-Cookie", "b=2; Path=/")]
    result = Served(kind, json_response(body, extra_headers=extra, status=201), **CRYPTO).request()
    assert result.status == 201
    assert result.json() == EXPECTED
    assert result.headers["content-length"] == [str(len(result.body))]
    assert len(result.body) != len(body)
    assert result.header("x-request-id") == "abc" and result.header("cache-control") == "no-store"
    assert result.headers["set-cookie"] == ["a=1; Path=/", "b=2; Path=/"]


@pytest.mark.parametrize("content_type", ["text/plain", "text/event-stream", "application/octet-stream", "application/jsonl",
                                          "text/json", "application/x-ndjson"])
def test_a_non_json_response_is_untouched(kind, content_type):
    body = json.dumps({"ssn": encrypt_aes("1", SECRET, context="ssn")}).encode()
    result = Served(kind, json_response(body, content_type), **CRYPTO).request()
    assert result.status == 200 and result.body == body and result.header("content-type") == content_type


def test_a_non_json_wsgi_stream_is_not_buffered():
    produced = []

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "text/event-stream")])

        def stream():
            for index in range(3):
                produced.append(index)
                yield b"data: %d\n\n" % index

        return stream()

    started = []
    stream = iter(VibeShieldWSGIMiddleware(app, **CRYPTO)(
        {"REQUEST_METHOD": "GET", "PATH_INFO": "/x", "QUERY_STRING": "", "wsgi.input": None, "SERVER_NAME": "x", "SERVER_PORT": "80"},
        lambda status, headers, exc_info=None: started.append(status),
    ))
    assert next(stream) == b"data: 0\n\n"
    assert produced == [0] and started == ["200 OK"]


@pytest.mark.parametrize("body", [b"", b"not json", b'{"ssn":'])
def test_a_json_typed_body_that_is_not_json_is_passed_on_unchanged(kind, body):
    result = Served(kind, json_response(body, extra_headers=[("X-A", "1")]), **CRYPTO).request()
    assert result.status == 200 and result.body == body and result.header("x-a") == "1"


def test_without_crypto_fields_responses_are_not_touched(kind):
    body = b'{"ssn":   "vs2:s:AAAA:AAAA:AAAA:AAAA"}'
    assert Served(kind, json_response(body), crypto_secret=SECRET).request().body == body
    assert Served(kind, json_response(body)).request().body == body


def test_root_exports_are_the_documented_helpers():
    assert vibeshield.process_crypto_fields is process_crypto_fields
