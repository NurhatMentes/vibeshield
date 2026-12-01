"""
Saydam alan şifrelemesinin ASGI / WSGI ara katmanlarındaki davranışı: kurulum denetimi, tür korunumu,
açık hatalar (maskeli 500), yanıt yeniden yazımı. Her senaryo iki protokolde de çalışır.
"""

import base64
import json
import logging
import os
from pathlib import Path
from urllib.parse import parse_qsl, urlencode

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
STRICT = {**CRYPTO, "crypto_allow_plaintext": False}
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
    {"crypto_secret": SECRET, "crypto_fields": ["ssn", "__proto__"]},
    {"crypto_secret": SECRET, "crypto_fields": ["constructor"]},
    {"crypto_secret": SECRET, "crypto_fields": ["prototype"]},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn"], "crypto_max_response_bytes": 0},
    {"crypto_secret": SECRET, "crypto_fields": ["ssn"], "crypto_max_response_bytes": "1000"},
    {"crypto_secret": SECRET, "crypto_max_response_bytes": float("inf")},
], ids=["fields as a str", "non-str field", "empty field name", "fields as a dict", "non-bool allow_plaintext",
        "non-bool allow_legacy", "non-bool flag without fields", "unknown option", "field __proto__ (F5)",
        "field constructor (F5)", "field prototype (F5)", "max_response_bytes 0 (F10)", "max_response_bytes str (F10)",
        "max_response_bytes inf (F10)"])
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
    parts = good.split(":")
    tag = base64.urlsafe_b64decode(parts[5] + "==")[:12]
    short_tag = ":".join(parts[:5] + [base64.urlsafe_b64encode(tag).decode().rstrip("=")])
    return [tampered, short_tag, "gcm:enc:AAAA:AAAA:AAAA:AAAA", "vs2:s:AAAA:AAAA:AAAA:AAAA", "vs2:", "vs2:hello", good + ":x",
            stored("ALICE-SSN", "ssn", OTHER_SECRET)]


@pytest.mark.parametrize("index", range(8))
def test_strict_mode_a_response_field_that_cannot_be_decrypted_is_a_masked_500(kind, index):
    value = _undecryptable_values()[index]
    for payload in ({"id": 1, "ssn": value}, [{"nested": {"ssn": value}}]):
        assert_masked_500(Served(kind, json_response(payload), **STRICT).request(), ["ALICE-SSN"])


@pytest.mark.parametrize("index", range(8))
def test_default_mode_such_a_value_is_returned_as_the_text_it_is(kind, index):
    """Never a placeholder, never a plaintext."""
    value = _undecryptable_values()[index]
    result = Served(kind, json_response({"id": 1, "ssn": value}), **CRYPTO).request()
    assert result.status == 200
    assert result.json() == {"id": 1, "ssn": value}
    assert "ALICE-SSN" not in result.text and "DECRYPTION_FAILED" not in result.text


def test_a_chunked_undecryptable_response_is_a_single_masked_500(kind):
    body = json.dumps({"ssn": "vs2:s:AAAA:AAAA:AAAA:AAAA", "pad": "x" * 100}).encode()
    chunks = [body[:10], body[10:50], body[50:]]
    served = Served(kind, lambda _request: (200, [("Content-Type", "application/json")], chunks), **STRICT)
    assert_masked_500(served.request())


def test_a_ciphertext_copied_into_another_encrypted_field_is_never_decrypted(kind):
    """K-05"""
    payload = {"ssn": stored("MALLORY-CARD", "card"), "card": stored("ALICE-SSN", "ssn")}
    assert_masked_500(Served(kind, json_response(payload), **STRICT).request(), ["ALICE-SSN", "MALLORY-CARD"])
    assert Served(kind, json_response(payload), **CRYPTO).request().json() == payload


def test_one_poisoned_row_does_not_break_a_list_response(kind, caplog):
    """F4: logged once, without the value."""
    rows = [{"id": 1, "ssn": stored("111")}, {"id": 2, "ssn": "vs2:hello-POISON"}, {"id": 3, "ssn": stored("333")},
            {"id": 4, "ssn": "gcm:POISON"}]
    logging.getLogger("VibeShield").setLevel(logging.ERROR)
    with caplog.at_level(logging.ERROR, logger="VibeShield"):
        result = Served(kind, json_response(rows), **CRYPTO).request()
    assert result.status == 200
    assert result.json() == [{"id": 1, "ssn": "111"}, {"id": 2, "ssn": "vs2:hello-POISON"}, {"id": 3, "ssn": "333"},
                             {"id": 4, "ssn": "gcm:POISON"}]
    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 1 and '"ssn" (2)' in messages[0] and "POISON" not in messages[0]
    assert_masked_500(Served(kind, json_response(rows), **STRICT).request(), ["111", "333"])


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


def test_legacy_ciphertexts_are_opt_in(kind):
    """F3/F4"""
    legacy = next(entry for entry in VECTORS["legacy"]["valid"] if entry["value"] == "123")
    options = {"crypto_secret": VECTORS["secret"], "crypto_fields": ["ssn"]}
    payload = {"ssn": legacy["ciphertext"]}
    enabled = Served(kind, json_response(payload), **options, crypto_allow_legacy_ciphertext=True).request()
    assert enabled.text.replace(" ", "") == '{"ssn":"123"}'
    assert Served(kind, json_response(payload), **options).request().json() == payload
    assert_masked_500(Served(kind, json_response(payload), **options, crypto_allow_plaintext=False).request())


def test_a_stolen_ciphertext_submitted_as_the_attackers_own_field_comes_back_as_that_ciphertext(kind):
    """F2: never as the victim's plaintext."""
    victim = stored("VICTIM-SSN")
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", json.dumps({"ssn": victim, "card": victim}).encode())
    seen = json.loads(served.seen[0])
    assert seen["ssn"] != victim and seen["ssn"].startswith("vs2:s:")
    assert "VICTIM-SSN" not in result.text
    assert result.json() == {"ssn": victim, "card": victim}


@pytest.mark.parametrize("content_type", [
    "multipart/form-data; boundary=x", "multipart/mixed", "MULTIPART/form-data", "application/x-www-form-urlencoded",
    "application/x-www-form-urlencoded; charset=utf-8", "text/plain", "application/octet-stream",
])
def test_a_json_body_labelled_multipart_is_sanitised_and_encrypted(kind, content_type):
    """F1: the handler reads it with `request.json()` / `get_json(force=True)`."""
    served = Served(kind, echo, **CRYPTO)
    result = served.request("POST", b'  {"ssn": "123-45-6789", "$where": 1, "name": "<b>Ada</b>"}', content_type=content_type)
    seen = json.loads(served.seen[0])
    assert seen["ssn"].startswith("vs2:s:") and seen["name"] == "Ada" and "$where" not in seen
    assert b"123-45-6789" not in served.seen[0]
    assert result.json() == {"ssn": "123-45-6789", "name": "Ada"}
    # Şifreleme kapalıyken de temizlenir.
    plain = Served(kind, echo)
    plain.request("POST", b'{"a": {"$gt": ""}, "name": "<b>Ada</b>"}', content_type=content_type)
    assert json.loads(plain.seen[0]) == {"a": {}, "name": "Ada"}


def test_a_real_multipart_body_still_streams_byte_for_byte(kind):
    body = b'--x\r\nContent-Disposition: form-data; name="ssn"\r\n\r\n{"ssn": "1", "$where": 1}\r\n--x--\r\n'
    served = Served(kind, echo, **CRYPTO, max_body_bytes=16)
    served.request("POST", body, content_type="multipart/form-data; boundary=x")
    assert served.seen == [body]
    # `{` ile başlayıp JSON olmayan gövde de aynen geçer.
    odd = b"{not json " + b"x" * 50
    lenient = Served(kind, echo, **CRYPTO)
    lenient.request("POST", odd, content_type="multipart/form-data; boundary=x")
    assert lenient.seen == [odd]


def test_urlencoded_form_fields_named_like_an_encrypted_field_are_encrypted(kind):
    """F3"""
    victim = stored("VICTIM-SSN")
    served = Served(kind, echo, **CRYPTO)
    body = urlencode([("ssn", "123-45-6789"), ("ssn", victim), ("name", "Ada"), ("card", "vs2:hello"), ("other", "x y")])
    served.request("POST", body.encode(), content_type="application/x-www-form-urlencoded")
    pairs = parse_qsl(served.seen[0].decode())
    values = [value for name, value in pairs if name == "ssn"]
    assert len(values) == 2 and all(value.startswith("vs2:s:") and value != victim for value in values)
    assert dict(pairs)["name"] == "Ada" and dict(pairs)["other"] == "x y"
    assert b"123-45-6789" not in served.seen[0]
    # Uygulama sakladığını JSON olarak geri verdiğinde: gönderilen metinler döner, kurbanın düz metni değil.
    payload = {"rows": [{"ssn": value} for value in values], "card": dict(pairs)["card"]}
    result = Served(kind, json_response(payload), **CRYPTO).request()
    assert result.json() == {"rows": [{"ssn": "123-45-6789"}, {"ssn": victim}], "card": "vs2:hello"}
    assert "VICTIM-SSN" not in result.text
    # `{` ile başlayan ama JSON olmayan form gövdesi form olarak işlenir.
    braces = Served(kind, echo, **CRYPTO)
    braces.request("POST", b"{a}=1&ssn=5", content_type="application/x-www-form-urlencoded")
    assert dict(parse_qsl(braces.seen[0].decode()))["{a}"] == "1" and dict(parse_qsl(braces.seen[0].decode()))["ssn"].startswith("vs2:s:")
    # Şifreli alan taşımayan form aynen (bayt bayt) geçer.
    untouched = Served(kind, echo, **CRYPTO)
    untouched.request("POST", b"name=Ada&b=1", content_type="application/x-www-form-urlencoded")
    assert untouched.seen == [b"name=Ada&b=1"]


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


@pytest.mark.parametrize("body", [b"", b"not json", b'{"ssn":', b'{"ssn":"vs2:', b"{\xff}", "{\"ssn\":\"vs2:\"}".encode("utf-16")])
def test_a_json_typed_body_that_is_not_json_is_passed_on_unchanged(kind, body):
    for options in (CRYPTO, STRICT):
        result = Served(kind, json_response(body, extra_headers=[("X-A", "1")]), **options).request()
        assert result.status == 200 and result.body == body and result.header("x-a") == "1"


LOSSLESS = (
    '{ "constructor": 1, "prototype": [2], "__proto__": {"a": 1}, "big": 12345678901234567890, "huge": 1e999,\n "z": 1, '
    '"ssn": %s, "a": 2.50, "dup": 1, "dup": 2, "ş": "🔐" }'
)


def test_a_response_without_an_encrypted_value_keeps_its_exact_bytes(kind):
    """F5"""
    for ssn in ("null", '"plain"', "123"):
        body = (LOSSLESS % ssn).encode("utf-8")
        extra = [("Content-Length", str(len(body))), ("ETag", '"v1"')]
        result = Served(kind, json_response(body, extra_headers=extra), **CRYPTO).request()
        assert result.body == body
        assert result.headers["content-length"] == [str(len(body))] and result.header("etag") == '"v1"'


def test_when_a_value_is_decrypted_every_other_key_number_and_byte_is_preserved(kind):
    """F5"""
    cipher = encrypt_aes("123-45-6789", SECRET, context="ssn")
    body = (LOSSLESS % json.dumps(cipher)).encode("utf-8")
    result = Served(kind, json_response(body, extra_headers=[("Content-Length", str(len(body)))]), **CRYPTO).request()
    assert result.text == LOSSLESS % '"123-45-6789"'
    assert result.headers["content-length"] == [str(len(result.body))]


@pytest.mark.parametrize("depth", [300, 5000])
def test_a_failure_while_processing_the_response_is_a_masked_500_not_a_400(kind, depth):
    """F9"""
    cipher = encrypt_aes("1", SECRET, context="ssn")
    body = ("[" * depth + '{"ssn":"%s"}' % cipher + "]" * depth).encode()
    assert_masked_500(Served(kind, json_response(body), **CRYPTO).request())


# --- F10: crypto_max_response_bytes ---

def _big():
    cipher = encrypt_aes("123", SECRET, context="ssn")
    return cipher, json.dumps({"ssn": cipher, "pad": "x" * 5000}).encode()


def test_a_response_within_the_limit_is_decrypted(kind):
    _cipher, big = _big()
    result = Served(kind, json_response(big), **CRYPTO, crypto_max_response_bytes=len(big)).request()
    assert result.json()["ssn"] == "123"
    large = json.dumps({"ssn": _cipher, "pad": "x" * (9 * 1024 * 1024)}).encode()
    assert Served(kind, json_response(large), **CRYPTO).request().body.startswith(b'{"ssn": "123"')


def test_a_declared_length_above_the_limit_is_passed_through_with_a_warning(kind, caplog):
    cipher, big = _big()
    declared = [("Content-Length", str(len(big)))]
    logging.getLogger("VibeShield").setLevel(logging.ERROR)
    with caplog.at_level(logging.ERROR, logger="VibeShield"):
        result = Served(kind, json_response(big, extra_headers=declared), **CRYPTO, crypto_max_response_bytes=1000).request()
    assert result.status == 200 and result.body == big
    messages = [record.getMessage() for record in caplog.records]
    assert len(messages) == 1 and "crypto_max_response_bytes" in messages[0] and cipher not in messages[0]
    strict = Served(kind, json_response(big, extra_headers=declared), **STRICT, crypto_max_response_bytes=1000).request()
    assert_masked_500(strict)


def test_an_undeclared_body_that_grows_past_the_limit_is_passed_through_byte_for_byte(kind):
    _cipher, big = _big()
    chunks = [big[:700], big[700:1500], big[1500:]]
    respond = lambda _request: (201, [("Content-Type", "application/json"), ("X-A", "1")], list(chunks))  # noqa: E731
    result = Served(kind, respond, **CRYPTO, crypto_max_response_bytes=1000).request()
    assert (result.status, result.header("x-a"), result.body) == (201, "1", big)
    assert_masked_500(Served(kind, respond, **STRICT, crypto_max_response_bytes=1000).request())


def test_an_endless_json_typed_wsgi_stream_is_not_buffered_past_the_limit():
    produced = []

    def app(environ, start_response):
        start_response("200 OK", [("Content-Type", "application/json")])

        def stream():
            while True:
                produced.append(1)
                yield b" " * 1024

        return stream()

    environ = {"REQUEST_METHOD": "GET", "PATH_INFO": "/x", "QUERY_STRING": "", "wsgi.input": None, "SERVER_NAME": "x", "SERVER_PORT": "80"}
    started = []
    middleware = VibeShieldWSGIMiddleware(app, **CRYPTO, crypto_max_response_bytes=16 * 1024)
    stream = iter(middleware(environ, lambda status, headers, exc_info=None: started.append(status)))
    first = next(stream)
    assert started == ["200 OK"] and len(first) == 17 * 1024 and len(produced) == 17
    assert next(stream) == b" " * 1024 and len(produced) == 18
    stream.close()


@pytest.mark.asyncio
async def test_an_endless_json_typed_asgi_stream_is_not_buffered_past_the_limit():
    sent = []

    class Stop(Exception):
        pass

    async def send(message):
        sent.append(message)
        if sum(len(item.get("body", b"")) for item in sent) >= 64 * 1024:
            raise Stop()

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
        while True:
            await send({"type": "http.response.body", "body": b" " * 1024, "more_body": True})

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    scope = {"type": "http", "method": "GET", "path": "/x", "query_string": b"", "headers": []}
    middleware = VibeShieldASGIMiddleware(app, **CRYPTO, crypto_max_response_bytes=16 * 1024)
    try:
        await middleware(scope, receive, send)
    except Stop:
        pass
    assert sent[0]["type"] == "http.response.start" and sent[0]["status"] == 200
    assert sum(len(item.get("body", b"")) for item in sent) >= 64 * 1024
    assert all(item.get("more_body") for item in sent[1:])


def test_without_crypto_fields_responses_are_not_touched(kind):
    body = b'{"ssn":   "vs2:s:AAAA:AAAA:AAAA:AAAA"}'
    assert Served(kind, json_response(body), crypto_secret=SECRET).request().body == body
    assert Served(kind, json_response(body)).request().body == body


def test_root_exports_are_the_documented_helpers():
    assert vibeshield.process_crypto_fields is process_crypto_fields
