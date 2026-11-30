"""
`@validate_request` dekoratörünün gerçek FastAPI ve Flask uygulamaları üzerindeki testleri.
(Eski testler çatıları `MagicMock` ile taklit ediyor ve kaynakların tek ad alanında
birleştirilmesini doğruluyordu; bkz. bulgu P-17.)
"""

import json

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from flask import Flask, jsonify, request as flask_request

from vibeshield import VibeShieldASGIMiddleware, VibeShieldSchemaError, validate_request

UUID = "123e4567-e89b-12d3-a456-426614174000"
JSON = {"Content-Type": "application/json"}

SOURCES = {
    "params": {"id": {"type": "string", "format": "uuid", "required": True}},
    "query": {"token": {"type": "string", "required": True}, "page": {"type": "number", "min": 1}},
    "body": {"id": {"type": "string"}, "title": {"type": "string", "required": True, "trim": True}},
}
BODY_ONLY = {"name": {"type": "string", "required": True}, "role": {"type": "string"}}


def build_fastapi(sync: bool = False) -> TestClient:
    app = FastAPI()

    if sync:
        @app.post("/items/{id}")
        @validate_request(**SOURCES)
        def item(request: Request):
            return {"validated": request.state.validated, "path_id": request.path_params["id"]}

        @app.post("/plain")
        @validate_request(BODY_ONLY)
        def plain(request: Request):
            return {"body": request.state.sanitized_data, "validated": request.state.validated}
    else:
        @app.post("/items/{id}")
        @validate_request(**SOURCES)
        async def item(request: Request):
            return {"validated": request.state.validated, "path_id": request.path_params["id"]}

        @app.post("/plain")
        @validate_request(BODY_ONLY)
        async def plain(request: Request):
            return {"body": request.state.sanitized_data, "validated": request.state.validated, "again": await request.json()}

    return TestClient(app, raise_server_exceptions=False)


def build_flask():
    app = Flask(__name__)

    @app.route("/items/<id>", methods=["POST"])
    @validate_request(**SOURCES)
    def item(id):
        return jsonify({"validated": flask_request.validated, "path_id": id})

    @app.route("/plain", methods=["POST"])
    @validate_request(BODY_ONLY)
    def plain():
        return jsonify({"body": flask_request.sanitized_data, "validated": flask_request.validated})

    return app.test_client()


class Client:
    def __init__(self, kind: str):
        self.kind = kind
        self.client = build_flask() if kind == "flask" else build_fastapi(sync=kind == "fastapi-sync")

    def post(self, path: str, content: bytes = None, headers: dict = None):
        if self.kind == "flask":
            response = self.client.post(path, data=content, headers=headers)
            return response.status_code, response.get_json()
        response = self.client.post(path, content=content, headers=headers)
        return response.status_code, response.json()

    def post_json(self, path: str, data):
        return self.post(path, json.dumps(data).encode("utf-8"), JSON)


@pytest.fixture(params=["fastapi-async", "fastapi-sync", "flask"])
def client(request):
    return Client(request.param)


def test_sources_are_validated_separately(client):
    status, data = client.post_json(f"/items/{UUID}?token=t&page=2&utm_source=news", {"id": "body-id", "title": "  hello  "})
    assert status == 200
    assert data == {
        "validated": {
            "params": {"id": UUID},
            "query": {"token": "t", "page": 2},
            "body": {"id": "body-id", "title": "hello"},
        },
        "path_id": UUID,
    }


def test_body_field_cannot_shadow_an_invalid_path_param(client):
    """P-17: gövdedeki geçerli `id`, yoldaki geçersiz `id` yerine doğrulanıyordu."""
    status, data = client.post_json("/items/not-a-uuid?token=t", {"id": UUID, "title": "x"})
    assert status == 400
    assert data == {
        "status": "error",
        "error": "Bad Request",
        "message": "Schema validation failed",
        "errors": [{"source": "params", "field": "id", "message": "Invalid uuid format"}],
    }


def test_required_query_value_cannot_come_from_the_body(client):
    status, data = client.post_json(f"/items/{UUID}", {"token": "t", "title": "x"})
    assert status == 400
    assert data["errors"] == [
        {"source": "query", "field": "token", "message": "Field is required"},
        {"source": "body", "field": "token", "message": 'Unknown field "token" is not allowed'},
    ]


def test_repeated_query_key_is_not_reduced_to_one_value(client):
    status, data = client.post_json(f"/items/{UUID}?token=a&token=b", {"title": "x"})
    assert status == 400
    assert data["errors"] == [{"source": "query", "field": "token", "message": "Expected type string, got array"}]


def test_query_values_are_coerced_and_checked(client):
    status, data = client.post_json(f"/items/{UUID}?token=t&page=0", {"title": "x"})
    assert status == 400
    assert data["errors"] == [{"source": "query", "field": "page", "message": "Value must be at least 1"}]


def test_plain_schema_validates_the_body_only(client):
    status, data = client.post_json("/plain?name=from-query&anything=1", {"name": "Ada"})
    assert status == 200
    assert data["body"] == {"name": "Ada"}
    assert data["validated"] == {"body": {"name": "Ada"}}

    status, data = client.post_json("/plain?name=from-query", {"role": "x"})
    assert status == 400
    assert data["errors"] == [{"source": "body", "field": "name", "message": "Field is required"}]


@pytest.mark.parametrize("content,headers", [
    (b'{"name": "a", "role":"admin"', JSON),
    (b"", JSON),
    (None, {}),
    (b'{"name": "a"}', {"Content-Type": "text/plain"}),
    (b"name=a", {"Content-Type": "application/x-www-form-urlencoded"}),
    (b"[1]", JSON),
    (b"null", JSON),
    (b'{"name": NaN}', JSON),
])
def test_unreadable_body_is_rejected_not_treated_as_empty(client, content, headers):
    status, data = client.post("/plain", content, headers)
    assert status == 400
    assert data["errors"][0]["source"] == "body"


@pytest.mark.parametrize("content_type", ["Application/JSON", "application/vnd.api+json; charset=utf-8"])
def test_json_content_type_variants_are_accepted(client, content_type):
    status, data = client.post("/plain", b'{"name": "Ada"}', {"Content-Type": content_type})
    assert status == 200 and data["body"] == {"name": "Ada"}


def test_errors_never_echo_submitted_values(client):
    status, data = client.post_json("/plain", {"name": 12345678, "secret": "tok_live_abc"})
    assert status == 400
    assert "12345678" not in json.dumps(data) and "tok_live_abc" not in json.dumps(data)
    assert all(sorted(error) == ["field", "message", "source"] for error in data["errors"])


def test_async_endpoint_can_read_the_body_again():
    status, data = Client("fastapi-async").post_json("/plain", {"name": "Ada"})
    assert data["again"] == {"name": "Ada"}


def test_works_behind_the_asgi_middleware():
    app = FastAPI()
    app.add_middleware(VibeShieldASGIMiddleware)

    @app.post("/items/{id}")
    @validate_request(body={"name": {"type": "string", "max": 5}}, params={"id": {"type": "number"}})
    async def item(request: Request):
        return request.state.validated

    client = TestClient(app)
    response = client.post("/items/7", json={"name": "<b>Ada</b>"})
    assert response.status_code == 200
    assert response.json() == {"params": {"id": 7}, "body": {"name": "Ada"}}
    assert client.post("/items/x", json={"name": "Ada"}).status_code == 400


def test_decorator_arguments_are_checked_at_setup():
    with pytest.raises(VibeShieldSchemaError):
        validate_request({"v": {"type": "integer"}})
    with pytest.raises(VibeShieldSchemaError):
        validate_request(query={"v": {"type": "string", "format": "slug"}})
    with pytest.raises(TypeError):
        validate_request()
    with pytest.raises(TypeError):
        validate_request(BODY_ONLY, body=BODY_ONLY)


def test_missing_request_object_is_an_error_not_a_silent_pass():
    """Eskiden istek nesnesi bulunamazsa doğrulama atlanıp işlev çalıştırılıyordu."""
    @validate_request(BODY_ONLY)
    def no_request(payload):
        return "ran"

    @validate_request(BODY_ONLY)
    async def async_no_request(payload):
        return "ran"

    with pytest.raises(RuntimeError, match="could not find the request"):
        no_request({"name": 1})

    app = FastAPI()
    app.post("/x")(async_no_request)
    assert TestClient(app, raise_server_exceptions=False).post("/x?payload=1").status_code == 500
