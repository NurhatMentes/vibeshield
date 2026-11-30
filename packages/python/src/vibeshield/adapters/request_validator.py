import functools
import inspect
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from ..core.validation.request_validation import (
    INVALID_JSON_BODY,
    JsonBody,
    assert_valid_source_schemas,
    pairs_to_record,
    read_json_body,
    validate_sources,
    validation_error_body,
)


def _find_starlette_request(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
    for candidate in list(args) + list(kwargs.values()):
        if hasattr(candidate, "scope") and hasattr(candidate, "receive"):
            return candidate
    return None


def _in_flask_request() -> bool:
    try:
        from flask import has_request_context
    except ImportError:
        return False
    return bool(has_request_context())


def _json_response(payload: Dict[str, Any]) -> Any:
    try:
        from fastapi.responses import JSONResponse
    except ImportError:
        from starlette.responses import JSONResponse
    return JSONResponse(status_code=400, content=payload)


def _read_cached_or_from_thread(request: Any) -> bytes:
    """
    Eşzamanlı (def) FastAPI uç noktaları iş parçacığında çalışır: gövde ya FastAPI tarafından
    önceden okunmuştur ya da olay döngüsünden istenir.
    """
    cached = getattr(request, "_body", None)
    if isinstance(cached, bytes):
        return cached
    from anyio import from_thread
    return from_thread.run(request.body)


def validate_request(
    schema: Optional[Dict[str, Any]] = None,
    *,
    body: Optional[Dict[str, Any]] = None,
    query: Optional[Dict[str, Any]] = None,
    params: Optional[Dict[str, Any]] = None,
) -> Callable:
    """
    Decorator that validates a FastAPI / Starlette or Flask request against strict schemas.

    - `@validate_request(schema)` validates the JSON body.
    - `@validate_request(body=..., query=..., params=...)` validates each source against its own
      schema. Sources are never merged: a body field cannot shadow a path or query parameter.

    Results are exposed separately: `request.state.validated` (FastAPI) or `request.validated`
    (Flask) is `{"body": ..., "query": ..., "params": ...}` for the configured sources.
    `request.state.sanitized_data` / `request.sanitized_data` remains the validated body.
    Query and path values are strings, so they are coerced to the schema's `number` / `boolean`
    types before checking; keys that are not in their schema are dropped.

    Invalid, malformed or missing input is answered with 400 and the endpoint does not run.
    FastAPI endpoints must accept the `Request` object.
    """
    if schema is not None and body is not None:
        raise TypeError("validate_request: pass the body schema either positionally or as body=, not both")
    schemas = {"body": body if body is not None else schema, "query": query, "params": params}
    if all(value is None for value in schemas.values()):
        raise TypeError("validate_request needs at least one schema")
    assert_valid_source_schemas(schemas)
    has_body_schema = schemas["body"] is not None

    def run(method: str, content_type: Optional[str], raw_body: Optional[bytes],
            query_pairs: Iterable[Tuple[str, str]], path_params: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        inputs: Dict[str, Any] = {"query": pairs_to_record(query_pairs), "params": dict(path_params or {})}
        if has_body_schema:
            # Okunamayan gövde "gövde yok" sayılmaz: doğrulanamayan istek reddedilir.
            inputs["body"] = (
                JsonBody("invalid", message=INVALID_JSON_BODY) if raw_body is None
                else read_json_body(method, content_type, raw_body, schemas["body"])
            )
        return validate_sources(schemas, inputs)

    def validate_starlette(request: Any, raw_body: Optional[bytes]) -> Any:
        """Hata varsa 400 yanıtını, yoksa `None` döner ve sonuçları `request.state` üzerine yazar."""
        errors, validated = run(
            request.method, request.headers.get("content-type"), raw_body,
            request.query_params.multi_items(), request.path_params,
        )
        if errors:
            return _json_response(validation_error_body(errors))
        request.state.validated = validated
        request.state.sanitized_data = validated.get("body")
        return None

    def validate_flask() -> Any:
        from flask import jsonify, request as flask_request
        raw_body = flask_request.get_data(cache=True) if has_body_schema else None
        errors, validated = run(
            flask_request.method, flask_request.content_type, raw_body,
            flask_request.args.items(multi=True), flask_request.view_args or {},
        )
        if errors:
            return jsonify(validation_error_body(errors)), 400
        flask_request.validated = validated
        flask_request.sanitized_data = validated.get("body")
        return None

    def missing_request(func: Callable) -> RuntimeError:
        return RuntimeError(
            f"validate_request could not find the request for {func.__name__}(): "
            "FastAPI endpoints must accept `request: Request`; Flask views must run inside a request context."
        )

    def decorator(func: Callable) -> Callable:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                request = _find_starlette_request(args, kwargs)
                if request is None:
                    raise missing_request(func)
                raw_body = None
                if has_body_schema:
                    try:
                        raw_body = await request.body()
                    except Exception:
                        raw_body = None
                rejection = validate_starlette(request, raw_body)
                if rejection is not None:
                    return rejection
                return await func(*args, **kwargs)
            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            request = _find_starlette_request(args, kwargs)
            if request is not None:
                raw_body = None
                if has_body_schema:
                    try:
                        raw_body = _read_cached_or_from_thread(request)
                    except Exception:
                        raw_body = None
                rejection = validate_starlette(request, raw_body)
            elif _in_flask_request():
                rejection = validate_flask()
            else:
                raise missing_request(func)
            if rejection is not None:
                return rejection
            return func(*args, **kwargs)
        return sync_wrapper
    return decorator
