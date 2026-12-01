"""
Password policy decorator for FastAPI and Flask handlers.

The decorator reads the request body itself (JSON or form), in every supported shape of
handler: FastAPI ``async def`` and ``def`` endpoints, with or without a ``Request``
parameter, and Flask views. A request it cannot read or cannot find is never passed to
the handler unvalidated: unreadable bodies are answered with ``400`` and a missing
request raises.
"""

import functools
import inspect
import json
import sys
from typing import Any, Callable, Dict, Iterable, Optional, Sequence, Tuple
from urllib.parse import parse_qsl

from ..core.auth.password_protector import is_supported_context_value, resolve_password_policy, validate_password

_REQUEST_PARAMETER = "vibeshield_request"
_FORM_URLENCODED = "application/x-www-form-urlencoded"
_FORM_MULTIPART = "multipart/form-data"
_REJECTION_MESSAGE = "Password does not meet security requirements"
_UNREADABLE_BODY_MESSAGE = "Request body must be a JSON object or a URL-encoded form"
_UNSUPPORTED_FIELD_MESSAGE = "Request fields used for the password check must be strings"
_UTF8_BOM = b"\xef\xbb\xbf"
_JSON_WHITESPACE = b" \t\n\r"
_DEFAULT_CONTEXT_FIELDS = ("username", "email", "name")

Body = Optional[Dict[str, Any]]


# ── Body parsing (framework independent) ────────────────────────────────

def _pairs_to_dict(pairs: Iterable[Tuple[str, Any]]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            # Yinelenen alan belirsizdir; liste olarak bırakılır ve tip denetiminde reddedilir.
            previous = out[key]
            out[key] = (previous if isinstance(previous, list) else [previous]) + [value]
        else:
            out[key] = value
    return out


def _parse_form(raw: bytes) -> Body:
    try:
        return _pairs_to_dict(parse_qsl(raw.decode("utf-8"), keep_blank_values=True, separator="&"))
    except (UnicodeDecodeError, ValueError):
        return None


def _parse_json(raw: bytes) -> Body:
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None
    return parsed if isinstance(parsed, dict) else None


def parse_request_body(raw: bytes, media_type: str) -> Body:
    """
    Parses a raw body the way the declared content type says, and refuses bodies that another
    parser would read differently: a form-typed body that is really JSON must not be validated
    as a form while the handler reads it as JSON.
    """
    # UTF-8 BOM: JSON ayrıştırıcıları onu farklı ele alır; karar vermeden önce atılır.
    if raw.startswith(_UTF8_BOM):
        raw = raw[len(_UTF8_BOM):]
    if media_type == _FORM_URLENCODED:
        if raw.lstrip(_JSON_WHITESPACE)[:1] in (b"{", b"["):
            return None
        return _parse_form(raw)
    return _parse_json(raw)


def _media_type(header: Optional[str]) -> str:
    return (header or "").split(";")[0].strip().lower()


# ── Starlette / FastAPI ─────────────────────────────────────────────────

def _is_asgi_request(value: Any) -> bool:
    return hasattr(value, "scope") and hasattr(value, "headers") and callable(getattr(value, "body", None))


def _find_asgi_request(args: Sequence[Any], kwargs: Dict[str, Any]) -> Any:
    for value in (*args, *kwargs.values()):
        if _is_asgi_request(value):
            return value
    return None


async def _read_asgi_body(request: Any) -> Body:
    media_type = _media_type(request.headers.get("content-type"))
    try:
        raw = await request.body()
    except RuntimeError:
        # Akış FastAPI tarafından (Form(...) parametresi için) tüketilmiş; Starlette ayrıştırılmış formu saklar.
        raw = None
    if media_type == _FORM_MULTIPART or (raw is None and media_type == _FORM_URLENCODED):
        try:
            form = await request.form()
        except Exception:
            return None
        return _pairs_to_dict(form.multi_items())
    if raw is None:
        return None
    return parse_request_body(raw, media_type)


def _read_asgi_body_from_worker_thread(request: Any) -> Body:
    # Senkron FastAPI uç noktaları anyio iş parçacığında çalışır; gövde olay döngüsünde okunur.
    from anyio import from_thread

    return from_thread.run(_read_asgi_body, request)


def _asgi_response(payload: Dict[str, Any]) -> Any:
    from starlette.responses import JSONResponse

    return JSONResponse(status_code=400, content=payload)


def _is_request_annotation(annotation: Any, request_class: type) -> bool:
    if isinstance(annotation, str):
        # Çözülemeyen ileri başvuru ("Request", "fastapi.Request").
        return annotation.split(".")[-1].strip() == "Request"
    return isinstance(annotation, type) and issubclass(annotation, request_class)


def _with_request_parameter(wrapper: Callable, func: Callable) -> None:
    """
    Adds a ``Request`` parameter to the signature FastAPI inspects, so the request is injected
    even when the handler does not declare one (``async def create(item: Item)``).
    """
    try:
        from starlette.requests import Request
    except ImportError:
        return
    try:
        signature = inspect.signature(func, eval_str=True)
    except Exception:
        signature = inspect.signature(func)
    parameters = list(signature.parameters.values())
    # FastAPI tek bir Request parametresi doldurur; işleyicinin kendi parametresi varsa o kullanılır.
    if any(_is_request_annotation(parameter.annotation, Request) for parameter in parameters):
        return
    extra = inspect.Parameter(_REQUEST_PARAMETER, inspect.Parameter.KEYWORD_ONLY, annotation=Request)
    if parameters and parameters[-1].kind is inspect.Parameter.VAR_KEYWORD:
        parameters.insert(len(parameters) - 1, extra)
    else:
        parameters.append(extra)
    wrapper.__signature__ = signature.replace(parameters=parameters)  # type: ignore[attr-defined]


# ── Flask ───────────────────────────────────────────────────────────────

def _flask_request_active() -> bool:
    flask = sys.modules.get("flask")
    return flask is not None and flask.has_request_context()


def _read_flask_body() -> Body:
    from flask import request

    if request.mimetype == _FORM_MULTIPART:
        return _pairs_to_dict(request.form.items(multi=True))
    # cache=True: işleyici aynı gövdeyi get_json()/get_data()/form ile yeniden okuyabilir.
    return parse_request_body(request.get_data(cache=True), request.mimetype)


def _flask_response(payload: Dict[str, Any]) -> Any:
    from flask import jsonify

    return jsonify(payload), 400


# ── Decorator ───────────────────────────────────────────────────────────

def _missing_request_error(func: Callable) -> RuntimeError:
    return RuntimeError(
        f"[VibeShield] validate_password_policy could not find the request for '{getattr(func, '__name__', 'handler')}'. "
        "Use it on a FastAPI endpoint or a Flask view; the handler was not called."
    )


def validate_password_policy(
    min_length: int = 12,
    max_length: int = 128,
    require_complexity: bool = True,
    field: str = "password",
    context_fields: Sequence[str] = _DEFAULT_CONTEXT_FIELDS,
    passphrase_min_length: Optional[int] = None,
) -> Callable:
    """
    Rejects the request with ``400`` unless the body field ``field`` satisfies the password policy.

    Args:
        min_length, max_length, require_complexity, passphrase_min_length: the policy (see ``validate_password``).
        field: name of the body field that carries the password (e.g. ``"new_password"``).
        context_fields: names of the request's own body fields the password is compared against.
            A client-supplied ``context`` object is ignored: the client must not be able to choose
            what its password is checked against.

    JSON and form bodies are supported. Invalid options raise at decoration time.
    """
    policy = resolve_password_policy(min_length, max_length, require_complexity, passphrase_min_length)
    if not isinstance(field, str) or not field:
        raise TypeError("[VibeShield] validate_password_policy: field must be a non-empty string")
    if isinstance(context_fields, (str, bytes)) or not isinstance(context_fields, Sequence) or not all(
        isinstance(name, str) and name for name in context_fields
    ):
        raise TypeError("[VibeShield] validate_password_policy: context_fields must be a sequence of non-empty strings")
    context_names = tuple(name for name in context_fields if name != field)

    def rejection_for(body: Body) -> Optional[Dict[str, Any]]:
        if body is None:
            return {"error": "Bad Request", "message": _UNREADABLE_BODY_MESSAGE}
        context = {name: body.get(name) for name in context_names}
        # Dizi ya da nesne gönderip bağlam denetimini sessizce kapatmak mümkün olmamalı.
        if not all(is_supported_context_value(value) for value in context.values()):
            return {"error": "Bad Request", "message": _UNSUPPORTED_FIELD_MESSAGE}
        result = validate_password(body.get(field), context, *policy)
        if result["valid"]:
            return None
        return {"error": "Bad Request", "message": _REJECTION_MESSAGE, "details": result}

    def decorator(func: Callable) -> Callable:
        def take_asgi_request(args: Sequence[Any], kwargs: Dict[str, Any]) -> Any:
            request = kwargs.pop(_REQUEST_PARAMETER, None) or _find_asgi_request(args, kwargs)
            if request is None:
                raise _missing_request_error(func)
            return request

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                if _flask_request_active():
                    kwargs.pop(_REQUEST_PARAMETER, None)
                    rejection = rejection_for(_read_flask_body())
                    return _flask_response(rejection) if rejection else await func(*args, **kwargs)
                request = take_asgi_request(args, kwargs)
                rejection = rejection_for(await _read_asgi_body(request))
                return _asgi_response(rejection) if rejection else await func(*args, **kwargs)

            _with_request_parameter(async_wrapper, func)
            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            if _flask_request_active():
                kwargs.pop(_REQUEST_PARAMETER, None)
                rejection = rejection_for(_read_flask_body())
                return _flask_response(rejection) if rejection else func(*args, **kwargs)
            request = take_asgi_request(args, kwargs)
            rejection = rejection_for(_read_asgi_body_from_worker_thread(request))
            return _asgi_response(rejection) if rejection else func(*args, **kwargs)

        _with_request_parameter(sync_wrapper, func)
        return sync_wrapper

    return decorator
