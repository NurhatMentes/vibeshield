"""``prompt_shield`` decorator for FastAPI/Starlette handlers (async and sync) and Flask views.

The request is never modified. A fresh canary is generated per request and exposed as
``request.state.prompt_shield_canary`` (Flask: ``g.prompt_shield_canary``); the scan result is exposed
as ``request.state.prompt_shield_result`` (Flask: ``g.prompt_shield_result``).
"""
import functools
import inspect
import json
import logging
import math
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Sequence, Tuple, Union
from urllib.parse import parse_qsl

from ..core.ai.prompt_shield import PromptShield, generate_canary_token, has_unscanned_input, resolve_payload_scan_options

logger = logging.getLogger("VibeShield")

_DEFAULT_MAX_BODY_BYTES = 1048576
_REQUEST_PARAMETER = 'vibeshield_request'


class _Rejection(NamedTuple):
    status: int
    body: Dict[str, Any]


_NOT_SCANNABLE = _Rejection(400, {'error': 'Bad Request', 'message': 'Request body could not be scanned'})
_TOO_LARGE = _Rejection(413, {'error': 'Payload Too Large', 'message': 'Request body exceeds the scan limit'})
_UNSUPPORTED = _Rejection(415, {'error': 'Unsupported Media Type', 'message': 'Request content type cannot be scanned'})


def _body_kind(content_type: Optional[str]) -> str:
    mime = content_type.split(';')[0].strip().lower() if isinstance(content_type, str) else ''
    if mime == 'application/json' or mime.endswith('+json'):
        return 'json'
    if mime == 'application/x-www-form-urlencoded':
        return 'form'
    return 'other'


def _pairs_to_object(pairs: Sequence[Tuple[str, str]]) -> Dict[str, Any]:
    """Query-string or form pairs as a dict; repeated names become lists."""
    out: Dict[str, Any] = {}
    for name, value in pairs:
        if name not in out:
            out[name] = value
        elif isinstance(out[name], list):
            out[name].append(value)
        else:
            out[name] = [out[name], value]
    return out


def _bool_option(name: str, value: Any) -> bool:
    if not isinstance(value, bool):
        raise TypeError(f'prompt_shield: {name} must be a boolean')
    return value


class _Guard:
    """Framework-independent part of the decorator: configuration, body parsing and the decision."""

    def __init__(
        self,
        fields: Union[Sequence[str], str, None],
        threshold: Optional[float],
        block_on_detection: bool,
        on_detection: Optional[Callable[[Dict[str, Any], Any], Any]],
        options: Optional[Dict[str, Any]],
        scan_query: bool,
        allow_unscanned_content_types: bool,
        max_depth: Optional[int],
        max_total_length: Optional[int],
        max_body_bytes: Optional[int],
    ) -> None:
        self.shield = PromptShield(options)
        self.scan_options = {'fields': fields, 'max_depth': max_depth, 'max_total_length': max_total_length}
        resolve_payload_scan_options(**self.scan_options)
        if threshold is None:
            threshold = self.shield.block_threshold
        if not isinstance(threshold, (int, float)) or isinstance(threshold, bool) or not math.isfinite(threshold) or threshold <= 0:
            raise ValueError('prompt_shield: threshold must be a finite number greater than 0')
        self.threshold = threshold
        if max_body_bytes is None:
            max_body_bytes = _DEFAULT_MAX_BODY_BYTES
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1:
            raise ValueError('prompt_shield: max_body_bytes must be a positive integer')
        self.max_body_bytes = max_body_bytes
        self.scan_query = _bool_option('scan_query', scan_query)
        self.block_on_detection = _bool_option('block_on_detection', block_on_detection)
        self.allow_unscanned = _bool_option('allow_unscanned_content_types', allow_unscanned_content_types)
        if on_detection is not None and not callable(on_detection):
            raise TypeError('prompt_shield: on_detection must be a function')
        self.on_detection = on_detection
        self.on_detection_is_async = on_detection is not None and inspect.iscoroutinefunction(on_detection)
        self._warned = False

    def body_payloads(self, content_type: Optional[str], raw: bytes) -> Union[List[Any], _Rejection]:
        """Parses the raw body into scannable payloads, or says why it cannot be scanned."""
        if not raw:
            return []
        if len(raw) > self.max_body_bytes:
            return _TOO_LARGE
        if raw.startswith(b'\xef\xbb\xbf'):
            raw = raw[3:]  # a byte-order mark is not part of the document
        kind = _body_kind(content_type)
        if kind == 'other':
            return [] if self.allow_unscanned else _UNSUPPORTED
        try:
            text = raw.decode('utf-8')
            if kind == 'form':
                return [_pairs_to_object(parse_qsl(text, keep_blank_values=True))]
            return [json.loads(text)]
        except (ValueError, RecursionError):
            return _NOT_SCANNABLE

    def decide(self, payloads: List[Any]) -> Tuple[Dict[str, Any], str, bool, Optional[_Rejection]]:
        """Scans the payloads. Returns (result, canary, detected, rejection or None)."""
        report = self.shield.scan_payloads_detailed(payloads, **self.scan_options)
        result = report['result']
        if report['strings'] > 0 and report['selected'] == 0 and not self._warned:
            self._warned = True
            # Once per decorator; no request data in the message.
            logger.warning(
                "prompt_shield: a request contained text, but none of it is in the configured fields, so nothing was scanned. "
                "Field names are matched exactly (ignoring case, '_' and '-'); dict keys are never scanned. "
                "Set fields to the names your API uses, or to '*'."
            )
        canary = generate_canary_token()
        # Input that could not be scanned (over a limit, or not text) blocks whatever the threshold.
        if result['score'] < self.threshold and not has_unscanned_input(result):
            return result, canary, False, None
        if not self.block_on_detection:
            return result, canary, True, None
        return result, canary, True, _Rejection(403, {
            'error': 'Forbidden',
            'message': 'Potential prompt injection or jailbreak detected',
            'details': result,
        })

    def notify(self, result: Dict[str, Any], request: Any) -> Any:
        """Calls ``on_detection``. Returns its awaitable (if any) for async callers; never raises."""
        if self.on_detection is None:
            return None
        try:
            return self.on_detection(result, request)
        except Exception:
            # The callback is for reporting only: its failure must not let the request through.
            return None


async def _settle(pending: Any) -> None:
    """Awaits the result of an async ``on_detection``; its failure does not change the decision."""
    if inspect.isawaitable(pending):
        try:
            await pending
        except Exception:
            pass


def _is_starlette_request(value: Any) -> bool:
    return hasattr(value, 'scope') and hasattr(value, 'receive') and hasattr(value, 'state')


def _find_starlette_request(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
    for value in list(args) + list(kwargs.values()):
        if _is_starlette_request(value):
            return value
    return None


def _in_flask_request() -> bool:
    try:
        from flask import has_request_context
    except ImportError:
        return False
    return has_request_context()


def _starlette_response(rejection: _Rejection) -> Any:
    from starlette.responses import JSONResponse
    return JSONResponse(status_code=rejection.status, content=rejection.body)


async def _starlette_payloads(guard: _Guard, request: Any) -> Union[List[Any], _Rejection]:
    """Reads the body of a Starlette request without taking it away from the handler."""
    declared = request.headers.get('content-length', '')
    if declared.isdigit() and int(declared) > guard.max_body_bytes:
        return _TOO_LARGE
    try:
        raw = await request.body()  # cached by Starlette: the handler can read it again
    except RuntimeError:
        # FastAPI has already parsed the stream into form fields (handler with Form(...) parameters).
        try:
            form = await request.form()
        except Exception:
            return _NOT_SCANNABLE
        return [_pairs_to_object([(name, value) for name, value in form.multi_items() if isinstance(value, str)])]
    return guard.body_payloads(request.headers.get('content-type'), raw)


def _starlette_finish(guard: _Guard, request: Any, payloads: Union[List[Any], _Rejection]) -> Tuple[Optional[Any], Any]:
    """Runs the scan for a Starlette request whose body has been read.

    Returns (response to send or None, pending result of on_detection or None).
    """
    if isinstance(payloads, _Rejection):
        return _starlette_response(payloads), None
    if guard.scan_query:
        payloads.append(_pairs_to_object(request.query_params.multi_items()))
    result, canary, detected, rejection = guard.decide(payloads)
    request.state.prompt_shield_canary = canary
    request.state.prompt_shield_result = result
    pending = guard.notify(result, request) if detected else None
    return (_starlette_response(rejection) if rejection else None), pending


def _flask_guard(guard: _Guard) -> Tuple[Optional[Any], Any]:
    """Runs the scan for the current Flask request; returns (response to send or None, pending on_detection result)."""
    from flask import g, jsonify, request

    def respond(rejection: _Rejection) -> Any:
        return jsonify(rejection.body), rejection.status

    if request.content_length is not None and request.content_length > guard.max_body_bytes:
        return respond(_TOO_LARGE), None
    # cache=True keeps the body available to the view (get_json, form, get_data).
    payloads = guard.body_payloads(request.content_type, request.get_data(cache=True))
    if isinstance(payloads, _Rejection):
        return respond(payloads), None
    if guard.scan_query:
        payloads.append(_pairs_to_object(list(request.args.items(multi=True))))
    result, canary, detected, rejection = guard.decide(payloads)
    g.prompt_shield_canary = canary
    g.prompt_shield_result = result
    pending = guard.notify(result, request) if detected else None
    return (respond(rejection) if rejection else None), pending


def _request_parameter(func: Callable) -> Optional[inspect.Signature]:
    """Signature that makes FastAPI inject the request when the handler does not ask for it itself.

    Returns None when Starlette is not installed, the handler already takes a ``Request``, or its
    annotations cannot be resolved (the wrapper then raises at call time if no request is found).
    """
    try:
        from starlette.requests import Request
    except ImportError:
        return None
    try:
        signature = inspect.signature(func, eval_str=True)
    except Exception:
        return None
    for parameter in signature.parameters.values():
        annotation = parameter.annotation
        if isinstance(annotation, type) and issubclass(annotation, Request):
            return None
    parameters = list(signature.parameters.values())
    extra = inspect.Parameter(_REQUEST_PARAMETER, inspect.Parameter.KEYWORD_ONLY, annotation=Request)
    if parameters and parameters[-1].kind is inspect.Parameter.VAR_KEYWORD:
        parameters.insert(len(parameters) - 1, extra)
    else:
        parameters.append(extra)
    return signature.replace(parameters=parameters)


_NO_REQUEST = (
    'prompt_shield: no request found. Use it on a FastAPI/Starlette handler or inside a Flask request; '
    'the handler was not called.'
)


def prompt_shield(
    fields: Union[Sequence[str], str, None] = None,
    threshold: Optional[float] = None,
    block_on_detection: bool = True,
    on_detection: Optional[Callable[[Dict[str, Any], Any], Any]] = None,
    options: Optional[Dict[str, Any]] = None,
    scan_query: bool = False,
    allow_unscanned_content_types: bool = False,
    max_depth: Optional[int] = None,
    max_total_length: Optional[int] = None,
    max_body_bytes: Optional[int] = None,
) -> Callable:
    """Prompt-injection guard for FastAPI handlers (async or sync) and Flask views.

    - ``fields``: names whose values are scanned at any depth (strings, lists, chat-style
      ``messages[].content``), compared without case, ``_`` and ``-``; ``'*'`` scans every string.
    - ``threshold``: combined score from which the request counts as an attack (default: the shield's
      ``threshold_high``, 80).
    - ``options``: ``PromptShield`` options (thresholds, ``max_length``, ``custom_patterns``).
    - ``scan_query``: also scan query parameters.
    - ``allow_unscanned_content_types``: bodies that are neither JSON nor form-urlencoded are rejected
      with 415 unless this is True (they then reach the handler unscanned).
    - ``on_detection(result, request)``: called for every detection; an exception does not change the decision.
      A coroutine function is awaited and therefore needs an async handler.

    Place the decorator BELOW the route decorator, directly above the handler; above it, the framework
    registers the unwrapped handler and nothing is scanned.

    The handler is never called without a scan: if no request can be found the wrapper raises.
    """
    guard = _Guard(
        fields, threshold, block_on_detection, on_detection, options, scan_query,
        allow_unscanned_content_types, max_depth, max_total_length, max_body_bytes,
    )

    def decorator(func: Callable) -> Callable:
        if not callable(func):
            raise TypeError(
                'prompt_shield must decorate the handler function itself: place @prompt_shield() BELOW the route '
                'decorator (@app.post(...) / @app.route(...)), directly above "def".'
            )
        if guard.on_detection_is_async and not inspect.iscoroutinefunction(func):
            raise TypeError('prompt_shield: an async on_detection needs an async handler; use a plain function with a sync handler')
        injected = _request_parameter(func)

        def take_request(args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Any:
            request = kwargs.pop(_REQUEST_PARAMETER, None) if injected is not None else None
            return request if request is not None else _find_starlette_request(args, kwargs)

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                request = take_request(args, kwargs)
                if request is not None:
                    response, pending = _starlette_finish(guard, request, await _starlette_payloads(guard, request))
                elif _in_flask_request():
                    response, pending = _flask_guard(guard)
                else:
                    raise RuntimeError(_NO_REQUEST)
                await _settle(pending)
                if response is not None:
                    return response
                return await func(*args, **kwargs)

            wrapper: Callable = async_wrapper
        else:
            @functools.wraps(func)
            def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
                request = take_request(args, kwargs)
                if request is not None:
                    # FastAPI runs sync handlers in an AnyIO worker thread; the body is read on the event loop.
                    # Outside such a thread this raises, which is the intended fail-closed outcome.
                    from anyio import from_thread
                    response, _ = _starlette_finish(guard, request, from_thread.run(_starlette_payloads, guard, request))
                elif _in_flask_request():
                    response, _ = _flask_guard(guard)
                else:
                    raise RuntimeError(_NO_REQUEST)
                if response is not None:
                    return response
                return func(*args, **kwargs)

            wrapper = sync_wrapper

        if injected is not None:
            wrapper.__signature__ = injected  # type: ignore[attr-defined]
        return wrapper

    return decorator
