"""
Guarded outbound HTTP client (``vibe_fetch``), built on the standard library only.

- SSRF: the URL is validated and its hostname resolved before the request; the connection is then
  opened to the address that was checked (the hostname is still used for ``Host`` and TLS), so a DNS
  answer that changes after the check cannot redirect the request.
- Redirects are never followed automatically: each hop is validated like the first URL, at most
  ``MAX_REDIRECTS`` are followed, and only a short list of harmless headers crosses origins.
- One deadline covers the whole call: every socket operation gets the time that is left, and the
  connection is closed when the deadline passes.
- Requests run on the library's own bounded thread pool, never on the application's default executor.
- A daily request / cost budget is enforced when configured.
"""

import asyncio
import concurrent.futures
import http.client
import io
import json
import math
import re
import socket
import ssl
import threading
import time
import urllib.parse
from collections.abc import Mapping as MappingABC
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Tuple, Union

from ..ai.budget import extract_token_usage, tracker_for_options, validate_budget_options
from .ssrf_protector import SsrfPolicy, UrlAnalysis, analyze_url, blocked_verdict, ssrf_policy_from_mapping
from .ssrf_security import raise_if_blocked, resolve_analysis

# Redirect hops vibe_fetch follows before giving up.
MAX_REDIRECTS = 5
# Default timeout in seconds for the whole call (DNS, redirects and reading the body).
DEFAULT_TIMEOUT = 30.0
# Largest JSON body that is parsed to look for token usage.
MAX_USAGE_BODY_BYTES = 1024 * 1024
# Default cap on a response body; a larger body raises VibeShieldFetchError("response_too_large").
DEFAULT_MAX_RESPONSE_BYTES = 50 * 1024 * 1024
# Worker threads of the library's own pool. Calls beyond this wait in the pool's queue (within their timeout).
MAX_WORKERS = 32

_FETCH_OPTION_KEYS = frozenset({"budget", "ssrf", "timeout", "max_response_bytes", "forward_headers_on_redirect"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# Request headers that may follow a redirect to another origin. Everything else is dropped.
_CROSS_ORIGIN_HEADERS = frozenset({"accept", "accept-language", "accept-encoding", "user-agent"})
_BODY_HEADERS = frozenset({"content-type", "content-length", "content-encoding", "content-language", "content-location"})
_HEADER_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", re.ASCII)
# U+0000-U+001F ve U+007F; boşluk hariç (boşluk kodlanarak izlenir).
_LOCATION_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_READ_CHUNK = 64 * 1024
# İstek satırında kaçışsız bırakılabilecek karakterler; geri kalanı (ASCII dışı dahil) yüzde kodlanır.
_TARGET_SAFE = "/?&=:@!$'()*+,;%~-._[]"
# ssrf=False: adres ve ad engelleri uygulanmaz, sözdizimi ve şema kuralları geçerli kalır.
_UNRESTRICTED = SsrfPolicy(unrestricted=True)

_executor: Optional[concurrent.futures.ThreadPoolExecutor] = None
_executor_lock = threading.Lock()
_active_lock = threading.Lock()
_active_requests = 0


def _get_executor() -> concurrent.futures.ThreadPoolExecutor:
    """The library's own pool: a stuck upstream can never use up the application's default executor."""
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS, thread_name_prefix="vibeshield-fetch")
        return _executor


def active_request_count() -> int:
    """Number of requests a worker thread is busy with right now."""
    with _active_lock:
        return _active_requests


class VibeShieldFetchError(Exception):
    """Raised by ``vibe_fetch`` for a timeout, a transport failure, an oversized body or a redirect it refuses to follow."""

    def __init__(self, code: str, message: str):
        super().__init__(f"[VibeShield] {message}")
        self.code = code


class ResponseHeaders(MappingABC):
    """
    Response headers with case-insensitive lookup that keeps repeated headers.

    ``headers["set-cookie"]`` joins repeated values with ``", "``; ``headers.get_all("set-cookie")``
    returns them one by one, and ``headers.raw`` is the original ``(name, value)`` list.
    """

    def __init__(self, pairs: List[Tuple[str, str]]):
        self.raw: List[Tuple[str, str]] = list(pairs)
        self._values: Dict[str, List[str]] = {}
        self._names: Dict[str, str] = {}
        for name, value in self.raw:
            self._values.setdefault(name.lower(), []).append(value)
            self._names.setdefault(name.lower(), name)

    def get_all(self, name: str) -> List[str]:
        return list(self._values.get(name.lower(), []))

    def __getitem__(self, name: str) -> str:
        return ", ".join(self._values[name.lower()])

    def __iter__(self) -> Iterator[str]:
        return iter(self._names.values())

    def __len__(self) -> int:
        return len(self._names)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and name.lower() in self._values

    def __repr__(self) -> str:
        return f"ResponseHeaders({self.raw!r})"


class _Deadline:
    """Absolute end of a call. ``remaining()`` raises once it has passed."""

    def __init__(self, seconds: float):
        self._end = time.monotonic() + seconds

    def remaining(self) -> float:
        left = self._end - time.monotonic()
        if left <= 0:
            raise socket.timeout("deadline exceeded")
        return left


class _DeadlineReader(io.RawIOBase):
    """Raw reader that gives every ``recv`` only the time that is left, so a slow drip cannot outlive the deadline."""

    def __init__(self, sock: socket.socket, deadline: _Deadline):
        super().__init__()
        self._sock = sock
        self._deadline = deadline

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        self._sock.settimeout(self._deadline.remaining())
        return self._sock.recv_into(buffer)


class _DeadlineSocket:
    """Socket wrapper handed to ``http.client``: reads and writes are bound to the call's deadline."""

    def __init__(self, sock: socket.socket, deadline: _Deadline):
        self._sock = sock
        self._deadline = deadline

    def makefile(self, mode: str = "rb", *args: Any, **kwargs: Any) -> io.BufferedReader:
        return io.BufferedReader(_DeadlineReader(self._sock, self._deadline))

    def sendall(self, data: Any, *args: Any) -> None:
        self._sock.settimeout(self._deadline.remaining())
        self._sock.sendall(data, *args)

    def close(self) -> None:
        # http.client, yanıt "Connection: close" ise gövde okunmadan önce soketi kapatır ve okumayı makefile()
        # nesnesine bırakır. Gerçek soket, istek bitince _Exchange.abort() ile kapatılır.
        pass

    def __getattr__(self, name: str) -> Any:
        return getattr(self._sock, name)


class _Exchange:
    """State of one request that the event loop and the worker thread share."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._sock: Optional[socket.socket] = None
        self._aborted = False
        # True once a TCP connection exists: from then on the call counts against the budget.
        self.connected = False

    def attach(self, sock: socket.socket) -> None:
        with self._lock:
            self._sock = sock
            self.connected = True
            aborted = self._aborted
        if aborted:
            self.abort()

    def abort(self) -> None:
        """Closes the connection from another thread; a blocked ``recv`` returns at once."""
        with self._lock:
            self._aborted = True
            sock = self._sock
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass


class _PinnedConnectionMixin:
    """Connects to a fixed, already validated address while keeping the hostname for Host and TLS."""

    _address: str
    _deadline: _Deadline
    _exchange: _Exchange

    def _open(self) -> socket.socket:
        raw = socket.create_connection((self._address, self.port), self._deadline.remaining())  # type: ignore[attr-defined]
        self._exchange.attach(raw)
        return raw


class _PinnedHTTPConnection(_PinnedConnectionMixin, http.client.HTTPConnection):
    def __init__(self, host: str, port: int, address: Optional[str], deadline: _Deadline, exchange: _Exchange):
        super().__init__(host, port, timeout=deadline.remaining())
        self._address, self._deadline, self._exchange = address or host, deadline, exchange

    def connect(self) -> None:
        self.sock = _DeadlineSocket(self._open(), self._deadline)  # type: ignore[assignment]


class _PinnedHTTPSConnection(_PinnedConnectionMixin, http.client.HTTPSConnection):
    """TLS variant: the certificate and SNI are checked against the hostname, not the address."""

    def __init__(self, host: str, port: int, address: Optional[str], deadline: _Deadline, exchange: _Exchange, context: ssl.SSLContext):
        super().__init__(host, port, timeout=deadline.remaining(), context=context)
        self._address, self._deadline, self._exchange, self._tls_context = address or host, deadline, exchange, context

    def connect(self) -> None:
        raw = self._open()
        raw.settimeout(self._deadline.remaining())
        try:
            secure = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise
        self._exchange.attach(secure)
        self.sock = _DeadlineSocket(secure, self._deadline)  # type: ignore[assignment]


class _Plan:
    """Validated options of one call."""

    def __init__(self, options: Optional[Mapping[str, Any]], timeout: Optional[float], max_response_bytes: Optional[int]):
        if options is None:
            options = {}
        if not isinstance(options, MappingABC):
            raise TypeError("[VibeShield] vibe_fetch options must be a dict")
        for key in options:
            if key not in _FETCH_OPTION_KEYS:
                raise TypeError(f"[VibeShield] Unknown vibe_fetch option: {key}")
        if timeout is None:
            timeout = options.get("timeout", DEFAULT_TIMEOUT)
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise TypeError("[VibeShield] vibe_fetch timeout must be a positive, finite number of seconds")
        self.timeout = float(timeout)
        if max_response_bytes is None:
            max_response_bytes = options.get("max_response_bytes", DEFAULT_MAX_RESPONSE_BYTES)
        if isinstance(max_response_bytes, bool) or not isinstance(max_response_bytes, int) or max_response_bytes <= 0:
            raise TypeError("[VibeShield] vibe_fetch max_response_bytes must be a positive integer")
        self.max_response_bytes = max_response_bytes
        forward = options.get("forward_headers_on_redirect", ())
        if isinstance(forward, (str, bytes)) or not isinstance(forward, (list, tuple, set, frozenset)) or not all(
            isinstance(name, str) and _HEADER_NAME.fullmatch(name) for name in forward
        ):
            raise TypeError("[VibeShield] vibe_fetch forward_headers_on_redirect must be a list of header names")
        self.forward_headers = frozenset(name.lower() for name in forward)
        ssrf = options.get("ssrf")
        # Yalnızca açıkça yazılmış False denetimi kapatır; 0, "" veya yanlış tip hata verir.
        self.policy: Optional[SsrfPolicy] = None if ssrf is False else ssrf_policy_from_mapping(ssrf)
        self.budget = options.get("budget")
        self.settings = validate_budget_options(self.budget) if self.budget is not None else None


def _prepare_headers(headers: Optional[Mapping[str, str]]) -> Dict[str, str]:
    prepared: Dict[str, str] = {}
    if headers is not None:
        if not isinstance(headers, MappingABC):
            raise TypeError("[VibeShield] vibe_fetch headers must be a dict")
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise TypeError("[VibeShield] vibe_fetch header names and values must be strings")
            prepared[name] = value
    return prepared


def _request_target(rest: str) -> str:
    target = rest.split("#", 1)[0]
    if not target.startswith("/"):
        target = "/" + target
    return urllib.parse.quote(target, safe=_TARGET_SAFE)


def _origin(analysis: UrlAnalysis) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    return analysis.scheme, analysis.hostname, analysis.port


def _redirect_target(base: str, location: str) -> str:
    """
    Joins a ``Location`` header with the current URL the way a browser-style parser does: surrounding
    spaces are dropped, inner spaces and non-ASCII characters are percent-encoded. Control characters and
    backslashes are refused instead of being silently removed or rewritten.
    """
    location = location.strip(" ")
    if _LOCATION_CONTROL.search(location):
        raise_if_blocked(location, blocked_verdict("control_characters").verdict())
    if "\\" in location:
        raise_if_blocked(location, blocked_verdict("backslash").verdict())
    joined = urllib.parse.urljoin(base, location)
    return "".join(
        char if 0x20 < ord(char) < 0x7F else "".join(f"%{byte:02X}" for byte in char.encode("utf-8", "surrogatepass"))
        for char in joined
    )


async def _checked(url: Any, policy: Optional[SsrfPolicy]) -> Tuple[UrlAnalysis, Optional[str]]:
    """Validates one hop. Returns the analysed URL and the address to connect to (None when unchecked)."""
    if policy is None:
        # SSRF denetimi kapalıyken de URL aynı ayrıştırıcıdan geçer: http(s) dışı şema asla açılmaz.
        analysis = analyze_url(url, _UNRESTRICTED)
        raise_if_blocked(url, analysis.verdict())
        return analysis, None
    analysis = analyze_url(url, policy)
    verdict = await resolve_analysis(analysis, policy)
    raise_if_blocked(url, verdict)
    addresses = verdict["addresses"]
    return analysis, (addresses[0] if addresses else None)


def _tls_context() -> ssl.SSLContext:
    """System trust store, hostname verification on."""
    return ssl.create_default_context()


class _ResponseTooLarge(Exception):
    pass


def _perform(
    analysis: UrlAnalysis,
    address: Optional[str],
    method: str,
    headers: Dict[str, str],
    data: Optional[bytes],
    deadline: _Deadline,
    exchange: _Exchange,
    max_response_bytes: int,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    """One blocking request/response on a fresh connection. Runs on the library's worker pool."""
    global _active_requests
    deadline.remaining()  # kuyrukta beklerken süresi dolan iş hiç bağlanmaz
    with _active_lock:
        _active_requests += 1
    try:
        return _exchange_once(analysis, address, method, headers, data, deadline, exchange, max_response_bytes)
    finally:
        with _active_lock:
            _active_requests -= 1


def _exchange_once(
    analysis: UrlAnalysis,
    address: Optional[str],
    method: str,
    headers: Dict[str, str],
    data: Optional[bytes],
    deadline: _Deadline,
    exchange: _Exchange,
    max_response_bytes: int,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    host = analysis.hostname or ""
    if analysis.scheme == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            host, analysis.port or 443, address, deadline, exchange, _tls_context()
        )
    else:
        connection = _PinnedHTTPConnection(host, analysis.port or 80, address, deadline, exchange)
    try:
        connection.request(method, _request_target(analysis.rest), body=data, headers={**headers, "Connection": "close"})
        response = connection.getresponse()
        declared = response.getheader("Content-Length")
        if declared is not None and declared.isascii() and declared.isdigit() and int(declared) > max_response_bytes:
            raise _ResponseTooLarge()
        chunks: List[bytes] = []
        size = 0
        while True:
            chunk = response.read(_READ_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > max_response_bytes:
                raise _ResponseTooLarge()
            chunks.append(chunk)
        return response.status, response.getheaders(), b"".join(chunks)
    finally:
        connection.close()
        exchange.abort()


def _token_usage(headers: ResponseHeaders, body: bytes) -> Optional[float]:
    """Token usage of a JSON response. Streaming, non-JSON and oversized bodies are not parsed."""
    media_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        return None
    if len(body) > MAX_USAGE_BODY_BYTES:
        return None
    try:
        return extract_token_usage(json.loads(body.decode("utf-8")))
    except (ValueError, RecursionError, OverflowError):
        return None


async def vibe_fetch(
    url: str,
    options: Optional[Mapping[str, Any]] = None,
    *,
    method: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    data: Optional[Union[bytes, bytearray]] = None,
    timeout: Optional[float] = None,
    max_response_bytes: Optional[int] = None,
) -> Tuple[int, ResponseHeaders, bytes]:
    """
    Guarded asynchronous HTTP(S) request.

    Args:
        url: ``http`` or ``https`` URL. Any other scheme is rejected before anything is opened.
        options: ``{"budget": {...}, "ssrf": False | {...}, "timeout": seconds, "max_response_bytes": n,
            "forward_headers_on_redirect": [...]}``. Unknown keys raise.
            ``ssrf`` takes ``allow_hosts``, ``allow_private_networks``, ``allow_international_hosts``
            and ``lookup``; ``False`` turns the SSRF check off explicitly.
            ``budget`` takes ``enabled``, ``name``, ``max_daily_requests``, ``daily_dollar_limit``,
            ``estimated_cost_per_token`` (camelCase names are accepted too) and ``tracker``.
            ``forward_headers_on_redirect`` lists request headers that may follow a redirect to another
            origin in addition to ``accept``, ``accept-language``, ``accept-encoding`` and ``user-agent``.
        method: HTTP method; defaults to ``GET``, or ``POST`` when ``data`` is given.
        headers: Request headers.
        data: Request body as bytes.
        timeout: Seconds allowed for the whole call, body included (default 30).
        max_response_bytes: Largest response body accepted (default 50 MiB).

    Returns:
        ``(status, headers, body)``. ``headers`` is a case-insensitive mapping that keeps repeated
        headers (``headers.get_all("set-cookie")``).

    Raises:
        VibeShieldSSRFError: When the URL or a redirect target is blocked.
        VibeShieldBudgetError: When a budget limit is reached.
        VibeShieldFetchError: On timeout, connection failure, an oversized body or too many redirects.

    Environment proxies (``HTTP_PROXY`` / ``HTTPS_PROXY``) are not used: the request goes straight to
    the address that passed the check.
    """
    plan = _Plan(options, timeout, max_response_bytes)
    if data is not None and not isinstance(data, (bytes, bytearray)):
        raise TypeError("[VibeShield] vibe_fetch data must be bytes")
    body = None if data is None else bytes(data)
    verb = method if method is not None else ("POST" if body is not None else "GET")
    if not isinstance(verb, str) or not verb.isascii() or not verb.isalpha():
        raise TypeError("[VibeShield] vibe_fetch method must be an HTTP method name")
    verb = verb.upper()
    request_headers = _prepare_headers(headers)
    if not any(name.lower() == "user-agent" for name in request_headers):
        request_headers["User-Agent"] = "vibeshield-core"

    # Statik denetim bütçeden önce: engellenen bir URL kota harcamaz ve kuyruğa girmez.
    if plan.policy is not None:
        raise_if_blocked(url, analyze_url(url, plan.policy).verdict())

    deadline = _Deadline(plan.timeout)
    settings = plan.settings
    budget_enabled = settings is not None and settings.enabled
    reservation = None
    upstream_called = False
    exchanges: List[_Exchange] = []

    async def run() -> Tuple[int, ResponseHeaders, bytes]:
        nonlocal reservation, upstream_called, verb, body, request_headers
        if budget_enabled:
            reservation = await tracker_for_options(plan.budget).acquire(plan.budget)
        analysis, address = await _checked(url, plan.policy)
        loop = asyncio.get_running_loop()
        hop = 0
        while True:
            exchange = _Exchange()
            exchanges.append(exchange)
            try:
                status, raw_headers, payload = await loop.run_in_executor(
                    _get_executor(), _perform, analysis, address, verb, request_headers, body, deadline, exchange, plan.max_response_bytes
                )
            finally:
                # Bağlantı kurulduysa istek gönderilmiştir (ya da gönderiliyordur): çağrı kotadan düşer.
                upstream_called = upstream_called or exchange.connected
            response_headers = ResponseHeaders(raw_headers)
            location = response_headers.get("location")
            if status not in _REDIRECT_STATUSES or location is None:
                return status, response_headers, payload
            if hop >= MAX_REDIRECTS:
                raise VibeShieldFetchError("too_many_redirects", f"Too many redirects (limit {MAX_REDIRECTS})")
            hop += 1
            # Her sıçrama ilk istekle aynı denetimden geçer.
            next_analysis, next_address = await _checked(_redirect_target(analysis.url or "", location), plan.policy)
            if (status == 303 and verb not in ("GET", "HEAD")) or (status in (301, 302) and verb == "POST"):
                verb = "GET"
                body = None
                request_headers = {name: value for name, value in request_headers.items() if name.lower() not in _BODY_HEADERS}
            if _origin(next_analysis) != _origin(analysis):
                # Başka origin'e yalnızca zararsız başlıklar taşınır: API anahtarı başlıklarının adı sınırsız
                # çeşitlidir (X-Api-Key, x-goog-api-key, api-key ...), bu yüzden izin listesi kullanılır.
                request_headers = {
                    name: value for name, value in request_headers.items()
                    if name.lower() in _CROSS_ORIGIN_HEADERS or name.lower() in plan.forward_headers
                    or (name.lower() == "content-type" and body is not None)
                }
            analysis, address = next_analysis, next_address

    try:
        status, response_headers, payload = await asyncio.wait_for(run(), plan.timeout)
        tokens = None
        if budget_enabled and settings.estimated_cost_per_token is not None:
            tokens = _token_usage(response_headers, payload)
        if reservation is not None:
            reservation.settle(tokens)
        return status, response_headers, payload
    except BaseException as error:
        # Süre doldu, çağrı iptal edildi ya da hata oluştu: açık bağlantı kapatılır ki iş parçacığı
        # engellenmiş bir okumada beklemesin.
        for exchange in exchanges:
            exchange.abort()
        # Üst servise ulaşmamış bir çağrı kotadan düşülmez; ulaşmış olabilecek çağrı sayılır.
        if reservation is not None:
            if upstream_called or any(exchange.connected for exchange in exchanges):
                reservation.settle()
            else:
                reservation.release()
        if isinstance(error, (asyncio.TimeoutError, socket.timeout)):
            raise VibeShieldFetchError("timeout", f"Request timed out after {plan.timeout:g} s") from None
        if isinstance(error, _ResponseTooLarge):
            raise VibeShieldFetchError(
                "response_too_large", f"Response body is larger than max_response_bytes ({plan.max_response_bytes})"
            ) from None
        if isinstance(error, ssl.SSLError):
            raise VibeShieldFetchError("tls_error", "TLS handshake or certificate verification failed") from None
        if isinstance(error, (OSError, http.client.HTTPException)):
            # Hata metni hedef adresi içerebilir; yalnızca hata türü aktarılır.
            raise VibeShieldFetchError("request_failed", f"Request failed ({type(error).__name__})") from None
        raise
