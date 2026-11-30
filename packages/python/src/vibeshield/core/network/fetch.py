"""
Guarded outbound HTTP client (``vibe_fetch``), built on the standard library only.

- SSRF: the URL is validated and its hostname resolved before the request; the connection is then
  opened to the address that was checked (the hostname is still used for ``Host`` and TLS), so a DNS
  answer that changes after the check cannot redirect the request.
- Redirects are never followed automatically: each hop is validated like the first URL, at most
  ``MAX_REDIRECTS`` are followed, and credentials are dropped when the origin changes.
- A timeout always applies; a daily request / cost budget is enforced when configured.
"""

import asyncio
import http.client
import json
import math
import socket
import ssl
import time
import urllib.parse
from collections.abc import Mapping as MappingABC
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple, Union

from ..ai.budget import extract_token_usage, tracker_for_options, validate_budget_options
from .ssrf_protector import SsrfPolicy, UrlAnalysis, analyze_url, ssrf_policy_from_mapping
from .ssrf_security import raise_if_blocked, resolve_analysis

# Redirect hops vibe_fetch follows before giving up.
MAX_REDIRECTS = 5
# Default timeout in seconds for the whole call (DNS, redirects and reading the body).
DEFAULT_TIMEOUT = 30.0
# Largest JSON body that is parsed to look for token usage.
MAX_USAGE_BODY_BYTES = 1024 * 1024

_FETCH_OPTION_KEYS = frozenset({"budget", "ssrf", "timeout"})
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CREDENTIAL_HEADERS = frozenset({"authorization", "cookie", "proxy-authorization"})
_BODY_HEADERS = frozenset({"content-type", "content-length", "content-encoding", "content-language", "content-location"})
_READ_CHUNK = 64 * 1024
# İstek satırında kaçışsız bırakılabilecek karakterler; geri kalanı (ASCII dışı dahil) yüzde kodlanır.
_TARGET_SAFE = "/?&=:@!$'()*+,;%~-._[]"
# ssrf=False: adres ve ad engelleri uygulanmaz, sözdizimi ve şema kuralları geçerli kalır.
_UNRESTRICTED = SsrfPolicy(unrestricted=True)


class VibeShieldFetchError(Exception):
    """Raised by ``vibe_fetch`` for a timeout, a transport failure or a redirect it refuses to follow."""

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


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Connects to a fixed, already validated address while keeping the hostname for the Host header."""

    def __init__(self, host: str, port: int, timeout: float, address: Optional[str]):
        super().__init__(host, port, timeout=timeout)
        self._address = address or host

    def connect(self) -> None:
        self.sock = socket.create_connection((self._address, self.port), self.timeout)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Same as above for TLS: the certificate and SNI are checked against the hostname, not the address."""

    def __init__(self, host: str, port: int, timeout: float, address: Optional[str], context: ssl.SSLContext):
        super().__init__(host, port, timeout=timeout, context=context)
        self._address = address or host
        self._tls_context = context

    def connect(self) -> None:
        raw = socket.create_connection((self._address, self.port), self.timeout)
        try:
            self.sock = self._tls_context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _parse_options(options: Optional[Mapping[str, Any]], timeout: Optional[float]) -> Tuple[Optional[SsrfPolicy], Optional[Mapping[str, Any]], float]:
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
    ssrf = options.get("ssrf")
    # Yalnızca açıkça yazılmış False denetimi kapatır; 0, "" veya yanlış tip hata verir.
    policy = None if ssrf is False else ssrf_policy_from_mapping(ssrf)
    budget = options.get("budget")
    if budget is not None:
        validate_budget_options(budget)
    return policy, budget, float(timeout)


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


def _without(headers: Dict[str, str], names: frozenset) -> Dict[str, str]:
    return {name: value for name, value in headers.items() if name.lower() not in names}


def _request_target(rest: str) -> str:
    target = rest.split("#", 1)[0]
    if not target.startswith("/"):
        target = "/" + target
    return urllib.parse.quote(target, safe=_TARGET_SAFE)


def _origin(analysis: UrlAnalysis) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    return analysis.scheme, analysis.hostname, analysis.port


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


def _exchange(
    analysis: UrlAnalysis,
    address: Optional[str],
    method: str,
    headers: Dict[str, str],
    data: Optional[bytes],
    deadline: float,
) -> Tuple[int, List[Tuple[str, str]], bytes]:
    """One blocking request/response on a fresh connection. Runs in a worker thread."""

    def remaining() -> float:
        left = deadline - time.monotonic()
        if left <= 0:
            raise socket.timeout("deadline exceeded")
        return left

    host = analysis.hostname or ""
    if analysis.scheme == "https":
        connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
            host, analysis.port or 443, remaining(), address, _tls_context()
        )
    else:
        connection = _PinnedHTTPConnection(host, analysis.port or 80, remaining(), address)
    try:
        connection.request(method, _request_target(analysis.rest), body=data, headers=headers)
        response = connection.getresponse()
        chunks: List[bytes] = []
        while True:
            # Toplam süre sınırı: her okuma öncesi kalan süre soket zaman aşımı olarak verilir.
            if connection.sock is not None:
                connection.sock.settimeout(remaining())
            chunk = response.read(_READ_CHUNK)
            if not chunk:
                break
            chunks.append(chunk)
        return response.status, response.getheaders(), b"".join(chunks)
    finally:
        connection.close()


def _token_usage(headers: ResponseHeaders, body: bytes) -> Optional[float]:
    """Token usage of a JSON response. Streaming, non-JSON and oversized bodies are not parsed."""
    media_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        return None
    if len(body) > MAX_USAGE_BODY_BYTES:
        return None
    try:
        return extract_token_usage(json.loads(body.decode("utf-8")))
    except (ValueError, RecursionError):
        return None


async def vibe_fetch(
    url: str,
    options: Optional[Mapping[str, Any]] = None,
    *,
    method: Optional[str] = None,
    headers: Optional[Mapping[str, str]] = None,
    data: Optional[Union[bytes, bytearray]] = None,
    timeout: Optional[float] = None,
) -> Tuple[int, ResponseHeaders, bytes]:
    """
    Guarded asynchronous HTTP(S) request.

    Args:
        url: ``http`` or ``https`` URL. Any other scheme is rejected before anything is opened.
        options: ``{"budget": {...}, "ssrf": False | {...}, "timeout": seconds}``. Unknown keys raise.
            ``ssrf`` takes ``allow_hosts``, ``allow_private_networks``, ``allow_international_hosts``
            and ``lookup``; ``False`` turns the SSRF check off explicitly.
            ``budget`` takes ``enabled``, ``max_daily_requests``, ``daily_dollar_limit``,
            ``estimated_cost_per_token`` (camelCase names are accepted too) and ``tracker``.
        method: HTTP method; defaults to ``GET``, or ``POST`` when ``data`` is given.
        headers: Request headers.
        data: Request body as bytes.
        timeout: Seconds allowed for the whole call (default 30).

    Returns:
        ``(status, headers, body)``. ``headers`` is a case-insensitive mapping that keeps repeated
        headers (``headers.get_all("set-cookie")``).

    Raises:
        VibeShieldSSRFError: When the URL or a redirect target is blocked.
        VibeShieldBudgetError: When a budget limit is reached.
        VibeShieldFetchError: On timeout, connection failure or too many redirects.

    Environment proxies (``HTTP_PROXY`` / ``HTTPS_PROXY``) are not used: the request goes straight to
    the address that passed the check.
    """
    policy, budget, timeout_seconds = _parse_options(options, timeout)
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
    request_headers["Connection"] = "close"

    # Statik denetim bütçeden önce: engellenen bir URL kota harcamaz ve kuyruğa girmez.
    if policy is not None:
        raise_if_blocked(url, analyze_url(url, policy).verdict())

    deadline = time.monotonic() + timeout_seconds
    settings = validate_budget_options(budget) if budget is not None else None
    reservation = None
    upstream_called = False

    async def run() -> Tuple[int, ResponseHeaders, bytes]:
        nonlocal reservation, upstream_called, verb, body, request_headers
        if budget is not None:
            reservation = await tracker_for_options(budget).acquire(budget)
        analysis, address = await _checked(url, policy)
        hop = 0
        while True:
            upstream_called = True
            status, raw_headers, payload = await asyncio.to_thread(
                _exchange, analysis, address, verb, request_headers, body, deadline
            )
            response_headers = ResponseHeaders(raw_headers)
            location = response_headers.get("location")
            if status not in _REDIRECT_STATUSES or location is None:
                return status, response_headers, payload
            if hop >= MAX_REDIRECTS:
                raise VibeShieldFetchError("too_many_redirects", f"Too many redirects (limit {MAX_REDIRECTS})")
            hop += 1
            target = urllib.parse.urljoin(analysis.url or "", location)
            # Her sıçrama ilk istekle aynı denetimden geçer.
            next_analysis, next_address = await _checked(target, policy)
            if (status == 303 and verb not in ("GET", "HEAD")) or (status in (301, 302) and verb == "POST"):
                verb = "GET"
                body = None
                request_headers = _without(request_headers, _BODY_HEADERS)
            if _origin(next_analysis) != _origin(analysis):
                # Kimlik bilgisi başka bir origin'e taşınmaz.
                request_headers = _without(request_headers, _CREDENTIAL_HEADERS)
            analysis, address = next_analysis, next_address

    try:
        status, response_headers, payload = await asyncio.wait_for(run(), timeout_seconds)
        tokens = None
        if settings is not None and settings.enabled and settings.estimated_cost_per_token is not None:
            tokens = _token_usage(response_headers, payload)
        if reservation is not None:
            reservation.settle(tokens)
        return status, response_headers, payload
    except BaseException as error:
        # Üst servise ulaşmamış bir çağrı kotadan düşülmez; ulaşmış olabilecek çağrı sayılır.
        if reservation is not None:
            if upstream_called:
                reservation.settle()
            else:
                reservation.release()
        if isinstance(error, (asyncio.TimeoutError, socket.timeout)):
            raise VibeShieldFetchError("timeout", f"Request timed out after {timeout_seconds:g} s") from None
        if isinstance(error, ssl.SSLError):
            raise VibeShieldFetchError("tls_error", "TLS handshake or certificate verification failed") from None
        if isinstance(error, (OSError, http.client.HTTPException)):
            # Hata metni hedef adresi içerebilir; yalnızca hata türü aktarılır.
            raise VibeShieldFetchError("request_failed", f"Request failed ({type(error).__name__})") from None
        raise
