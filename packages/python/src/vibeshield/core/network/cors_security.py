"""
VibeShield CORS Security Enforcement

`enforce_cors_policy` refuses insecure configurations (raises in production) and
`resolve_cors_headers` is the runtime piece: it decides, per request, whether the `Origin`
is allowed and which response headers to send.
"""

import logging
import threading
from collections import OrderedDict
from typing import Any, Dict, List, Mapping, Optional, Tuple

from ..errors.environment import is_production_environment
from ..errors.tracking_id import generate_tracking_id
from .cors_origin import parse_origin, serialize_origin
from .cors_validator import CorsPolicy, compile_cors_config

logger = logging.getLogger("VibeShield")


class VibeShieldCorsError(Exception):
    """Raised by `enforce_cors_policy` in production when the configuration has errors."""

    def __init__(self, tracking_id: str, errors: List[str]):
        super().__init__(f"CORS configuration rejected ({tracking_id}): {len(errors)} security error(s).")
        self.tracking_id = tracking_id
        self.errors = list(errors)


def enforce_cors_policy(config: Optional[Mapping[str, Any]] = None, production: Optional[bool] = None) -> dict:
    """
    Enforces CORS security policy.

    An invalid configuration is refused: in production this raises `VibeShieldCorsError`
    (the application must not start with it), elsewhere it returns `allowed: False`.
    Findings are logged with a tracking ID; messages never contain configuration values.

    Args:
        config: Mapping with CORS configuration options.
        production: overrides environment detection.

    Returns:
        Dictionary with keys:
            - allowed (bool): Whether the configuration passes security checks
            - tracking_id (str): Unique tracking ID for this validation event
            - validation (dict): Full validation results from validate_cors_config
    """
    if not isinstance(production, bool):
        production = is_production_environment()
    tracking_id = generate_tracking_id("VS-CORS-")
    validation, _policy = compile_cors_config(config, production)

    for error in validation["errors"]:
        logger.error("[VibeShield] [%s] CORS error: %s", tracking_id, error)
    for warning in validation["warnings"]:
        logger.warning("[VibeShield] [%s] CORS warning: %s", tracking_id, warning)

    if not validation["valid"] and production:
        raise VibeShieldCorsError(tracking_id, validation["errors"])
    return {
        "allowed": validation["valid"],
        "tracking_id": tracking_id,
        "validation": validation,
    }


# ---------------------------------------------------------------------------
# Compiled-policy cache
# ---------------------------------------------------------------------------

# Lists longer than this are invalid anyway; their elements are not snapshotted.
_MAX_SNAPSHOT_LIST = 1024
_MAX_CACHED_CONFIGS = 64
# (id(config), production) -> (config, snapshot, compiled). The entry keeps the configuration
# alive, so its `id` cannot be reused by another object while the entry exists.
_POLICY_CACHE: "OrderedDict[Tuple[int, bool], Tuple[Any, List[Any], Tuple[dict, Optional[CorsPolicy]]]]" = OrderedDict()
_POLICY_CACHE_LOCK = threading.Lock()


def _snapshot_of(config: Mapping[Any, Any]) -> List[Any]:
    """Shallow snapshot of the configuration: keys, values and the elements of its lists."""
    snapshot: List[Any] = []
    for key in config:
        value = config[key]
        snapshot.append(key)
        snapshot.append(value)
        # Uzunluk ayrıca yazılmaz (büyük tam sayılar kimlikle karşılaştırılamaz); öğeler onu zaten belirler.
        if type(value) in (list, tuple):
            if len(value) <= _MAX_SNAPSHOT_LIST:
                snapshot.extend(value)
    return snapshot


def _same_snapshot(left: List[Any], right: List[Any]) -> bool:
    return len(left) == len(right) and all(a is b for a, b in zip(left, right))


def _compiled_policy(config: Any, production: bool) -> Tuple[dict, Optional[CorsPolicy]]:
    """
    Compiles a configuration once per object. Her istekte yeniden doğrulamak yerine yapılandırma
    nesnesinin sığ bir görüntüsü karşılaştırılır; anahtarlar, değerler ya da liste öğeleri
    değiştiyse politika yeniden derlenir (eski politika asla kullanılmaz).
    """
    if not isinstance(config, Mapping):
        return compile_cors_config(config, production)
    try:
        snapshot = _snapshot_of(config)
    except Exception:
        return compile_cors_config(config, production)  # okunamayan yapılandırma: tek hata, önbellek yok
    cache_key = (id(config), production)
    with _POLICY_CACHE_LOCK:
        cached = _POLICY_CACHE.get(cache_key)
        if cached is not None and cached[0] is config and _same_snapshot(cached[1], snapshot):
            _POLICY_CACHE.move_to_end(cache_key)
            return cached[2]
    compiled = compile_cors_config(config, production)
    with _POLICY_CACHE_LOCK:
        _POLICY_CACHE[cache_key] = (config, snapshot, compiled)
        _POLICY_CACHE.move_to_end(cache_key)
        while len(_POLICY_CACHE) > _MAX_CACHED_CONFIGS:
            _POLICY_CACHE.popitem(last=False)
    return compiled


def _allowed_origin(policy: CorsPolicy, request_origin: str) -> Optional[str]:
    parsed = parse_origin(request_origin)
    if isinstance(parsed, str) or parsed.wildcard:
        return None
    # Karşılaştırma ham metinle değil, ayrıştırılıp yeniden yazılmış kanonik biçimle yapılır.
    canonical = serialize_origin(parsed)

    if canonical in policy.exact_origins:
        return canonical
    if parsed.host_kind == "name":
        for scheme, host, port in policy.wildcard_origins:
            if scheme == parsed.scheme and port == parsed.port and parsed.host.endswith("." + host):
                return canonical
    return None


def resolve_cors_headers(
    request_origin: Optional[str],
    config: Optional[Mapping[str, Any]],
    production: Optional[bool] = None,
    preflight: bool = False,
) -> Optional[Dict[str, str]]:
    """
    Returns the CORS response headers for a request.

    - Allowed origin: `Access-Control-Allow-Origin` (the canonical origin, never the raw header),
      `Vary: Origin`, plus credentials / exposed headers and, with `preflight=True`, the preflight headers.
    - Refused, malformed or missing origin while the policy lists origins: `{"Vary": "Origin"}` only,
      so a shared cache never serves this answer to another origin.
    - Invalid configuration, or a policy that allows no origin at all: `None`.

    The origin is matched on its parsed form (exact match, or a validated subdomain wildcard on the
    host); nothing is matched by substring and no caller-supplied pattern is ever evaluated.
    The configuration is compiled once per object (changed keys, values and list elements are detected).

    Args:
        request_origin: Value of the request's `Origin` header.
        config: The CORS configuration.
        production: overrides environment detection.
        preflight: `True` adds the preflight-only headers (`Allow-Methods`, `Allow-Headers`, `Max-Age`).
    """
    if not isinstance(production, bool):
        production = is_production_environment()
    _validation, policy = _compiled_policy(config, production)
    if policy is None:
        return None

    headers: Dict[str, str] = {}
    if policy.allow_any_origin:
        if not isinstance(request_origin, str):
            return None
        # Doğrulama, "her origin" ile kimlik bilgisinin birlikte kullanılmasını zaten reddeder.
        headers["Access-Control-Allow-Origin"] = "*"
    else:
        origin = _allowed_origin(policy, request_origin) if isinstance(request_origin, str) else None
        if origin is None:
            origin_dependent = len(policy.exact_origins) > 0 or len(policy.wildcard_origins) > 0
            return {"Vary": "Origin"} if origin_dependent else None
        headers["Access-Control-Allow-Origin"] = origin
        headers["Vary"] = "Origin"
        if policy.allow_credentials:
            headers["Access-Control-Allow-Credentials"] = "true"
    if policy.exposed_headers:
        headers["Access-Control-Expose-Headers"] = ", ".join(policy.exposed_headers)

    if preflight is True:
        if policy.allowed_methods:
            headers["Access-Control-Allow-Methods"] = ", ".join(policy.allowed_methods)
        if policy.allowed_headers:
            headers["Access-Control-Allow-Headers"] = ", ".join(policy.allowed_headers)
        if policy.max_age is not None:
            headers["Access-Control-Max-Age"] = str(policy.max_age)
    return headers
