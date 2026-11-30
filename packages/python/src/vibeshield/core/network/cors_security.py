"""
VibeShield CORS Security Enforcement

`enforce_cors_policy` refuses insecure configurations (raises in production) and
`resolve_cors_headers` is the runtime piece: it decides, per request, whether the `Origin`
is allowed and which response headers to send.
"""

import logging
from typing import Any, Dict, List, Mapping, Optional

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
    return canonical if any(matches(canonical) for matches in policy.origin_patterns) else None


def resolve_cors_headers(
    request_origin: Optional[str],
    config: Optional[Mapping[str, Any]],
    production: Optional[bool] = None,
    preflight: bool = False,
) -> Optional[Dict[str, str]]:
    """
    Returns the CORS response headers for a request, or `None` when the origin is not allowed
    (also for a missing/malformed `Origin` and for a configuration that fails validation).

    The allowed origin is matched on its parsed form (exact match, validated subdomain wildcard
    on the host, or an inspected pattern); an origin that is not allowed is never reflected.
    `Vary: Origin` is included whenever the answer depends on the request origin.

    Args:
        request_origin: Value of the request's `Origin` header.
        config: The CORS configuration.
        production: overrides environment detection.
        preflight: `True` adds the preflight-only headers (`Allow-Methods`, `Allow-Headers`, `Max-Age`).
    """
    _validation, policy = compile_cors_config(config, production)
    if policy is None or not isinstance(request_origin, str):
        return None

    headers: Dict[str, str] = {}
    if policy.allow_any_origin:
        # Doğrulama, "her origin" ile kimlik bilgisinin birlikte kullanılmasını zaten reddeder.
        headers["Access-Control-Allow-Origin"] = "*"
    else:
        allowed_origin = _allowed_origin(policy, request_origin)
        if allowed_origin is None:
            return None
        headers["Access-Control-Allow-Origin"] = allowed_origin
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
