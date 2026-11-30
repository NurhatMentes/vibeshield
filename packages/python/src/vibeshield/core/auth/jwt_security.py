"""
VibeShield JWT Security Guard (Python)

Validates a JWT secret before any token operation and enforces the result.

- Production (the default when no environment variable says otherwise, see
  ``is_production_environment``): an insecure secret RAISES ``VibeShieldJwtSecurityError``,
  so the application cannot start with it. Pass ``throw_on_insecure=False`` to get
  ``{"allowed": False, ...}`` back instead.
- Development / test: an insecure secret is logged once and ``{"allowed": False, ...}``
  is returned. Pass ``throw_on_insecure=True`` to raise here too.

The secret, or any part of it, is never logged and never part of an error.

Zero external dependencies.
"""

import logging
import random
import string
from typing import Any, List, Optional

from ..errors.environment import is_production_environment
from .jwt_validator import validate_jwt_secret

logger = logging.getLogger("VibeShield")

_SECRET_HINT = "Set a strong secret via environment variable, e.g. export JWT_SECRET=$(openssl rand -base64 48)"

_notices = {"failure": False, "warning": False}


class VibeShieldJwtSecurityError(ValueError):
    """Raised by ``enforce_jwt_security`` when the secret is insecure. Carries no secret material."""

    def __init__(self, tracking_id: str, errors: List[str]):
        super().__init__(f"[VibeShield] [{tracking_id}] Insecure JWT secret: {' '.join(errors)}")
        self.tracking_id = tracking_id
        self.errors = list(errors)


def reset_jwt_security_notices() -> None:
    """Test helper: makes the once-per-process development notices fire again. Not part of the public API."""
    _notices["failure"] = False
    _notices["warning"] = False


def _generate_jwt_tracking_id() -> str:
    """Tracking ID of format VS-JWT-XXXX. It correlates log lines; it is not a secret."""
    chars = string.ascii_uppercase + string.digits
    return "VS-JWT-" + "".join(random.choices(chars, k=4))


def enforce_jwt_security(secret: Any, throw_on_insecure: Optional[bool] = None) -> dict:
    """
    Validates a JWT secret and enforces the security policy described in the module docstring.

    Args:
        secret: The JWT secret (``str`` or bytes).
        throw_on_insecure: Raise on an insecure secret. Default: ``True`` in production, ``False`` otherwise.

    Returns:
        dict with keys: "allowed" (bool), "tracking_id" (str), "validation" (dict)

    Raises:
        VibeShieldJwtSecurityError: for an insecure secret when ``throw_on_insecure`` is in effect.
    """
    if throw_on_insecure is not None and not isinstance(throw_on_insecure, bool):
        raise TypeError("[VibeShield] enforce_jwt_security: throw_on_insecure must be a bool")

    tracking_id = _generate_jwt_tracking_id()
    validation = validate_jwt_secret(secret)
    production = is_production_environment()

    if not validation["valid"]:
        if production:
            logger.error(
                "[%s] JWT security check FAILED. %d error(s) detected. "
                "The application must not run with an insecure JWT secret.",
                tracking_id,
                len(validation["errors"]),
            )
        elif not _notices["failure"]:
            _notices["failure"] = True
            logger.error("[%s] JWT security check FAILED:", tracking_id)
            for err in validation["errors"]:
                logger.error("  - %s", err)
            logger.error("  Fix: %s", _SECRET_HINT)

        if production if throw_on_insecure is None else throw_on_insecure:
            raise VibeShieldJwtSecurityError(tracking_id, validation["errors"])
        return {"allowed": False, "tracking_id": tracking_id, "validation": validation}

    if validation["warnings"] and not production and not _notices["warning"]:
        _notices["warning"] = True
        logger.warning("[%s] JWT secret warnings:", tracking_id)
        for warn in validation["warnings"]:
            logger.warning("  - %s", warn)

    return {"allowed": True, "tracking_id": tracking_id, "validation": validation}
