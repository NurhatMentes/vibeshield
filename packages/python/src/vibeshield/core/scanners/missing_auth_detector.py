"""Heuristic detector for route handlers without a visible authentication check."""
from typing import Any, Dict, Optional

from .route_scanner import scan_routes
from .scan_context import run_scan


def detect_missing_auth_middleware(code: str, *, language: Optional[str] = None, max_length: Optional[int] = None) -> Dict[str, Any]:
    """
    Looks for route handlers that show no authentication check: admin routes, POST/PUT/PATCH/DELETE
    handlers and routes that read a user-scoped object by id. Understands Flask / FastAPI decorators,
    Flask ``add_url_rule`` and Django ``urlpatterns`` (Python), and Express-style routers, NestJS
    controllers, Hapi / Fastify route objects, Next.js handler exports and ``module.exports`` request
    handlers (``language="javascript"`` or ``"typescript"``).

    Experimental heuristic, not a replacement for a SAST tool or code review. "No check" means no
    identifier that looks like a guard (``login_required``, ``current_user``, ``require_auth``,
    ``request.user``, ...) in the route's own code or in a router-level guard of the same file. A guard
    in another file is invisible to it, and a visible guard is not verified: a route that authenticates
    the caller but never compares it with the owner of the object (IDOR) is not reported.

    See ``detect_rce_patterns`` for the arguments and the result.

    Raises:
        TypeError: ``code`` is not a string or an option is invalid.
    """
    return run_scan(code, language, max_length, scan_routes)
