import functools
import inspect
import logging
from typing import Any, Awaitable, Callable, Dict, List, Optional, Union
from ..core.auth.authorization_protector import (
    VibeShieldAuthorizationError,
    check_permission,
    is_valid_identifier,
    parse_permission,
    validate_resource_ownership,
)

logger = logging.getLogger("VibeShield")

# Sahip çözümlenemediğinde kullanılan işaret; None gerçek bir "sahip yok" sonucudur.
_AWAITABLE_IN_SYNC = (
    "owner_id_extractor returned an awaitable inside a sync handler; "
    "use an async handler or a sync extractor."
)


def _first_not_none(*values: Any) -> Any:
    for value in values:
        if value is not None:
            return value
    return None


def _flask_modules():
    """Flask kuruluysa ve aktif bir istek bağlamı varsa (g, request) döndürür."""
    try:
        from flask import g as flask_g, request as flask_req, has_request_context
    except ImportError:
        return None, None
    try:
        if not has_request_context():
            return None, None
    except Exception:
        return None, None
    return flask_g, flask_req


def _safe_getattr(obj: Any, name: str) -> Any:
    # Starlette'te `request.user`, AuthenticationMiddleware yoksa AssertionError fırlatır.
    try:
        return getattr(obj, name, None)
    except Exception:
        return None


def _get_user_and_request(*args, **kwargs):
    # 1. Look in kwargs
    user = _first_not_none(kwargs.get("user"), kwargs.get("current_user"))
    request = kwargs.get("request")

    # 2. Look in args for a request-like object (typically with starlette/fastapi signature)
    if request is None:
        for arg in args:
            if hasattr(arg, "scope") and hasattr(arg, "receive"):
                request = arg
                break

    # 3. Resolve user from request if found
    if request is not None and user is None:
        state = _safe_getattr(request, "state")
        scope = _safe_getattr(request, "scope")
        if state is not None and _safe_getattr(state, "user") is not None:
            user = _safe_getattr(state, "user")
        elif isinstance(request, dict) and request.get("user") is not None:
            user = request["user"]
        elif isinstance(scope, dict) and scope.get("user") is not None:
            user = scope["user"]
        else:
            user = _safe_getattr(request, "user")

    # 4. Resolve from Flask g or request
    if user is None:
        flask_g, flask_req = _flask_modules()
        if flask_g is not None:
            user = _first_not_none(
                _safe_getattr(flask_g, "user"),
                _safe_getattr(flask_g, "current_user"),
                _safe_getattr(flask_req, "user"),
                (_safe_getattr(flask_req, "environ") or {}).get("user"),
            )

    return user, request


def _normalize_user(user: Any) -> Dict[str, Any]:
    if not user:
        return {}

    if isinstance(user, dict) or (hasattr(user, "get") and callable(getattr(user, "get"))):
        read = user.get
    else:
        read = lambda key, default=None: getattr(user, key, default)

    return {
        "role": read("role", None),
        "permissions": read("permissions", None) or [],
        # `or` kullanılmaz: 0 geçerli bir kimliktir.
        "id": _first_not_none(read("id", None), read("user_id", None)),
    }


def _verify_role(user: Any, role_name: Union[str, List[str]]) -> None:
    user_role = _normalize_user(user).get("role")
    allowed_roles = [role_name] if isinstance(role_name, str) else list(role_name)

    if user_role == "admin":
        return

    if not isinstance(user_role, str) or not user_role or user_role not in allowed_roles:
        logger.warning("[VibeShield] Role check failed: User role '%s' not in %s", user_role, allowed_roles)
        raise VibeShieldAuthorizationError(
            f"User role '{user_role}' is not authorized. Allowed: {allowed_roles}"
        )


def _verify_permission(user: Any, resource: str, action: str) -> None:
    user_dict = _normalize_user(user)
    if not check_permission(user_dict, resource, action):
        logger.warning("[VibeShield] Permission check failed: missing %s:%s for role %s", resource, action, user_dict.get("role"))
        raise VibeShieldAuthorizationError(
            f"User is missing required permission: {resource}:{action}"
        )


def _check_permissions_list(user: Any, permissions: Any) -> None:
    if not permissions:
        return

    perm_list = [permissions] if isinstance(permissions, (str, tuple, dict)) else list(permissions)

    for perm in perm_list:
        if isinstance(perm, str):
            resource, action = parse_permission(perm)
        elif isinstance(perm, (tuple, list)):
            if len(perm) != 2:
                raise VibeShieldAuthorizationError(f"Invalid permission tuple/list: {perm}")
            resource, action = perm[0], perm[1]
        elif isinstance(perm, dict):
            resource = perm.get("resource")
            action = perm.get("action")
            if not resource or not action:
                raise VibeShieldAuthorizationError(f"Invalid permission dictionary: {perm}")
        else:
            raise VibeShieldAuthorizationError(f"Unsupported permission type: {type(perm)}")

        _verify_permission(user, resource, action)


def _find_resource_id(kwargs: dict, request: Any, resource_id_key: str) -> Any:
    resource_id = kwargs.get(resource_id_key)
    if resource_id is None and request is not None:
        path_params = _safe_getattr(request, "path_params")
        if isinstance(path_params, dict):
            resource_id = path_params.get(resource_id_key)
    if resource_id is None:
        _, flask_req = _flask_modules()
        view_args = _safe_getattr(flask_req, "view_args") if flask_req is not None else None
        if isinstance(view_args, dict):
            resource_id = view_args.get(resource_id_key)
    return resource_id


class _OwnershipRule:
    """
    Sahiplik (IDOR) kuralı. Sahip yalnızca sunucu tarafında belirlenir:
    `owner_id_extractor(resource_id)` ya da `resource_is_owner=True` (kaynak kullanıcının kendisi).
    İstekten gelen `owner_id` gibi parametreler hiçbir zaman sahip olarak kabul edilmez.
    """

    def __init__(self, resource_id_key: str, owner_id_extractor: Optional[Callable], resource_is_owner: bool):
        self.resource_id_key = resource_id_key
        self.owner_id_extractor = owner_id_extractor
        self.resource_is_owner = resource_is_owner

    def start(self, user: Any, kwargs: dict, request: Any):
        """Kaynak kimliğini bulur ve sahibi (ya da sahibi verecek awaitable'ı) döndürür."""
        user_dict = _normalize_user(user)
        if user_dict.get("role") == "admin":
            return user_dict, None, None, True

        resource_id = _find_resource_id(kwargs, request, self.resource_id_key)
        if not is_valid_identifier(resource_id):
            raise VibeShieldAuthorizationError(
                f"Resource id '{self.resource_id_key}' not found; ownership cannot be verified"
            )

        if self.owner_id_extractor:
            try:
                owner = self.owner_id_extractor(resource_id)
            except Exception as e:
                logger.error("[VibeShield] Failed to extract owner ID: %s", str(e))
                raise VibeShieldAuthorizationError("Failed to resolve the resource owner")
        elif self.resource_is_owner:
            owner = resource_id
        else:
            raise VibeShieldAuthorizationError(
                "Ownership check is not configured: pass owner_id_extractor or resource_is_owner=True"
            )
        return user_dict, resource_id, owner, False

    @staticmethod
    def finish(user_dict: Dict[str, Any], resource_id: Any, owner: Any) -> None:
        user_id = user_dict.get("id")
        if not validate_resource_ownership(user_id, resource_id, owner, user_dict.get("role")):
            logger.warning("[VibeShield] Ownership validation failed: User %s, Resource %s", user_id, resource_id)
            raise VibeShieldAuthorizationError(
                f"User '{user_id}' does not own resource '{resource_id}'"
            )


def _raise_for_framework(error: VibeShieldAuthorizationError, request: Any):
    """
    Hatayı çatının anlayacağı biçime çevirir; aksi halde 401/403 yerine 500 dönerdi.
    FastAPI/Starlette isteği varsa HTTPException, Flask bağlamı varsa abort, yoksa hatanın kendisi.
    """
    if request is not None and hasattr(request, "scope") and hasattr(request, "receive"):
        try:
            from starlette.exceptions import HTTPException
        except ImportError:
            raise error
        raise HTTPException(status_code=error.status_code, detail=str(error)) from error

    _, flask_req = _flask_modules()
    if flask_req is not None:
        from flask import abort
        abort(error.status_code, description=str(error))

    raise error


def _guard(
    roles: Optional[Union[str, List[str]]] = None,
    permissions: Optional[Any] = None,
    ownership: Optional[_OwnershipRule] = None,
) -> Callable:
    """Tüm yetki dekoratörlerinin ortak gövdesi (sync ve async handler'lar için)."""

    def check(args: tuple, kwargs: dict):
        user, request = _get_user_and_request(*args, **kwargs)
        if not user:
            raise VibeShieldAuthorizationError("User context not found.", status_code=401)
        if roles:
            _verify_role(user, roles)
        if permissions:
            _check_permissions_list(user, permissions)
        pending = ownership.start(user, kwargs, request) if ownership is not None else None
        return request, pending

    def decorator(func: Callable) -> Callable:
        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_wrapper(*args, **kwargs):
                request = kwargs.get("request")
                try:
                    request, pending = check(args, kwargs)
                    if pending is not None and not pending[3]:
                        user_dict, resource_id, owner, _ = pending
                        if inspect.isawaitable(owner):
                            try:
                                owner = await owner
                            except Exception as e:
                                logger.error("[VibeShield] Failed to extract owner ID: %s", str(e))
                                raise VibeShieldAuthorizationError("Failed to resolve the resource owner")
                        _OwnershipRule.finish(user_dict, resource_id, owner)
                except VibeShieldAuthorizationError as error:
                    _raise_for_framework(error, request)
                return await func(*args, **kwargs)
            return async_wrapper

        @functools.wraps(func)
        def sync_wrapper(*args, **kwargs):
            request = kwargs.get("request")
            try:
                request, pending = check(args, kwargs)
                if pending is not None and not pending[3]:
                    user_dict, resource_id, owner, _ = pending
                    if inspect.isawaitable(owner):
                        if inspect.iscoroutine(owner):
                            owner.close()
                        raise VibeShieldAuthorizationError(_AWAITABLE_IN_SYNC)
                    _OwnershipRule.finish(user_dict, resource_id, owner)
            except VibeShieldAuthorizationError as error:
                _raise_for_framework(error, request)
            return func(*args, **kwargs)
        return sync_wrapper

    return decorator


def require_role(role_name: Union[str, List[str]]) -> Callable:
    """Decorator to require a user role."""
    return _guard(roles=role_name)


def require_permission(resource: str, action: str) -> Callable:
    """Decorator to require a resource action permission."""
    return _guard(permissions=[(resource, action)])


def require_ownership(
    resource_id_key: str = "resource_id",
    owner_id_extractor: Optional[Callable] = None,
    resource_is_owner: bool = False,
) -> Callable:
    """
    Decorator to enforce resource ownership validation to prevent IDOR.

    The owner is resolved on the server: `owner_id_extractor(resource_id)` (sync or async),
    or `resource_is_owner=True` when the resource is the user itself (e.g. `/users/{user_id}`).
    Without one of them every non-admin request is denied.
    """
    return _guard(ownership=_OwnershipRule(resource_id_key, owner_id_extractor, resource_is_owner))


def require_auth(
    roles: Optional[Union[str, List[str]]] = None,
    permissions: Optional[Any] = None,
    ownership: Optional[Dict[str, Any]] = None
) -> Callable:
    """Combined decorator to enforce roles, permissions, and ownership validation."""
    rule = None
    if ownership is not None:
        rule = _OwnershipRule(
            ownership.get("resource_id_key", "resource_id"),
            ownership.get("owner_id_extractor"),
            bool(ownership.get("resource_is_owner", False)),
        )
    return _guard(roles=roles, permissions=permissions, ownership=rule)
