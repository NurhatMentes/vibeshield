import copy
import math
import re
from typing import Any, Dict, List, Optional, Tuple, Union

class VibeShieldAuthorizationError(ValueError):
    """Exception raised when an authorization verification check fails."""
    def __init__(self, message: str, status_code: int = 403):
        super().__init__(f"[VibeShield] Authorization Protection: {message}")
        self.message = message
        # HTTP durum kodu: 401 = kimlik yok, 403 = yetki yok.
        self.status_code = status_code


def is_valid_identifier(value: Any) -> bool:
    """Kimlik olarak yalnızca boş olmayan metin ve sonlu sayı kabul edilir (bool hariç)."""
    if isinstance(value, bool):
        return False
    if isinstance(value, str):
        return len(value) > 0
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return False


def parse_permission(permission: Any) -> Tuple[str, str]:
    """
    `resource:action` biçimindeki izni ayrıştırır. Biçim tam olarak iki dolu parça değilse
    hata fırlatır; aksi halde `files:read:all` sessizce `files:read`e düşerdi.
    """
    parts = permission.split(":") if isinstance(permission, str) else []
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise VibeShieldAuthorizationError(
            f"Invalid permission format: {permission!r}. Expected 'resource:action'."
        )
    return parts[0], parts[1]

DEFAULT_PERMISSION_MATRIX = {
    "admin": {
        "users": ["read", "write", "delete", "admin"],
        "posts": ["read", "write", "delete", "admin"],
        "settings": ["read", "write", "admin"]
    },
    "user": {
        "users": ["read"],
        "posts": ["read", "write"],
        "settings": ["read"]
    },
    "guest": {
        "posts": ["read"]
    }
}

PERMISSION_MATRIX = DEFAULT_PERMISSION_MATRIX

def create_permission_matrix(custom_matrix: Dict[str, Any]) -> Dict[str, Any]:
    # Derin kopya: dönen matrisi değiştirmek varsayılan matrisi etkilememeli.
    merged = copy.deepcopy(DEFAULT_PERMISSION_MATRIX)

    for role, resources in (custom_matrix or {}).items():
        if not isinstance(resources, dict):
            continue
        target = merged.setdefault(role, {})
        for resource, actions in resources.items():
            if isinstance(actions, (list, tuple, set, frozenset)):
                target[resource] = list(actions)

    return merged

def check_permission(
    user_or_role: Union[Dict[str, Any], str],
    resource: str,
    action: str,
    matrix: Dict[str, Any] = DEFAULT_PERMISSION_MATRIX
) -> bool:
    if isinstance(user_or_role, dict):
        role = user_or_role.get("role")
        user_permissions = user_or_role.get("permissions", [])
    else:
        role = user_or_role
        user_permissions = []

    # Metin halindeki izinler (ör. OAuth `scope`) yok sayılır; metinde `in` alt dizi eşleştirir
    # ve `reposts:delete-own` değeri `posts:delete` iznini verirdi.
    if not isinstance(user_permissions, (list, tuple, set, frozenset)):
        user_permissions = []

    if not isinstance(role, str) or not role:
        return False

    if role == "admin":
        return True

    if user_permissions:
        direct_perm = f"{resource}:{action}"
        direct_wildcard = f"{resource}:*"
        if direct_perm in user_permissions or direct_wildcard in user_permissions or "*:*" in user_permissions:
            return True

    role_matrix = matrix.get(role) if isinstance(matrix, dict) else None
    if isinstance(role_matrix, dict) and isinstance(resource, str) and resource in role_matrix:
        allowed_actions = role_matrix[resource]
        if isinstance(allowed_actions, (list, tuple, set, frozenset)) and (
            action in allowed_actions or "admin" in allowed_actions
        ):
            return True

    return False

def validate_resource_ownership(
    user_id: Any,
    resource_id: Any,
    resource_owner_id: Any,
    user_role: Optional[str] = None
) -> bool:
    """
    Kullanıcının kaynağın sahibi olup olmadığını döndürür. `resource_owner_id` her zaman
    sunucu tarafından (veritabanı, oturum) belirlenmelidir. Kimliklerden biri eksik ya da
    geçersizse sonuç False olur (fail-closed).
    """
    if user_role == "admin":
        return True
    if not is_valid_identifier(user_id) or not is_valid_identifier(resource_owner_id):
        return False
    return str(user_id) == str(resource_owner_id)

def detect_missing_auth_middleware(code: str) -> Dict[str, Any]:
    findings = []
    if not code:
        return {"safe": True, "findings": findings}

    lines = code.split("\n")

    for i, line in enumerate(lines):
        line_num = i + 1

        # Rule 1: Admin route missing auth check
        is_admin_route = bool(re.search(r"\.(get|post|put|delete|use|route)\s*\(\s*['\"]/admin", line, re.IGNORECASE)) or \
                         bool(re.search(r"@app\.(route|get|post|put|delete)\s*\(\s*['\"]/admin", line, re.IGNORECASE))
        if is_admin_route:
            has_auth = bool(re.search(r"requireAuth|requireRole|require_auth|require_role|Depends", line, re.IGNORECASE)) or \
                       (i > 0 and bool(re.search(r"requireAuth|requireRole|require_auth|require_role", lines[i - 1], re.IGNORECASE)))
            if not has_auth:
                findings.append({
                    "line": line_num,
                    "pattern": "Missing Auth in Admin Route",
                    "severity": "critical",
                    "suggestion": "Ensure an authorization middleware or role guard (e.g. require_role(['admin'])) is applied to admin endpoints.",
                    "original_code": line.strip()
                })

        # Rule 2: User/IDOR sensitive endpoints missing ownership check
        is_sensitive_user_route = bool(re.search(r"/api/users/(:\w+|<\w+>|\{\w+\})", line, re.IGNORECASE)) or \
                                  bool(re.search(r"/posts/(:\w+|<\w+>|\{\w+\})", line, re.IGNORECASE))
        if is_sensitive_user_route:
            has_ownership = bool(re.search(r"requireOwnership|require_ownership", line, re.IGNORECASE)) or \
                            (i > 0 and bool(re.search(r"requireOwnership|require_ownership", lines[i - 1], re.IGNORECASE)))
            if not has_ownership:
                findings.append({
                    "line": line_num,
                    "pattern": "Missing Ownership Check",
                    "severity": "warning",
                    "suggestion": "Ensure resource ownership validation (e.g. require_ownership) is applied to prevent IDOR vulnerabilities.",
                    "original_code": line.strip()
                })

        # Rule 3: Flask/FastAPI route handler missing auth checks
        is_route_handler = bool(re.search(r"@app\.(route|get|post|put|delete)", line, re.IGNORECASE))
        if is_route_handler:
            file_has_auth = bool(re.search(r"requireAuth|requireRole|requirePermission|requireOwnership|require_auth|require_role|require_permission|require_ownership|check_permission|validate_resource_ownership", code))
            if not file_has_auth:
                findings.append({
                    "line": line_num,
                    "pattern": "Route Handler Missing Auth",
                    "severity": "high",
                    "suggestion": "Route handlers should enforce authentication/authorization checks.",
                    "original_code": line.strip()
                })

    findings.sort(key=lambda x: x["line"])
    return {
        "safe": len(findings) == 0,
        "findings": findings
    }
