import pytest
from unittest.mock import MagicMock, patch
from typing import Any, Dict

from vibeshield.core.auth.authorization_protector import (
    VibeShieldAuthorizationError,
    check_permission,
    validate_resource_ownership,
    detect_missing_auth_middleware,
)
from vibeshield.adapters.authorization import (
    require_role,
    require_permission,
    require_ownership,
    require_auth,
)

# Helper Mocks for FastAPI/Starlette-like request
class MockRequest:
    def __init__(self, user=None, path_params=None):
        self.scope = {"receive": True}
        self.state = MockState(user)
        self.path_params = path_params or {}

class MockState:
    def __init__(self, user):
        self.user = user

# --- Exception Tests ---

def test_authorization_error_message():
    err = VibeShieldAuthorizationError("Access Denied")
    assert err.message == "Access Denied"
    assert str(err) == "[VibeShield] Authorization Protection: Access Denied"
    assert isinstance(err, ValueError)


# --- Permission Matrix Checks ---

def test_check_permission_admin():
    # Admin should always be allowed
    user = {"role": "admin"}
    assert check_permission(user, "any_resource", "any_action") is True


def test_check_permission_matrix_user_allowed():
    user = {"role": "user"}
    assert check_permission(user, "posts", "read") is True
    assert check_permission(user, "posts", "write") is True


def test_check_permission_matrix_user_denied():
    user = {"role": "user"}
    assert check_permission(user, "posts", "delete") is False
    assert check_permission(user, "settings", "admin") is False


def test_check_permission_matrix_guest_allowed():
    user = {"role": "guest"}
    assert check_permission(user, "posts", "read") is True


def test_check_permission_matrix_guest_denied():
    user = {"role": "guest"}
    assert check_permission(user, "users", "read") is False
    assert check_permission(user, "settings", "read") is False


def test_check_permission_direct_permission_exact():
    user = {"role": "guest", "permissions": ["users:read"]}
    assert check_permission(user, "users", "read") is True


def test_check_permission_direct_permission_wildcard():
    user = {"role": "guest", "permissions": ["users:*"]}
    assert check_permission(user, "users", "read") is True
    assert check_permission(user, "users", "delete") is True
    assert check_permission(user, "posts", "read") is True  # Allowed by role guest


def test_check_permission_direct_permission_global_wildcard():
    user = {"role": "guest", "permissions": ["*:*"]}
    assert check_permission(user, "settings", "write") is True


def test_check_permission_direct_permission_not_matched():
    user = {"role": "guest", "permissions": ["users:write"]}
    assert check_permission(user, "users", "read") is False


def test_check_permission_invalid_role():
    user = {"role": "hacker"}
    assert check_permission(user, "users", "read") is False


def test_check_permission_no_role():
    user = {}
    assert check_permission(user, "posts", "read") is False


# --- Resource Ownership Validation Tests ---

def test_ownership_admin():
    assert validate_resource_ownership(user_id=1, resource_id=10, resource_owner_id=2, user_role="admin") is True


def test_ownership_match_int():
    assert validate_resource_ownership(user_id=42, resource_id=100, resource_owner_id=42) is True


def test_ownership_match_str():
    assert validate_resource_ownership(user_id="42", resource_id="100", resource_owner_id="42") is True


def test_ownership_match_mixed():
    assert validate_resource_ownership(user_id=42, resource_id=100, resource_owner_id="42") is True
    assert validate_resource_ownership(user_id="42", resource_id=100, resource_owner_id=42) is True


def test_ownership_mismatch():
    assert validate_resource_ownership(user_id=42, resource_id=100, resource_owner_id=43) is False


def test_ownership_missing_user_role():
    assert validate_resource_ownership(user_id=42, resource_id=100, resource_owner_id=42, user_role=None) is True


# --- Static Scanner Tests ---

def _rules(code, language=None):
    return [(f["rule"], f["line"]) for f in detect_missing_auth_middleware(code, language=language)["findings"]]


def test_scanner_empty_code():
    res = detect_missing_auth_middleware("")
    assert res["safe"] is True
    assert len(res["findings"]) == 0


def test_scanner_admin_route_missing_auth():
    code = """
    @app.route('/admin/dashboard')
    def admin_dashboard():
        return "Welcome"
    """
    res = detect_missing_auth_middleware(code)
    assert res["safe"] is False
    assert [(f["rule"], f["line"], f["severity"]) for f in res["findings"]] == [("auth-admin-route", 2, "critical")]
    assert res["findings"][0]["pattern"] == "Admin route without a visible authentication or role check"


def test_scanner_admin_route_with_auth():
    code_decorator = """
    @require_role('admin')
    @app.route('/admin/dashboard')
    def admin_dashboard():
        return "Welcome"
    """
    assert detect_missing_auth_middleware(code_decorator)["safe"] is True


def test_scanner_sensitive_user_route_missing_ownership():
    code = """
    @app.get("/api/users/{user_id}")
    def get_user(user_id: int):
        return {}
    """
    res = detect_missing_auth_middleware(code)
    assert [(f["rule"], f["severity"]) for f in res["findings"]] == [("auth-object-route", "warning")]


def test_scanner_sensitive_user_route_with_ownership():
    code = """
    @require_ownership('user_id')
    @app.get("/api/users/{user_id}")
    def get_user(user_id: int):
        return {}
    """
    assert detect_missing_auth_middleware(code)["safe"] is True


def test_scanner_route_handler_missing_auth():
    code = """
    @app.get("/posts")
    def get_posts():
        return []
    """
    res = detect_missing_auth_middleware(code)
    assert res["safe"] is False
    assert any(f["rule"] == "auth-unguarded-route" for f in res["findings"])


def test_scanner_route_handler_with_auth():
    code = """
    @app.get("/posts")
    @require_auth(roles=['user'])
    def get_posts():
        return []
    """
    res = detect_missing_auth_middleware(code)
    rule_3_findings = [f for f in res["findings"] if f["rule"] == "auth-unguarded-route"]
    assert len(rule_3_findings) == 0
    assert res["safe"] is True


def test_scanner_state_changing_route_is_reported_per_route():
    """A state-changing handler is judged by its own code, not by the rest of the file (audit AZ-11)."""
    code = """
    @app.post("/posts")
    def create_post():
        return []

    @app.post("/comments")
    @require_auth(roles=['user'])
    def create_comment():
        return []

    @app.get("/posts")
    def get_posts():
        return []
    """
    assert _rules(code) == [("auth-state-changing-route", 2)]


def test_scanner_guard_word_in_comment_or_depends_is_not_a_guard():
    """Audit AZ-11: a comment, or `Depends(...)` on something that is not a guard, used to hide the finding."""
    assert _rules("# TODO: login_required\n@app.route('/admin')\ndef admin():\n    pass") == [("auth-admin-route", 2)]
    code = "@app.delete('/orders/{order_id}')\ndef remove(order_id: int, db = Depends(get_db)):\n    pass"
    assert _rules(code) == [("auth-state-changing-route", 1)]


def test_scanner_javascript_source():
    code = "app.patch('/admin/users/:id', (req, res) => res.send('x'));\napp.get('/posts/:slug', showPublicPost);"
    assert _rules(code, "javascript") == [("auth-admin-route", 1)]


# --- Decorator Tests ---

def test_decorator_require_role_success():
    @require_role("user")
    def my_view(user: Dict[str, Any]):
        return "success"

    assert my_view(user={"role": "user"}) == "success"


def test_decorator_require_role_admin_bypass():
    @require_role("user")
    def my_view(user: Dict[str, Any]):
        return "success"

    assert my_view(user={"role": "admin"}) == "success"


def test_decorator_require_role_fail():
    @require_role("admin")
    def my_view(user: Dict[str, Any]):
        return "success"

    with pytest.raises(VibeShieldAuthorizationError) as exc_info:
        my_view(user={"role": "user"})
    assert "not authorized" in str(exc_info.value)


@pytest.mark.asyncio
async def test_decorator_require_role_async():
    @require_role("user")
    async def my_async_view(user: Dict[str, Any]):
        return "success"

    res = await my_async_view(user={"role": "user"})
    assert res == "success"

    with pytest.raises(VibeShieldAuthorizationError):
        await my_async_view(user={"role": "guest"})


def test_decorator_require_permission_success():
    @require_permission("posts", "write")
    def edit_post(user: Dict[str, Any]):
        return "edited"

    assert edit_post(user={"role": "user"}) == "edited"


def test_decorator_require_permission_fail():
    @require_permission("users", "delete")
    def delete_user(user: Dict[str, Any]):
        return "deleted"

    with pytest.raises(VibeShieldAuthorizationError):
        delete_user(user={"role": "user"})


@pytest.mark.asyncio
async def test_decorator_require_permission_async():
    @require_permission("settings", "write")
    async def save_settings(user: Dict[str, Any]):
        return "saved"

    assert await save_settings(user={"role": "admin"}) == "saved"

    with pytest.raises(VibeShieldAuthorizationError):
        await save_settings(user={"role": "user"})


def test_decorator_require_ownership_ignores_client_owner_id():
    # Sahip istekten gelen bir parametreden okunmaz: yapılandırma yoksa reddedilir.
    @require_ownership("post_id")
    def get_post(post_id: int, user: Dict[str, Any], owner_id: int = None, resource_owner_id: int = None):
        return "post-content"

    with pytest.raises(VibeShieldAuthorizationError):
        get_post(post_id=123, user={"id": 42}, owner_id=42)
    with pytest.raises(VibeShieldAuthorizationError):
        get_post(post_id=123, user={"id": 42}, resource_owner_id=42)


def test_decorator_require_ownership_resource_is_owner():
    @require_ownership("user_id", resource_is_owner=True)
    def get_profile(user_id: int, user: Dict[str, Any]):
        return "profile"

    assert get_profile(user_id=42, user={"id": 42}) == "profile"
    assert get_profile(user_id="42", user={"id": 42}) == "profile"
    with pytest.raises(VibeShieldAuthorizationError):
        get_profile(user_id=43, user={"id": 42})


def test_decorator_require_ownership_success_extractor():
    def dummy_db_extractor(resource_id):
        return 99

    @require_ownership("post_id", owner_id_extractor=dummy_db_extractor)
    def get_post(post_id: int, user: Dict[str, Any]):
        return "post-content"

    assert get_post(post_id=123, user={"id": 99}) == "post-content"


def test_decorator_require_ownership_fail():
    @require_ownership("post_id", owner_id_extractor=lambda resource_id: 43)
    def get_post(post_id: int, user: Dict[str, Any]):
        return "post-content"

    with pytest.raises(VibeShieldAuthorizationError):
        get_post(post_id=123, user={"id": 42})


def test_decorator_require_ownership_fails_closed():
    owners = {"doc-1": "u1"}

    @require_ownership("doc_id", owner_id_extractor=owners.get)
    def get_doc(doc_id: str = None, user: Dict[str, Any] = None):
        return "doc"

    assert get_doc(doc_id="doc-1", user={"id": "u1"}) == "doc"
    # Bilinmeyen kaynak (sahip None), kimliksiz kullanıcı ve eksik kaynak kimliği reddedilir.
    with pytest.raises(VibeShieldAuthorizationError):
        get_doc(doc_id="doc-404", user={"id": "u1"})
    with pytest.raises(VibeShieldAuthorizationError):
        get_doc(doc_id="doc-404", user={"sub": "u1", "role": "user"})
    with pytest.raises(VibeShieldAuthorizationError):
        get_doc(user={"id": "u1"})


def test_decorator_require_ownership_extractor_error_is_denied():
    def broken(resource_id):
        raise RuntimeError("db password=hunter2")

    @require_ownership("doc_id", owner_id_extractor=broken)
    def get_doc(doc_id: str, user: Dict[str, Any]):
        return "doc"

    with pytest.raises(VibeShieldAuthorizationError) as exc_info:
        get_doc(doc_id="d", user={"id": "u1"})
    assert "hunter2" not in str(exc_info.value)


def test_decorator_require_ownership_admin_bypass():
    @require_ownership("doc_id")
    def get_doc(doc_id: str, user: Dict[str, Any]):
        return "doc"

    assert get_doc(doc_id="d", user={"id": "a", "role": "admin"}) == "doc"


def test_decorator_require_ownership_zero_user_id():
    @require_ownership("doc_id", owner_id_extractor=lambda resource_id: 0)
    def get_doc(doc_id: str, user: Dict[str, Any]):
        return "doc"

    assert get_doc(doc_id="d", user={"id": 0}) == "doc"


@pytest.mark.asyncio
async def test_decorator_require_ownership_async():
    async def owner_of(resource_id):
        return {"item55": "u1"}.get(resource_id)

    @require_ownership("resource_id", owner_id_extractor=owner_of)
    async def delete_item(resource_id: str, user: Dict[str, Any]):
        return "deleted"

    assert await delete_item(resource_id="item55", user={"id": "u1"}) == "deleted"

    with pytest.raises(VibeShieldAuthorizationError):
        await delete_item(resource_id="item55", user={"id": "u2"})


def test_decorator_require_ownership_async_extractor_in_sync_handler_is_denied():
    async def owner_of(resource_id):
        return "u1"

    @require_ownership("resource_id", owner_id_extractor=owner_of)
    def delete_item(resource_id: str, user: Dict[str, Any]):
        return "deleted"

    with pytest.raises(VibeShieldAuthorizationError):
        delete_item(resource_id="item55", user={"id": "u1"})


def test_decorator_require_auth_combined_success():
    @require_auth(roles=["user"], permissions=["posts:write"])
    def update_post(user: Dict[str, Any]):
        return "updated"

    assert update_post(user={"role": "user", "permissions": ["posts:write"]}) == "updated"


def test_decorator_require_auth_combined_fail():
    @require_auth(roles=["user"], permissions=["users:delete"])
    def update_post(user: Dict[str, Any]):
        return "updated"

    # Fails due to role not matched
    with pytest.raises(VibeShieldAuthorizationError):
        update_post(user={"role": "guest", "permissions": ["users:delete"]})

    # Fails due to missing permission (user role 'user' does not have users:delete)
    with pytest.raises(VibeShieldAuthorizationError):
        update_post(user={"role": "user", "permissions": []})


@pytest.mark.asyncio
async def test_decorator_require_auth_combined_async():
    @require_auth(roles=["user"], ownership={"resource_id_key": "pid", "owner_id_extractor": lambda pid: 5})
    async def edit_post_async(pid: int, user: Dict[str, Any]):
        return "async-success"

    assert await edit_post_async(pid=10, user={"role": "user", "id": 5}) == "async-success"
    with pytest.raises(VibeShieldAuthorizationError):
        await edit_post_async(pid=10, user={"role": "user", "id": 6})


def test_decorator_missing_user_context():
    @require_role("user")
    def test_view():
        return "ok"

    with pytest.raises(VibeShieldAuthorizationError) as exc_info:
        test_view()
    assert "User context not found" in str(exc_info.value)


# --- Context Extraction Tests (FastAPI request object, Flask mock) ---

def test_fastapi_request_user_extraction():
    @require_role("user")
    def my_view(request):
        return "ok"

    req = MockRequest(user={"role": "user"})
    assert my_view(request=req) == "ok"


def test_fastapi_request_ownership_extraction():
    @require_ownership("post_id", owner_id_extractor=lambda post_id: 10 if post_id == 50 else None)
    def my_view(request):
        return "ok"

    req = MockRequest(user={"id": 10}, path_params={"post_id": 50})
    assert my_view(request=req) == "ok"


def test_flask_request_g_extraction():
    flask_mock = MagicMock()
    flask_mock.g.user = {"role": "user"}
    flask_mock.request = MagicMock()
    flask_mock.request.user = None
    flask_mock.request.environ = {}

    with patch.dict("sys.modules", {"flask": flask_mock}):
        @require_role("user")
        def my_view():
            return "ok"

        assert my_view() == "ok"


def test_flask_request_environ_extraction():
    flask_mock = MagicMock()
    flask_mock.g = MagicMock(spec=[])  # no user attribute
    flask_mock.request.user = None
    flask_mock.request.environ = {"user": {"role": "guest"}}

    with patch.dict("sys.modules", {"flask": flask_mock}):
        @require_role("guest")
        def my_view():
            return "ok"

        assert my_view() == "ok"


# --- Extra edge cases for permissions ---

def test_require_auth_various_permission_formats():
    @require_auth(permissions="posts:read")
    def check_str(user):
        return "str_ok"

    @require_auth(permissions=("posts", "read"))
    def check_tuple(user):
        return "tuple_ok"

    @require_auth(permissions={"resource": "posts", "action": "read"})
    def check_dict(user):
        return "dict_ok"

    @require_auth(permissions=["posts:read", ("posts", "read")])
    def check_list(user):
        return "list_ok"

    user = {"role": "guest"}
    assert check_str(user=user) == "str_ok"
    assert check_tuple(user=user) == "tuple_ok"
    assert check_dict(user=user) == "dict_ok"
    assert check_list(user=user) == "list_ok"


def test_require_auth_invalid_permission_format():
    @require_auth(permissions="posts_without_colon")
    def test_view(user):
        return "ok"

    with pytest.raises(VibeShieldAuthorizationError) as exc_info:
        test_view(user={"role": "user"})
    assert "Invalid permission format" in str(exc_info.value)

def test_create_permission_matrix():
    from vibeshield.core.auth.authorization_protector import create_permission_matrix
    custom = create_permission_matrix({
        "moderator": {
            "posts": ["read", "write", "delete"]
        }
    })
    assert "moderator" in custom
    assert custom["moderator"]["posts"] == ["read", "write", "delete"]
    assert "delete" in custom["admin"]["users"]

def test_check_permission_custom_matrix():
    from vibeshield.core.auth.authorization_protector import create_permission_matrix, check_permission
    custom = create_permission_matrix({
        "moderator": {
            "posts": ["read", "write", "delete"]
        }
    })
    assert check_permission("moderator", "posts", "delete", custom) is True
    assert check_permission("moderator", "users", "read", custom) is False
    assert check_permission("user", "posts", "write", custom) is True


# --- Hardening / regression tests ---

def test_ownership_rejects_missing_or_invalid_ids():
    assert validate_resource_ownership(None, 1, None) is False
    assert validate_resource_ownership(None, 1, "None") is False
    assert validate_resource_ownership("", 1, "") is False
    assert validate_resource_ownership(True, 1, "True") is False
    assert validate_resource_ownership({"a": 1}, 1, {"a": 1}) is False
    assert validate_resource_ownership(0, 1, "0") is True


def test_check_permission_does_not_substring_match_string_permissions():
    user = {"role": "none", "permissions": "reposts:delete-own users:readonly"}
    assert check_permission(user, "posts", "delete") is False
    assert check_permission(user, "users", "read") is False


def test_check_permission_rejects_non_string_roles():
    assert check_permission({"role": ["user"]}, "posts", "read") is False
    assert check_permission(None, "posts", "read") is False


def test_create_permission_matrix_does_not_share_default_lists():
    from vibeshield.core.auth.authorization_protector import create_permission_matrix
    matrix = create_permission_matrix({})
    matrix["guest"]["posts"].append("delete")
    assert check_permission("guest", "posts", "delete") is False


def test_malformed_permission_requirement_is_not_weakened():
    @require_auth(permissions=["files:read:all"])
    def view(user):
        return "ok"

    with pytest.raises(VibeShieldAuthorizationError):
        view(user={"role": "none", "permissions": ["files:read"]})


def test_authorization_error_status_codes():
    assert VibeShieldAuthorizationError("x").status_code == 403

    @require_role("user")
    def view():
        return "ok"

    with pytest.raises(VibeShieldAuthorizationError) as exc_info:
        view()
    assert exc_info.value.status_code == 401


def test_fastapi_integration_returns_401_and_403():
    from fastapi import FastAPI, Request
    from fastapi.testclient import TestClient

    owners = {"1": "alice", "2": "bob"}
    app = FastAPI()

    @app.middleware("http")
    async def fake_session(request: Request, call_next):
        name = request.headers.get("x-test-user")
        if name:
            request.state.user = {"id": name, "role": request.headers.get("x-test-role", "user")}
        return await call_next(request)

    @app.get("/docs/{doc_id}")
    @require_ownership("doc_id", owner_id_extractor=owners.get)
    async def get_doc(request: Request, doc_id: str):
        return {"doc": doc_id}

    @app.get("/unconfigured/{doc_id}")
    @require_ownership("doc_id")
    async def unconfigured(request: Request, doc_id: str, owner_id: str = None):
        return {"doc": doc_id}

    @app.get("/admin")
    @require_role("admin")
    def admin(request: Request):
        return {"ok": True}

    client = TestClient(app)
    assert client.get("/docs/1").status_code == 401
    assert client.get("/docs/1", headers={"x-test-user": "alice"}).status_code == 200
    assert client.get("/docs/2", headers={"x-test-user": "alice"}).status_code == 403
    assert client.get("/docs/999", headers={"x-test-user": "alice"}).status_code == 403
    # İstemcinin gönderdiği owner_id sorgu parametresi sahipliği kanıtlamaz.
    assert client.get("/unconfigured/2?owner_id=alice", headers={"x-test-user": "alice"}).status_code == 403
    assert client.get("/admin", headers={"x-test-user": "alice"}).status_code == 403
    assert client.get("/admin", headers={"x-test-user": "root", "x-test-role": "admin"}).status_code == 200


def test_flask_integration_returns_401_and_403():
    from flask import Flask, g, request as flask_request

    owners = {"1": "alice", "2": "bob"}
    app = Flask(__name__)

    @app.before_request
    def fake_session():
        name = flask_request.headers.get("x-test-user")
        g.user = {"id": name, "role": "user"} if name else None

    @app.route("/docs/<doc_id>")
    @require_ownership("doc_id", owner_id_extractor=owners.get)
    def get_doc(doc_id):
        return {"doc": doc_id}

    @app.route("/sub/<doc_id>")
    @require_ownership("doc_id")
    def no_extractor(doc_id):
        return {"doc": doc_id}

    client = app.test_client()
    assert client.get("/docs/1").status_code == 401
    assert client.get("/docs/1", headers={"x-test-user": "alice"}).status_code == 200
    assert client.get("/docs/2", headers={"x-test-user": "alice"}).status_code == 403
    assert client.get("/sub/1", headers={"x-test-user": "alice"}).status_code == 403
