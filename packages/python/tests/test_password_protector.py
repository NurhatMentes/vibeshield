"""
VibeShield password policy tests (Python).

The shared cases live in test-vectors/password.json and are asserted by the
TypeScript suite as well. The decorator is exercised through real FastAPI
(TestClient) and Flask (test_client) applications.
"""

import hashlib
import importlib.util
import json
import math
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from flask import Flask, request as flask_request
from pydantic import BaseModel

from vibeshield.core.auth.password_protector import (
    COMMON_PASSWORDS,
    PASSWORD_MESSAGES,
    calculate_shannon_entropy,
    validate_password,
    generate_password_policy_report,
)
from vibeshield.adapters.password_validator import validate_password_policy

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "password.json").read_text(encoding="utf-8")
)

STRONG = "Tr0ub4dor&3Secure!"
COMMON_ERROR = PASSWORD_MESSAGES["common"]
OPTION_NAMES = {"minLength": "min_length", "maxLength": "max_length", "requireComplexity": "require_complexity"}


def _options(case):
    return {OPTION_NAMES[key]: value for key, value in case.get("options", {}).items()}


# ── Shared vectors ──────────────────────────────────────────────────────

@pytest.mark.parametrize("case", VECTORS["cases"], ids=[case["name"] for case in VECTORS["cases"]])
def test_shared_vector(case):
    options = _options(case)
    if case.get("setupError"):
        with pytest.raises((TypeError, ValueError), match=r"\[VibeShield\] password policy"):
            validate_password("Xk9$mQ2#vL5@wZ8!", None, **options)
        with pytest.raises((TypeError, ValueError), match=r"\[VibeShield\] password policy"):
            validate_password_policy(**options)
        return
    result = validate_password(case.get("password"), case.get("context"), **options)
    expected = dict(case["expected"])
    expected["estimated_bits"] = expected.pop("estimatedBits")
    assert result == expected
    assert result["valid"] is case["accept"]
    if "expectedReport" in case:
        assert generate_password_policy_report(case.get("password"), case.get("context"), **options) == case["expectedReport"]


def test_embedded_list_matches_the_pinned_hash():
    digest = hashlib.sha256("\n".join(sorted(COMMON_PASSWORDS)).encode("utf-8")).hexdigest()
    assert digest == VECTORS["commonPasswordsSha256"]


# ── Entropy ─────────────────────────────────────────────────────────────

def test_entropy_empty():
    assert calculate_shannon_entropy("") == 0.0


def test_entropy_single_repeated():
    assert calculate_shannon_entropy("aaaaa") == 0.0


def test_entropy_two_alternating():
    assert calculate_shannon_entropy("abab") == 1.0


def test_entropy_diverse():
    assert calculate_shannon_entropy("P@ssw0rd123!") > 3.0


def test_entropy_counts_astral_characters_once():
    assert calculate_shannon_entropy("😀😁😂🤣") == 2.0


def test_entropy_of_a_non_string_is_zero():
    assert calculate_shannon_entropy(42) == 0.0


# ── Basic validation and length ─────────────────────────────────────────

def test_validation_empty():
    res = validate_password("")
    assert res["valid"] is False
    assert res["score"] == 0
    assert "Password cannot be empty" in res["errors"]
    assert res["strength"] == "very_weak"


def test_validation_max_length():
    res = validate_password("a" * 129)
    assert res["valid"] is False
    assert "Password length exceeds maximum limit of 128 characters" in res["errors"]


def test_validation_min_length():
    res = validate_password("Short1!")
    assert res["valid"] is False
    assert "Password is too short (minimum 12 characters required)" in res["errors"]


def test_validation_custom_min_length():
    assert validate_password("Kq7!vTx2", min_length=8)["valid"] is True
    assert validate_password("Kq7!vTx2")["valid"] is False


def test_validation_custom_max_length():
    password = "Kq7!vTx2Lm9#pWz4R"
    assert validate_password(password, max_length=16)["errors"] == [
        "Password length exceeds maximum limit of 16 characters"
    ]
    assert validate_password(password, max_length=17)["valid"] is True


@pytest.mark.parametrize("value", [123456789012, ["x"], {"a": 1}, None, True, b"Tr0ub4dor&3Secure!", 1.5, object()])
def test_non_string_password_is_rejected_without_raising(value):
    """PW-3."""
    res = validate_password(value)
    assert res["valid"] is False
    assert res["errors"] == ["Password must be a string"]
    assert res["score"] == 0


# ── Options (PW-5) ──────────────────────────────────────────────────────

@pytest.mark.parametrize("min_length", [float("nan"), 0, 7, 129, 200, 12.5, "12", None, True])
def test_invalid_min_length_raises(min_length):
    with pytest.raises((TypeError, ValueError)):
        validate_password(STRONG, None, min_length=min_length)


@pytest.mark.parametrize("max_length", [float("nan"), 11, 1025, 64.5, "128", None])
def test_invalid_max_length_raises(max_length):
    with pytest.raises((TypeError, ValueError)):
        validate_password(STRONG, None, min_length=12, max_length=max_length)


def test_invalid_require_complexity_and_context_raise():
    with pytest.raises(TypeError):
        validate_password(STRONG, None, require_complexity=0)
    with pytest.raises(TypeError):
        validate_password(STRONG, "john")


def test_whitespace_and_single_character_are_invalid_without_complexity():
    assert validate_password(" " * 12, require_complexity=False)["valid"] is False
    assert validate_password("a" * 12, require_complexity=False)["valid"] is False


# ── Common passwords (PW-1, R16) ────────────────────────────────────────

def test_validation_common_password():
    res = validate_password("password123")
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]


def test_validation_common_password_case_insensitive():
    res = validate_password("PASSWORD123")
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]


def test_validation_not_common_password():
    res = validate_password(STRONG)
    assert COMMON_ERROR not in res["errors"]


def test_common_list_content():
    assert len(COMMON_PASSWORDS) > 300
    for known in ["123456", "password", "qwerty", "letmein", "iloveyou", "welcome", "admin", "dragon", "monkey",
                  "summer", "1q2w3e4r", "trustno1"]:
        assert known in COMMON_PASSWORDS
    for junk in ["frosinone", "salernitana", "aufwiedersehen", "123456q", "konnichiwa"]:
        assert junk not in COMMON_PASSWORDS
    for entry in COMMON_PASSWORDS:
        assert len(entry) >= 3 and entry.isascii() and entry.isalnum() and entry == entry.lower()


@pytest.mark.parametrize("password", [
    "Password123!", "P@ssw0rd1234", "Welcome2025!", "Qwertyuiop1!", "Admin@123456", "Summer2025!!",
])
def test_decorated_common_passwords_are_rejected(password):
    res = validate_password(password)
    assert res["valid"] is False
    assert COMMON_ERROR in res["errors"]
    assert res["score"] <= 10
    assert res["strength"] == "very_weak"


# ── Complexity ──────────────────────────────────────────────────────────

def test_validation_complexity_pass():
    assert validate_password("VkqmZwpx4gtbNr")["valid"] is True
    assert validate_password("vkqm#wpx4gtbnr")["valid"] is True
    assert validate_password("VKQM#WPX4GTBNR")["valid"] is True


def test_validation_complexity_fail():
    res = validate_password("vkqmzwpxhgtbnr")
    assert res["valid"] is False
    assert PASSWORD_MESSAGES["complexity"] in res["errors"]


def test_validation_complexity_disabled():
    assert validate_password("vkqmzwpxhgtbnr", require_complexity=False)["valid"] is True


def test_non_ascii_digits_and_letters_are_classified():
    """G-24."""
    assert validate_password("Vkqmzwpxhgt١")["valid"] is True
    assert PASSWORD_MESSAGES["complexity"] in validate_password("жъщйфывбюэзґ")["errors"]
    assert validate_password("ЖъщйФывбюЭ7ґ")["valid"] is True


# ── Context (PW-4) ──────────────────────────────────────────────────────

CONTEXT = {
    "username": "john_doe",
    "firstName": "John",
    "lastName": "Doering",
    "email": "john.doe@example.com",
    "birthDate": "1990-05-15",
}


def test_validation_context_username():
    res = validate_password("Passjohn_doe123!", CONTEXT)
    assert res["valid"] is False
    assert any("username" in e for e in res["errors"])


def test_validation_context_username_too_short():
    assert validate_password("Kq7!jdo-Tx2vLm9", {"username": "jdo"})["valid"] is True


def test_validation_context_first_name():
    res = validate_password("Kq7!john-Tx2vLm", CONTEXT)
    assert any("firstName" in e for e in res["errors"])


def test_validation_context_last_name():
    res = validate_password("Kq7!doering-Tx2v", CONTEXT)
    assert any("lastName" in e for e in res["errors"])


def test_validation_context_email_local_part():
    res = validate_password("Kq7!zoey.k-Tx2vLm", {"email": "zoey.k@example.com"})
    assert res["errors"] == ["Password contains predictable user context information: email"]


def test_validation_context_email_domain_is_ignored():
    assert validate_password("Overcoming-Fear7!", {"email": "zoe@mail.com"})["valid"] is True
    assert validate_password("Kq7!example-Tx2v", {"email": "ab.cd@example.com"})["valid"] is True


def test_validation_context_birth_year():
    res = validate_password("Kq7!vTx2-1990-Lm", CONTEXT)
    assert any("birthDate" in e for e in res["errors"])


def test_validation_context_two_digit_date_parts_are_ignored():
    assert validate_password("Kq7!vTx2-15-Lm9#", {"birthDate": "1990-05-15"})["valid"] is True


def test_context_evasions_are_caught():
    leak = ["Password contains predictable user context information: username"]
    assert validate_password("JDoe-2025-xyzK!", {"username": "j.doe"})["errors"] == leak
    assert validate_password("4lice-2025-xyzK!", {"username": "alice"})["errors"] == leak
    assert validate_password("ecila-2025-xyzK!", {"username": "alice"})["errors"] == leak
    assert validate_password("Zk-90417-xyzK!w", {"username": 90417})["errors"] == leak


def test_context_value_is_not_echoed():
    res = validate_password("Kq7!zanzibar-Tx2v", {"username": "Zanzibar"})
    assert "zanzibar" not in json.dumps(res).lower()


# ── Repetition and sequences (R17) ──────────────────────────────────────

def test_validation_repetitive_characters():
    res = validate_password("Kq7!vTaaax2Lm9")
    assert res["valid"] is True
    assert res["warnings"] == ["Password contains repetitive characters"]


def test_validation_sequential_characters_ascending():
    res = validate_password("Kq7!vTxyz2Lm9#")
    assert res["valid"] is True
    assert res["warnings"] == ["Password contains sequential characters"]


def test_validation_sequential_characters_descending():
    res = validate_password("Kq7!vT321x2Lm#")
    assert res["warnings"] == ["Password contains sequential characters"]


@pytest.mark.parametrize("password", [
    "Aaaaaaaaaaa1", "Aa1Aa1Aa1Aa1", "Abcd1234!!!xyz", "Abc123xyz!!!", "Abcdefghijkl1234", "1qaz2wsx3edc!Q",
    "Kq7!-asdfgh-Tx2",
])
def test_repetition_and_sequences_are_errors(password):
    res = validate_password(password)
    assert res["valid"] is False
    assert res["strength"] in ("weak", "very_weak")


def test_pattern_errors_name_the_reason():
    assert validate_password("Kq7!vTx2-fedcba")["errors"] == [PASSWORD_MESSAGES["patterns"]]
    assert validate_password("Kq7!vTKq7!vTKq")["errors"] == [PASSWORD_MESSAGES["repeated_unit"]]
    assert PASSWORD_MESSAGES["dominant"] in validate_password("Zaaaaaaa1!bZ")["errors"]


# ── Scoring ─────────────────────────────────────────────────────────────

def test_scoring_basic():
    res = validate_password(STRONG)
    assert res["score"] >= 80
    assert res["strength"] == "very_strong"


def test_scoring_reductions():
    assert validate_password("password123")["score"] <= 10
    with_leak = validate_password("john_doePass1!", {"username": "john_doe"})
    without_leak = validate_password("john_doePass1!")
    assert with_leak["score"] < without_leak["score"]
    assert validate_password("Kq7!vTaaax2Lm9")["score"] < validate_password("Kq7!vTabax2Lm9")["score"]


def test_scoring_bounds():
    for password in ["", "a", "aB1!" * 30, STRONG, "Xk9$mQ2#vL5@wZ8!" * 8]:
        res = validate_password(password)
        assert 0 <= res["score"] <= 100
        assert isinstance(res["score"], int)


def test_strength_classification():
    assert validate_password("Ab1Cd2Ef3Gh4")["strength"] == "medium"
    assert validate_password("Xk9$mQ2#vL5@wZ8!")["strength"] == "very_strong"
    assert validate_password("Password123!")["strength"] == "very_weak"


def test_rejected_password_is_never_labelled_medium_or_stronger():
    """PW-1, E4."""
    for case in VECTORS["cases"]:
        if case.get("setupError") or case["expected"]["valid"]:
            continue
        assert case["expected"]["score"] < 40
        assert case["expected"]["strength"] in ("very_weak", "weak")


def test_score_grows_with_length():
    scores = [validate_password(p)["score"] for p in ["Kq7!vTx2Lm9#", "Kq7!vTx2Lm9#pW", "Kq7!vTx2Lm9#pWz4", "Kq7!vTx2Lm9#pWz4Rb"]]
    assert scores == sorted(scores) and len(set(scores)) == len(scores)


def test_estimated_bits():
    """PW-6."""
    assert validate_password("Xk9$mQ2#vL5@wZ8!")["estimated_bits"] == math.floor(16 * math.log2(95))


# ── Report (E4, PW-6) ───────────────────────────────────────────────────

def test_policy_report_content():
    accepted = generate_password_policy_report(STRONG)
    assert "✅ ACCEPTED" in accepted
    assert "Strength Score:" in accepted
    assert "Errors: None" in accepted
    assert "Warnings: None" in accepted
    rejected = generate_password_policy_report("123456")
    assert "❌ REJECTED" in rejected
    assert "Errors:\n  - " in rejected


@pytest.mark.parametrize("password", ["Securejohn_doe12!", "abcdefghijklmnop", "Abcd1234!!!xyz", "Password123!"])
def test_policy_report_does_not_contradict_itself(password):
    report = generate_password_policy_report(password, {"username": "john_doe"})
    assert "❌ REJECTED" in report
    assert "Validation Status: Fail" in report
    assert "(VERY WEAK)" in report or "(WEAK)" in report


def test_policy_report_units_and_no_echo():
    report = generate_password_policy_report("Xk9$mQ2#vL5@wZ8!")
    assert "bits per character" in report
    assert "Estimated Strength: 105 bits" in report
    assert "Xk9$mQ2#vL5@wZ8!" not in report
    assert "✅ ACCEPTED" in generate_password_policy_report("Kq7!vTx2", None, min_length=8)


# ── Linear time ─────────────────────────────────────────────────────────

def test_input_beyond_max_length_is_not_analysed():
    started = time.perf_counter()
    for size in (100_000, 1_000_000):
        assert validate_password("aB1!" * (size // 4))["errors"] == [
            "Password length exceeds maximum limit of 128 characters"
        ]
    assert time.perf_counter() - started < 0.2


def test_hostile_input_at_the_largest_max_length_is_fast():
    hostile = ["password" * 128, "pass" * 256, "a1" * 512, "1qaz2wsx" * 128, "aB3!xK9$" * 128]
    started = time.perf_counter()
    for password in hostile:
        validate_password(password, {"username": "pass" * 200}, max_length=1024)
    assert time.perf_counter() - started < 3.0


# ══════════════════════════════════════════════════════════════════════════
# Decorator: FastAPI
# ══════════════════════════════════════════════════════════════════════════

class Registration(BaseModel):
    username: str = ""
    password: str


def _fastapi_app():
    app = FastAPI()
    calls = []

    @app.post("/async-request")
    @validate_password_policy()
    async def async_request(request: Request):
        calls.append("async-request")
        return {"ok": True, "raw": (await request.body()).decode("utf-8")}

    @app.post("/async-model")
    @validate_password_policy()
    async def async_model(item: Registration):
        calls.append("async-model")
        return {"ok": True, "username": item.username}

    @app.post("/async-bare")
    @validate_password_policy()
    async def async_bare():
        calls.append("async-bare")
        return {"ok": True}

    @app.post("/sync-request")
    @validate_password_policy()
    def sync_request(request: Request):
        calls.append("sync-request")
        return {"ok": True}

    @app.post("/sync-model")
    @validate_password_policy()
    def sync_model(item: Registration):
        calls.append("sync-model")
        return {"ok": True, "username": item.username}

    @app.post("/sync-bare")
    @validate_password_policy()
    def sync_bare():
        calls.append("sync-bare")
        return {"ok": True}

    @app.post("/items/{item_id}")
    @validate_password_policy(field="new_password", context_fields=["login"])
    async def with_path(item_id: int, q: str = "x"):
        calls.append(f"path-{item_id}-{q}")
        return {"ok": True, "item_id": item_id, "q": q}

    return TestClient(app, raise_server_exceptions=True), calls


FASTAPI_ROUTES = ["/async-request", "/async-model", "/async-bare", "/sync-request", "/sync-model", "/sync-bare"]
BODY_FREE_ROUTES = ["/async-request", "/async-bare", "/sync-request", "/sync-bare"]


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
def test_fastapi_valid_password_reaches_the_handler(route):
    """P-19, P-20: the body is really read in async and sync handlers."""
    client, calls = _fastapi_app()
    response = client.post(route, json={"password": "Xk9$mQ2#vL5@wZ8!", "username": "john"})
    assert response.status_code == 200, response.text
    assert response.json()["ok"] is True
    assert calls == [route.lstrip("/")]


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
@pytest.mark.parametrize("password", ["123456", "Password123!", "Zx1!"])
def test_fastapi_weak_password_is_rejected(route, password):
    """P-07, P-19: no handler shape lets a weak password through."""
    client, calls = _fastapi_app()
    response = client.post(route, json={"password": password, "username": "john"})
    assert response.status_code == 400
    body = response.json()
    assert body["error"] == "Bad Request"
    assert body["message"] == "Password does not meet security requirements"
    assert body["details"]["valid"] is False
    assert password not in response.text
    assert calls == []


def test_fastapi_handler_can_still_read_the_body():
    client, _ = _fastapi_app()
    payload = {"password": STRONG, "username": "john"}
    assert json.loads(client.post("/async-request", json=payload).json()["raw"]) == payload


@pytest.mark.parametrize("route", FASTAPI_ROUTES)
def test_fastapi_client_supplied_context_is_ignored(route):
    """P-31."""
    client, calls = _fastapi_app()
    payload = {"password": "Alice-Zx9$mQ2#vL", "username": "alice"}
    assert client.post(route, json=payload).status_code == 400
    for context in ({"x": 1}, {}, {"username": "bob"}, "none", None, []):
        response = client.post(route, json={**payload, "context": context})
        assert response.status_code == 400
        assert response.json()["details"]["errors"] == [
            "Password contains predictable user context information: username"
        ]
    assert calls == []


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
@pytest.mark.parametrize("raw", [b"[1,2]", b"null", b'"password"', b"42", b'{"password":', b"", b"\xff\xfe",
                                 b'{"password":123456789012}', b'{"password":["x"]}', b'{"password":null}',
                                 b'{"username":"john"}', b'{"password":"Zk-90417-xyzK!w","username":90417}'])
def test_fastapi_non_object_bodies_and_wrong_types_are_400(route, raw):
    """P-37: never a 500."""
    client, calls = _fastapi_app()
    response = client.post(route, content=raw, headers={"content-type": "application/json"})
    assert response.status_code == 400
    assert response.json()["error"] == "Bad Request"
    assert calls == []


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
def test_fastapi_form_bodies_are_validated(route):
    """P-18 / PW-6."""
    client, calls = _fastapi_app()
    headers = {"content-type": "application/x-www-form-urlencoded"}
    good = client.post(route, content=urlencode({"password": STRONG, "username": "john"}), headers=headers)
    assert good.status_code == 200, good.text
    assert client.post(route, content=urlencode({"password": "123456"}), headers=headers).status_code == 400
    leak = client.post(route, content=urlencode({"password": "Kq7!john-Tx2vLm", "username": "john"}), headers=headers)
    assert leak.status_code == 400
    duplicated = client.post(route, content=f"password={STRONG}&password=x", headers=headers)
    assert duplicated.status_code == 400
    assert len(calls) == 1


@pytest.mark.parametrize("route", BODY_FREE_ROUTES)
def test_fastapi_json_with_another_content_type_is_validated_not_skipped(route):
    client, calls = _fastapi_app()
    headers = {"content-type": "text/plain"}
    assert client.post(route, content=json.dumps({"password": "123456"}), headers=headers).status_code == 400
    assert client.post(route, content=json.dumps({"password": STRONG}), headers=headers).status_code == 200
    assert len(calls) == 1


def test_fastapi_custom_field_context_fields_and_other_parameters():
    client, calls = _fastapi_app()
    assert client.post("/items/7?q=abc", json={"new_password": STRONG}).json() == {"ok": True, "item_id": 7, "q": "abc"}
    assert client.post("/items/7", json={"password": STRONG}).status_code == 400
    leak = client.post("/items/7", json={"new_password": "Kq7!ronald-Tx2v", "login": "ronald"})
    assert leak.json()["details"]["errors"] == ["Password contains predictable user context information: login"]
    assert client.post("/items/7", json={"new_password": "Kq7!ronald-Tx2v", "username": "ronald"}).status_code == 200
    assert calls == ["path-7-abc", "path-7-x"]


@pytest.mark.skipif(importlib.util.find_spec("multipart") is None and importlib.util.find_spec("python_multipart") is None,
                    reason="python-multipart is not installed")
def test_fastapi_form_parameters_consumed_by_fastapi_are_still_validated():
    from fastapi import Form

    app = FastAPI()
    calls = []

    @app.post("/form")
    @validate_password_policy()
    async def form_endpoint(password: str = Form(...), username: str = Form("")):
        calls.append(username)
        return {"ok": True}

    client = TestClient(app, raise_server_exceptions=False)
    assert client.post("/form", data={"password": STRONG, "username": "john"}).status_code == 200
    assert client.post("/form", data={"password": "123456", "username": "john"}).status_code == 400
    assert client.post("/form", files={"password": (None, "123456")}).status_code == 400
    assert calls == ["john"]


def test_request_not_found_raises_and_the_handler_is_not_called():
    """P-07: never silently call the handler unvalidated."""
    calls = []

    @validate_password_policy()
    def sync_handler(payload):
        calls.append(payload)
        return "ran"

    @validate_password_policy()
    async def async_handler(payload):
        calls.append(payload)
        return "ran"

    with pytest.raises(RuntimeError, match="could not find the request"):
        sync_handler({"password": "123456"})
    import asyncio

    with pytest.raises(RuntimeError, match="could not find the request"):
        asyncio.run(async_handler({"password": "123456"}))
    assert calls == []


def test_sync_handler_called_outside_a_worker_thread_fails_closed():
    calls = []

    class FakeRequest:
        scope = {"type": "http"}
        headers = {"content-type": "application/json"}

        async def body(self):
            return b'{"password": "Tr0ub4dor&3Secure!"}'

    @validate_password_policy()
    def handler(request):
        calls.append(request)
        return "ran"

    with pytest.raises(Exception):
        handler(FakeRequest())
    assert calls == []


@pytest.mark.parametrize("options", [
    {"field": ""}, {"field": 42}, {"context_fields": "username"}, {"context_fields": ["username", 7]},
    {"context_fields": [""]}, {"min_length": 4}, {"min_length": float("nan")}, {"require_complexity": "no"},
    {"max_length": 5000},
])
def test_decorator_options_are_validated_at_decoration_time(options):
    with pytest.raises((TypeError, ValueError)):
        validate_password_policy(**options)


def test_decorator_keeps_the_handler_metadata():
    @validate_password_policy()
    async def register(request: Request):
        """Docstring."""

    assert register.__name__ == "register"
    assert register.__doc__ == "Docstring."


# ══════════════════════════════════════════════════════════════════════════
# Decorator: Flask
# ══════════════════════════════════════════════════════════════════════════

def _flask_app():
    app = Flask(__name__)
    calls = []

    @app.post("/register")
    @validate_password_policy()
    def register():
        calls.append("register")
        return {"ok": True, "json": flask_request.get_json(silent=True, force=True)}

    @app.post("/change/<int:user_id>")
    @validate_password_policy(field="new_password", context_fields=("login",))
    def change(user_id):
        calls.append(f"change-{user_id}")
        return {"ok": True, "user_id": user_id}

    if importlib.util.find_spec("asgiref") is not None:
        @app.post("/async-register")
        @validate_password_policy()
        async def async_register():
            calls.append("async-register")
            return {"ok": True}

    return app.test_client(), calls


def test_flask_valid_password_reaches_the_view_and_the_body_stays_readable():
    client, calls = _flask_app()
    payload = {"password": STRONG, "username": "john"}
    response = client.post("/register", json=payload)
    assert response.status_code == 200
    assert response.get_json()["json"] == payload
    assert calls == ["register"]


@pytest.mark.parametrize("password", ["123456", "Password123!", "Zx1!"])
def test_flask_weak_password_is_rejected(password):
    client, calls = _flask_app()
    response = client.post("/register", json={"password": password})
    assert response.status_code == 400
    body = response.get_json()
    assert body["error"] == "Bad Request"
    assert body["details"]["valid"] is False
    assert password not in response.get_data(as_text=True)
    assert calls == []


def test_flask_form_bodies_are_validated():
    """P-18."""
    client, calls = _flask_app()
    assert client.post("/register", data={"password": STRONG, "username": "john"}).status_code == 200
    assert client.post("/register", data={"password": "123456"}).status_code == 400
    assert client.post("/register", data={"password": "Kq7!john-Tx2vLm", "username": "john"}).status_code == 400
    assert client.post("/register", data={"password": [STRONG, "x"]}).status_code == 400
    multipart = client.post("/register", data={"password": "123456"}, content_type="multipart/form-data")
    assert multipart.status_code == 400
    assert calls == ["register"]


def test_flask_json_sent_as_text_plain_is_validated_not_skipped():
    """P-18: a view that parses with force=True must not receive an unvalidated password."""
    client, calls = _flask_app()
    weak = client.post("/register", data=json.dumps({"password": "123456"}), content_type="text/plain")
    assert weak.status_code == 400
    good = client.post("/register", data=json.dumps({"password": STRONG}), content_type="text/plain")
    assert good.status_code == 200
    assert calls == ["register"]


def test_flask_client_supplied_context_is_ignored():
    """P-31."""
    client, calls = _flask_app()
    payload = {"password": "Alice-Zx9$mQ2#vL", "username": "alice"}
    assert client.post("/register", json=payload).status_code == 400
    for context in ({"x": 1}, {}, "none", None, []):
        assert client.post("/register", json={**payload, "context": context}).status_code == 400
    assert calls == []


@pytest.mark.parametrize("raw", [b"[1,2]", b"null", b'"password"', b"42", b'{"password":', b"", b"\xff\xfe",
                                 b'{"password":123456789012}', b'{"password":["x"]}', b'{"password":null}',
                                 b'{"password":"Zk-90417-xyzK!w","username":90417}',
                                 b'{"password":"Tr0ub4dor&3Secure!","username":{"a":1},"context":"x"}'])
def test_flask_non_object_bodies_and_wrong_types_never_cause_a_500(raw):
    """P-37."""
    client, calls = _flask_app()
    response = client.post("/register", data=raw, content_type="application/json")
    assert response.status_code in (200, 400)
    if b"Tr0ub4dor" in raw:
        assert response.status_code == 200
    else:
        assert response.status_code == 400
        assert response.get_json()["error"] == "Bad Request"
        assert calls == []


def test_flask_custom_field_and_view_arguments():
    client, calls = _flask_app()
    assert client.post("/change/5", json={"new_password": STRONG}).get_json() == {"ok": True, "user_id": 5}
    assert client.post("/change/5", json={"password": STRONG}).status_code == 400
    leak = client.post("/change/5", json={"new_password": "Kq7!ronald-Tx2v", "login": "ronald"})
    assert leak.get_json()["details"]["errors"] == ["Password contains predictable user context information: login"]
    assert calls == ["change-5"]


@pytest.mark.skipif(importlib.util.find_spec("asgiref") is None, reason="flask[async] (asgiref) is not installed")
def test_flask_async_view_is_validated():
    """P-07: async Flask views used to run unvalidated."""
    client, calls = _flask_app()
    assert client.post("/async-register", json={"password": "123456"}).status_code == 400
    assert client.post("/async-register", json={"password": STRONG}).status_code == 200
    assert calls == ["async-register"]
