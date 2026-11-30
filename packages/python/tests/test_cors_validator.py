"""
VibeShield CORS Security Validator — Python Test Suite

Comprehensive tests for CORS configuration validation and enforcement.
"""

import json
import re
import time
from pathlib import Path

import pytest

from vector_codec import decode_vector_value
from vibeshield.core.errors.environment import ENVIRONMENT_VARIABLES, is_production_environment
from vibeshield.core.network.cors_origin import PUBLIC_SUFFIXES
from vibeshield.core.network.cors_pattern import UNRELATED_ORIGIN_PROBES
from vibeshield.core.network.cors_security import VibeShieldCorsError, enforce_cors_policy, resolve_cors_headers
from vibeshield.core.network.cors_validator import validate_cors_config

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "cors.json").read_text(encoding="utf-8"))

TRACKING_ID = re.compile(r"^VS-CORS-[A-Z2-7]{8}$")


@pytest.fixture
def environment(monkeypatch):
    """Clears the four environment variables, then sets the given ones; pytest restores them afterwards."""

    def set_environment(**values):
        for name in ENVIRONMENT_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        for name, value in values.items():
            monkeypatch.setenv(name, value)

    return set_environment


@pytest.fixture
def development(environment):
    environment(PYTHON_ENV="development")


@pytest.fixture
def production(environment):
    environment(PYTHON_ENV="production")


# ==========================================
# 0. SHARED VECTORS (TypeScript ↔ Python parity)
# ==========================================
class TestSharedVectors:
    @pytest.mark.parametrize("entry", VECTORS["validation"], ids=lambda entry: entry["name"])
    def test_validation(self, entry):
        result = validate_cors_config(decode_vector_value(entry["config"]), production=entry["production"])
        assert result == entry["expected"]

    @pytest.mark.parametrize("entry", VECTORS["resolve"], ids=lambda entry: entry["name"])
    def test_resolve(self, entry):
        headers = resolve_cors_headers(
            entry["origin"],
            decode_vector_value(entry["config"]),
            production=entry["production"],
            preflight=entry["preflight"],
        )
        assert headers == entry["expected"]

    def test_embeds_the_same_public_suffix_list_and_probes(self):
        assert list(PUBLIC_SUFFIXES) == VECTORS["publicSuffixes"]
        assert list(UNRELATED_ORIGIN_PROBES) == VECTORS["unrelatedOriginProbes"]

    def test_messages_never_echo_configured_values(self):
        leak = re.compile(r"app\.example|admin\.example|evil|127\.0|192\.168|localhost:|X-A|a=b")
        for entry in VECTORS["validation"]:
            text = "\n".join(entry["expected"]["errors"] + entry["expected"]["warnings"])
            assert not leak.search(text)


# ==========================================
# 1. CORS VALIDATOR — CORE VALIDATION TESTS
# ==========================================
@pytest.mark.usefixtures("development")
class TestCorsValidator:
    # ── Missing / None Config ─────────────────────────────────────────
    def test_reject_none_config(self):
        result = validate_cors_config(None)
        assert result["valid"] is False
        assert len(result["errors"]) > 0
        assert "missing" in result["errors"][0]

    def test_reject_missing_config(self):
        result = validate_cors_config()
        assert result["valid"] is False
        assert any("missing" in e for e in result["errors"])

    # ── Valid Minimal Config ──────────────────────────────────────────
    def test_accept_minimal_valid_config(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
        })
        assert result["valid"] is True
        assert len(result["errors"]) == 0

    # ── Wildcard Origin in Dev ────────────────────────────────────────
    def test_wildcard_origin_warning_in_dev(self):
        result = validate_cors_config({
            "allowed_origins": ["*"],
        })
        assert result["valid"] is True
        assert any("Wildcard origin" in w for w in result["warnings"])

    # ── Wildcard Origin in Production ─────────────────────────────────
    def test_wildcard_origin_error_in_prod(self, production):
        result = validate_cors_config({
            "allowed_origins": ["*"],
        })
        assert result["valid"] is False
        assert any("Wildcard origin" in e for e in result["errors"])

    # CORS-2: yalnızca tam olarak "production" değil, geliştirme olarak işaretlenmemiş her ortam üretimdir.
    @pytest.mark.parametrize("values", [
        {},
        {"PYTHON_ENV": "prod"},
        {"PYTHON_ENV": "staging"},
        {"ENV": "PRODUCTION"},
        {"PYTHON_ENV": ""},
        {"PYTHON_ENV": "development", "VIBESHIELD_ENV": "production"},
        {"NODE_ENV": "development", "ENV": "qa"},
    ])
    def test_cors_2_unmarked_environments_are_production(self, environment, values):
        environment(**values)
        assert is_production_environment() is True
        assert validate_cors_config({"allowed_origins": ["*"]})["valid"] is False
        assert resolve_cors_headers("https://anything.example", {"allowed_origins": ["*"]}) is None
        with pytest.raises(VibeShieldCorsError):
            enforce_cors_policy({"allowed_origins": ["*"]})

    @pytest.mark.parametrize("values", [
        {"PYTHON_ENV": "dev"},
        {"NODE_ENV": "TEST"},
        {"ENV": "local"},
        {"VIBESHIELD_ENV": " Development "},
    ])
    def test_cors_2_marked_environments_are_not_production(self, environment, values):
        environment(**values)
        assert is_production_environment() is False
        assert validate_cors_config({"allowed_origins": ["*"]})["valid"] is True

    def test_environment_helper_accepts_an_explicit_mapping(self):
        assert is_production_environment({}) is True
        assert is_production_environment({"NODE_ENV": "test"}) is False
        assert is_production_environment({"NODE_ENV": "test", "ENV": "production"}) is True

    # ── Wildcard + Credentials (CRITICAL) ─────────────────────────────
    def test_wildcard_with_credentials_always_error(self):
        result = validate_cors_config({
            "allowed_origins": ["*"],
            "allow_credentials": True,
        })
        assert result["valid"] is False
        assert any('Wildcard origin "*"' in e and "credentials" in e for e in result["errors"])

    # ── Origin Format Validation ──────────────────────────────────────
    def test_reject_origin_without_protocol(self):
        result = validate_cors_config({
            "allowed_origins": ["example.com"],
        })
        assert result["valid"] is False
        assert any("must start with http:// or https://" in e for e in result["errors"])

    def test_reject_origin_with_trailing_slash(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com/"],
        })
        assert result["valid"] is False
        assert any("without a path" in e for e in result["errors"])

    def test_accept_http_origin(self):
        result = validate_cors_config({
            "allowed_origins": ["http://example.com"],
        })
        assert result["valid"] is True

    def test_accept_https_origin(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
        })
        assert result["valid"] is True

    def test_accept_origin_with_port(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com:8080"],
        })
        assert result["valid"] is True

    # ── Localhost in Production ───────────────────────────────────────
    def test_localhost_error_in_prod(self, production):
        result = validate_cors_config({
            "allowed_origins": ["http://localhost:3000"],
        })
        assert result["valid"] is False
        assert any("loopback or private-network" in e for e in result["errors"])

    def test_127_0_0_1_error_in_prod(self, production):
        result = validate_cors_config({
            "allowed_origins": ["http://127.0.0.1:3000"],
        })
        assert result["valid"] is False
        assert any("loopback or private-network" in e for e in result["errors"])

    def test_localhost_allowed_in_dev(self):
        assert validate_cors_config({"allowed_origins": ["http://localhost:3000"]})["valid"] is True

    def test_cors_6_classifies_by_address_not_by_substring(self, production):
        for origin in ["http://127.0.0.2:3000", "http://192.168.1.10:3000", "http://10.0.0.5", "http://localtest.me", "https://[::1]"]:
            assert validate_cors_config({"allowed_origins": [origin]})["valid"] is False, origin
        for origin in ["http://127.1", "http://2130706433"]:
            assert "non-canonical IP address" in validate_cors_config({"allowed_origins": [origin]})["errors"][0], origin
        assert validate_cors_config({"allowed_origins": ["https://mylocalhostel.com"]}) == {
            "valid": True, "errors": [], "warnings": [],
        }
        plain_http = validate_cors_config({"allowed_origins": ["http://example.com"], "allow_credentials": True})
        assert plain_http["valid"] is False
        assert "plain http:// with credentials" in plain_http["errors"][0]

    # ── No Origins ────────────────────────────────────────────────────
    def test_empty_origins_warning(self):
        result = validate_cors_config({
            "allowed_origins": [],
        })
        assert result["valid"] is True
        assert any("No allowed origins" in w for w in result["warnings"])

    # ── Sensitive Exposed Headers ─────────────────────────────────────
    # Replaced expectation: exposing these headers is reported as a warning (design decision 2),
    # because an allow-listed origin reading a response header is sometimes intended.
    def test_warn_authorization_exposed_header(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "exposed_headers": ["Authorization"],
        })
        assert any("sensitive response headers" in w and "authorization" in w for w in result["warnings"])

    def test_warn_set_cookie_exposed_header(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "exposed_headers": ["Set-Cookie"],
        })
        assert any("set-cookie" in w for w in result["warnings"])

    def test_accept_safe_exposed_headers(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "exposed_headers": ["Content-Type", "X-Request-Id"],
        })
        assert result["valid"] is True
        assert result["errors"] == []
        assert result["warnings"] == []

    def test_cors_5_trims_splits_and_recognises_star(self):
        base = {"allowed_origins": ["https://example.com"]}
        assert len(validate_cors_config({**base, "exposed_headers": [" Authorization", "Set-Cookie "]})["warnings"]) == 1
        assert "authorization, set-cookie" in validate_cors_config({**base, "exposed_headers": ["Authorization, Set-Cookie"]})["warnings"][0]
        assert validate_cors_config({**base, "allowed_methods": [" TRACE"]})["valid"] is False
        assert "TRACE, CONNECT" in validate_cors_config({**base, "allowed_methods": ["GET,TRACE,CONNECT"]})["errors"][0]
        assert "every HTTP method" in validate_cors_config({**base, "allowed_methods": ["*"]})["warnings"][0]
        for key in ["allowed_headers", "exposed_headers", "allowed_methods"]:
            result = validate_cors_config({**base, "allow_credentials": True, key: ["*"]})
            assert result["valid"] is False, key
            assert f'{key} contains "*" while credentials are enabled' in result["errors"][0]

    # ── Dangerous HTTP Methods ────────────────────────────────────────
    def test_reject_trace_method(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "TRACE"],
        })
        assert result["valid"] is False
        assert any("TRACE" in e for e in result["errors"])

    def test_reject_connect_method(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "CONNECT"],
        })
        assert result["valid"] is False
        assert any("CONNECT" in e for e in result["errors"])

    # ── Destructive Methods ───────────────────────────────────────────
    def test_destructive_methods_warning_in_prod(self, production):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "DELETE", "PATCH"],
        })
        assert result["valid"] is True
        assert any("state-changing methods (DELETE, PATCH)" in w for w in result["warnings"])

    def test_destructive_methods_no_warning_in_dev(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "DELETE", "PATCH"],
        })
        assert result["warnings"] == []

    # ── maxAge ────────────────────────────────────────────────────────
    def test_reject_negative_max_age(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "max_age": -1,
        })
        assert result["valid"] is False
        assert any("non-negative" in e for e in result["errors"])

    @pytest.mark.parametrize("max_age", [float("nan"), float("inf"), 1.5, "600", True, [600], 10 ** 400 * -1])
    def test_cors_7_reject_non_integer_max_age(self, max_age):
        result = validate_cors_config({"allowed_origins": ["https://example.com"], "max_age": max_age})
        assert result["errors"] == ["max_age must be a finite non-negative integer (seconds)."]

    def test_max_age_accepts_integral_float_and_huge_int(self):
        assert validate_cors_config({"allowed_origins": ["https://example.com"], "max_age": 600.0})["valid"] is True
        huge = validate_cors_config({"allowed_origins": ["https://example.com"], "max_age": 10 ** 400})
        assert huge["valid"] is True and len(huge["warnings"]) == 1

    def test_warn_excessive_max_age(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "max_age": 172800,
        })
        assert result["valid"] is True
        assert any("exceeds 86400 seconds" in w for w in result["warnings"])

    def test_accept_normal_max_age(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com"],
            "max_age": 3600,
        })
        assert result["valid"] is True
        assert result["warnings"] == []

    # ── Credentials Without Origins ───────────────────────────────────
    def test_credentials_without_origins_warning(self):
        result = validate_cors_config({
            "allow_credentials": True,
        })
        assert result["valid"] is True
        assert any("Credentials are enabled but no origins" in w for w in result["warnings"])

    # ── Too Many Origins ──────────────────────────────────────────────
    def test_too_many_origins_warning(self):
        origins = [f"https://app{i}.example.com" for i in range(21)]
        result = validate_cors_config({
            "allowed_origins": origins,
        })
        assert any("Large number of allowed origins (21)" in w for w in result["warnings"])

    # ── Full Valid Production Config ──────────────────────────────────
    def test_full_valid_production_config(self, production):
        result = validate_cors_config({
            "allowed_origins": ["https://app.example.com", "https://admin.example.com"],
            "allowed_methods": ["GET", "POST", "PUT"],
            "allowed_headers": ["Content-Type", "Authorization"],
            "exposed_headers": ["X-Request-Id"],
            "allow_credentials": True,
            "max_age": 3600,
        })
        assert result["valid"] is True
        assert result["errors"] == []

    # ── Audit findings ────────────────────────────────────────────────
    def test_cors_1_rejects_wildcards_over_public_suffixes_and_with_credentials(self, production):
        for origin in ["*.com", "*.co.uk", "https://*.com.tr", "https://*.github.io", "*.vercel.app"]:
            result = validate_cors_config({"allowed_origins": [origin], "allow_credentials": True})
            assert result["valid"] is False, origin
            assert "top-level domain or public suffix" in result["errors"][0]
        with_credentials = validate_cors_config({"allowed_origins": ["https://*.example.com"], "allow_credentials": True})
        assert with_credentials["valid"] is False
        assert "subdomain wildcard combined with credentials" in with_credentials["errors"][0]
        assert validate_cors_config({"allowed_origins": ["https://*.example.com"]})["valid"] is True

    def test_cors_3_understands_the_cors_package_shape(self, production):
        assert validate_cors_config({"origin": "*", "credentials": True})["valid"] is False
        reflect = validate_cors_config({"origin": True, "credentials": True})
        assert reflect["valid"] is False
        assert "origin: true reflects every origin while credentials are enabled" in reflect["errors"][0]
        assert validate_cors_config({"origin": ["https://app.example.com"], "credentials": True, "methods": "GET,POST"}) == {
            "valid": True, "errors": [], "warnings": [],
        }

    def test_cors_4_malformed_values_never_raise(self, production):
        cases = [
            {"allowed_origins": "*"},
            {"allowed_origins": [re.compile(r"example\.com$")]},
            {"allowed_origins": [re.compile(rb"^https://example\.com$")]},
            {"allowed_origins": [True]},
            {"allowed_origins": [None, 1, {}, [], object()]},
            {"allowed_origins": ["https://example.com"], "exposed_headers": [None]},
            {"allowed_origins": 42},
            {"allowed_origins": lambda origin: True},
            {"allowed_origins": {"https://example.com"}},
            {"allowed_origins": ["https://example.com"], "allowed_methods": {}, "allowed_headers": 3, "max_age": {}},
            {1: "x", None: "y", ("a",): "z"},
            "text",
            42,
            [],
            object(),
        ]
        for config in cases:
            validation = validate_cors_config(config)
            assert isinstance(validation["valid"], bool)
            resolve_cors_headers("https://example.com", config)
        assert validate_cors_config({"allowed_origins": "*"})["valid"] is False
        assert "not anchored" in validate_cors_config({"allowed_origins": [re.compile(r"example\.com$")]})["errors"][0]
        assert validate_cors_config({"allowed_origins": [True]})["errors"] == [
            "allowed_origins[0] must be a string or a regular expression."
        ]
        assert validate_cors_config({"allowed_origins": ["https://example.com"], "exposed_headers": [None]})["errors"] == [
            "exposed_headers[0] must be a string."
        ]
        assert validate_cors_config({1: "x"})["warnings"][0] == "An unrecognised CORS option is ignored; check the spelling."

    def test_python_anchors_are_recognised_in_patterns(self, production):
        anchored = re.compile(r"\Ahttps://[a-z0-9-]+\.example\.com\Z")
        assert validate_cors_config({"allowed_origins": [anchored]})["valid"] is True
        assert resolve_cors_headers("https://shop.example.com", {"allowed_origins": [anchored]}) is not None
        assert resolve_cors_headers("https://shop.example.com.evil.com", {"allowed_origins": [anchored]}) is None

    def test_cors_7_rejects_non_hostnames_and_out_of_range_ports(self):
        result = validate_cors_config({"allowed_origins": ["https://...", "https://-", "http://a..b:99999999", "*..", "*.-"]})
        assert len(result["errors"]) == 5

    def test_g_27_rejects_trailing_newline_and_accepts_both_spellings(self):
        # Python'un `$` çapası sondaki satır sonundan önce de eşleşir; eski doğrulayıcı bunu kabul ediyordu.
        assert validate_cors_config({"allowed_origins": ["https://example.com\n"]})["errors"] == [
            "allowed_origins[0] must not contain whitespace or control characters."
        ]
        assert validate_cors_config({"allowedOrigins": ["https://example.com\n"]})["errors"] == [
            "allowedOrigins[0] must not contain whitespace or control characters."
        ]

    def test_p_44_camel_case_keys_are_understood_and_unknown_keys_reported(self, production):
        # Denetimdeki örnek: eskiden bu yapılandırma `valid: True` dönüyordu.
        result = validate_cors_config({"allowedOrigins": ["*"], "allowCredentials": True, "allowedMethods": ["TRACE"]})
        assert result["valid"] is False
        assert len(result["errors"]) == 2
        unknown = validate_cors_config({"orgins": ["*"], "allowed_origins": ["https://example.com"]})
        assert unknown["warnings"] == ['Unknown CORS option "orgins" is ignored; check the spelling.']
        with pytest.raises(VibeShieldCorsError):
            enforce_cors_policy({"allowedOrigins": ["*"], "allowCredentials": True, "allowedMethods": ["TRACE"]})

    def test_explicit_production_override(self, environment):
        environment(PYTHON_ENV="development")
        assert validate_cors_config({"allowed_origins": ["*"]}, production=True)["valid"] is False
        environment(PYTHON_ENV="production")
        assert validate_cors_config({"allowed_origins": ["*"]}, production=False)["valid"] is True

    def test_pattern_inspection_is_linear(self):
        hostile = re.compile("^https://" + "(a+)+" * 50 + r"\.example\.com$")
        started = time.perf_counter()
        validate_cors_config({"allowed_origins": [hostile, re.compile("^" + "a" * 100_000 + "$")]})
        assert time.perf_counter() - started < 1.0


# ==========================================
# 2. CORS SECURITY ENFORCEMENT TESTS
# ==========================================
@pytest.mark.usefixtures("development")
class TestCorsSecurityEnforcement:
    def test_enforce_returns_tracking_id_with_prefix(self):
        result = enforce_cors_policy({"allowed_origins": ["https://example.com"]})
        assert TRACKING_ID.match(result["tracking_id"])

    def test_cors_8_tracking_id_is_fixed_length_and_from_a_csprng(self, monkeypatch):
        import random
        import secrets

        def forbidden(*args, **kwargs):
            raise AssertionError("tracking IDs must not use the random module")

        monkeypatch.setattr(random, "choices", forbidden)
        monkeypatch.setattr(random, "random", forbidden)
        calls = []
        original = secrets.token_bytes
        monkeypatch.setattr(secrets, "token_bytes", lambda size: calls.append(size) or original(size))
        ids = {enforce_cors_policy({"allowed_origins": ["https://example.com"]})["tracking_id"] for _ in range(2000)}
        assert len(ids) == 2000
        assert all(TRACKING_ID.match(tracking_id) for tracking_id in ids)
        assert calls == [5] * 2000

    def test_enforce_blocks_invalid_config(self):
        result = enforce_cors_policy({"allowed_origins": ["*"], "allow_credentials": True})
        assert result["allowed"] is False
        assert TRACKING_ID.match(result["tracking_id"])
        assert result["validation"]["valid"] is False

    def test_enforce_allows_valid_config(self):
        result = enforce_cors_policy({
            "allowed_origins": ["https://example.com"],
            "allowed_methods": ["GET", "POST"],
            "allow_credentials": True,
            "max_age": 3600,
        })
        assert result["allowed"] is True
        assert result["validation"]["valid"] is True

    def test_enforce_logs_errors_in_dev(self, caplog):
        with caplog.at_level("ERROR", logger="VibeShield"):
            result = enforce_cors_policy({"allowed_origins": ["*"], "allow_credentials": True})
        assert [record.getMessage() for record in caplog.records] == [
            f'[VibeShield] [{result["tracking_id"]}] CORS error: Wildcard origin "*" allows every origin while credentials '
            "are enabled; any website could make authenticated requests. List explicit origins."
        ]

    # Replaced expectation: in production an invalid configuration used to be logged and returned
    # as `allowed: False`, which callers could ignore. It now raises (design decision 3).
    def test_enforce_refuses_invalid_config_in_production(self, production, caplog):
        with caplog.at_level("ERROR", logger="VibeShield"), pytest.raises(VibeShieldCorsError) as raised:
            enforce_cors_policy({"allowed_origins": ["*"], "allow_credentials": True})
        error = raised.value
        assert TRACKING_ID.match(error.tracking_id)
        assert len(error.errors) == 1
        assert str(error) == f"CORS configuration rejected ({error.tracking_id}): 1 security error(s)."
        assert error.tracking_id in caplog.text

    # P-39: paketi içe aktarmak logger seviyesini değiştirmediği için uyarılar artık kaybolmaz.
    def test_enforce_logs_warnings_in_dev(self, caplog):
        with caplog.at_level("WARNING", logger="VibeShield"):
            result = enforce_cors_policy({"allowed_origins": ["*"]})
        assert [record.getMessage() for record in caplog.records] == [
            f'[VibeShield] [{result["tracking_id"]}] CORS warning: Wildcard origin "*" allows every origin. '
            "This is tolerated outside production only."
        ]

    def test_wildcard_subdomain_support(self):
        result = validate_cors_config({
            "allowed_origins": ["https://example.com", "*.example.com"],
        })
        assert result["valid"] is True
        assert result["errors"] == []

    def test_invalid_wildcard_subdomain_support(self):
        result = validate_cors_config({
            "allowed_origins": ["*example.com"],
        })
        assert result["valid"] is False
        assert "must start with http:// or https://" in result["errors"][0]


# ==========================================
# 3. RUNTIME RESOLUTION (R5: the README says CORS is "blocked", so something must decide per request)
# ==========================================
class TestResolveCorsHeaders:
    CONFIG = {
        "allowed_origins": ["https://app.example.com", "https://*.tenant.example.org"],
        "allow_credentials": False,
        "allowed_methods": ["GET", "POST"],
        "allowed_headers": ["Content-Type"],
        "max_age": 600,
    }

    def test_returns_headers_for_an_allowed_origin_and_none_otherwise(self):
        assert resolve_cors_headers("https://app.example.com", self.CONFIG, production=True) == {
            "Access-Control-Allow-Origin": "https://app.example.com",
            "Vary": "Origin",
        }
        assert resolve_cors_headers("https://evil.example", self.CONFIG, production=True) is None
        assert resolve_cors_headers(None, self.CONFIG, production=True) is None

    @pytest.mark.parametrize("origin", [
        "https://app.example.com.evil.com",
        "https://evilapp.example.com",
        "https://evil.com/https://app.example.com",
        "https://app.example.com@evil.com",
        "https://eviltenant.example.org",
        "https://x.tenant.example.org.evil.com",
        "https://tenant.example.org",
        "http://x.tenant.example.org",
        "https://app.example.com\n",
        "https://app.example.com\r\nSet-Cookie: a=b",
    ])
    def test_never_matches_by_substring_or_suffix(self, origin):
        assert resolve_cors_headers(origin, self.CONFIG, production=True) is None

    def test_wildcard_subdomain_matches_on_the_parsed_host(self):
        assert resolve_cors_headers("https://x.tenant.example.org", self.CONFIG, production=True) is not None

    def test_never_emits_an_injected_header_value(self):
        config = {**self.CONFIG, "allowed_headers": ["X-A\r\nX-B: 1"]}
        assert resolve_cors_headers("https://app.example.com", config, production=True, preflight=True) is None

    def test_adds_preflight_headers_only_when_asked(self):
        assert resolve_cors_headers("https://app.example.com", self.CONFIG, production=True, preflight=True) == {
            "Access-Control-Allow-Origin": "https://app.example.com",
            "Vary": "Origin",
            "Access-Control-Allow-Methods": "GET, POST",
            "Access-Control-Allow-Headers": "content-type",
            "Access-Control-Max-Age": "600",
        }

    def test_invalid_configuration_never_yields_headers(self):
        invalid = {"allowed_origins": ["https://app.example.com", "*"], "allow_credentials": True}
        assert resolve_cors_headers("https://app.example.com", invalid, production=False) is None

    def test_works_inside_a_fastapi_application(self):
        from fastapi import FastAPI, Request, Response
        from fastapi.testclient import TestClient

        app = FastAPI()

        @app.get("/data")
        def data(request: Request, response: Response):
            headers = resolve_cors_headers(request.headers.get("origin"), self.CONFIG, production=True)
            response.headers.update(headers or {})
            return {"ok": True}

        client = TestClient(app)
        allowed = client.get("/data", headers={"Origin": "https://app.example.com"})
        assert allowed.headers["access-control-allow-origin"] == "https://app.example.com"
        assert allowed.headers["vary"] == "Origin"
        refused = client.get("/data", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in refused.headers

    def test_works_inside_a_flask_application(self):
        from flask import Flask, jsonify, request

        app = Flask(__name__)

        @app.route("/data", methods=["GET", "OPTIONS"])
        def data():
            response = jsonify(ok=True)
            headers = resolve_cors_headers(
                request.headers.get("Origin"), self.CONFIG, production=True, preflight=request.method == "OPTIONS"
            )
            response.headers.update(headers or {})
            return response

        client = app.test_client()
        preflight = client.open("/data", method="OPTIONS", headers={"Origin": "https://shop.tenant.example.org"})
        assert preflight.headers["Access-Control-Allow-Origin"] == "https://shop.tenant.example.org"
        assert preflight.headers["Access-Control-Allow-Methods"] == "GET, POST"
        refused = client.get("/data", headers={"Origin": "https://shop.tenant.example.org.evil.com"})
        assert "Access-Control-Allow-Origin" not in refused.headers
