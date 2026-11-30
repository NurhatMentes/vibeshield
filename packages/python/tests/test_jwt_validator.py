"""
VibeShield JWT secret validator and guard tests (Python).

The shared cases live in test-vectors/jwt-secret.json and are asserted by the
TypeScript suite as well.
"""

import base64
import hashlib
import json
import logging
import os
import random
import time
import uuid
from pathlib import Path

import pytest

from vibeshield.core.auth.jwt_validator import (
    DEFAULT_SECRET_WORDS,
    FILLER_WORDS,
    JWT_SECRET_MESSAGES,
    validate_jwt_secret,
)
from vibeshield.core.auth.jwt_security import (
    VibeShieldJwtSecurityError,
    enforce_jwt_security,
    reset_jwt_security_notices,
)
from vibeshield.core.errors.environment import ENVIRONMENT_VARIABLES, is_production_environment

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "jwt-secret.json").read_text(encoding="utf-8")
)

STRONG_SECRET = "q83vZ1mXh0F7yT2cKp9LdRw4sNb6JgUeAoPiVtYx5Hk="


def _secret_of(case):
    if case.get("secretAbsent"):
        return None
    if "secretHex" in case:
        return bytes.fromhex(case["secretHex"])
    return case["secret"]


def _expected(case):
    expected = dict(case["expected"])
    expected["estimated_bits"] = expected.pop("estimatedBits")
    return expected


def _sha256_of_words(words):
    return hashlib.sha256("\n".join(sorted(words)).encode("utf-8")).hexdigest()


RANDOM_FORMATS = {
    "base64(32 bytes)": lambda rnd: base64.b64encode(rnd(32)).decode("ascii"),
    "base64(48 bytes)": lambda rnd: base64.b64encode(rnd(48)).decode("ascii"),
    "hex(32 bytes)": lambda rnd: rnd(32).hex(),
    "hex(64 bytes)": lambda rnd: rnd(64).hex(),
    "UUIDv4 pair": lambda rnd: str(uuid.UUID(bytes=rnd(16), version=4)) + str(uuid.UUID(bytes=rnd(16), version=4)),
    "base64url(32 bytes)": lambda rnd: base64.urlsafe_b64encode(rnd(32)).decode("ascii").rstrip("="),
}


class TestSharedVectors:
    @pytest.mark.parametrize("case", VECTORS["cases"], ids=[case["name"] for case in VECTORS["cases"]])
    def test_case(self, case):
        result = validate_jwt_secret(_secret_of(case))
        assert result == _expected(case)
        assert result["valid"] is case["accept"]

    def test_word_lists_match_the_pinned_hashes(self):
        assert _sha256_of_words(DEFAULT_SECRET_WORDS) == VECTORS["wordLists"]["defaultSecretWordsSha256"]
        assert _sha256_of_words(FILLER_WORDS) == VECTORS["wordLists"]["fillerWordsSha256"]


class TestRandomSecretsAreAccepted:
    """JWT-1, P-30, R19, T8."""

    @pytest.mark.parametrize("index,name", list(enumerate(RANDOM_FORMATS)), ids=list(RANDOM_FORMATS))
    def test_accepts_5000_seeded_secrets(self, index, name):
        # Sabit tohum: başarısız bir örnek yeniden üretilebilir.
        rnd = random.Random(20261130 + index).randbytes
        rejected = []
        for i in range(5000):
            result = validate_jwt_secret(RANDOM_FORMATS[name](rnd))
            if not result["valid"]:
                rejected.append((i, result["errors"]))
        assert rejected == []

    def test_accepts_fresh_csprng_output_as_text_and_bytes(self):
        for generate in RANDOM_FORMATS.values():
            for _ in range(200):
                assert validate_jwt_secret(generate(os.urandom))["valid"] is True
        for _ in range(200):
            assert validate_jwt_secret(os.urandom(32)) == {
                "valid": True,
                "errors": [],
                "warnings": [],
                "estimated_bits": 256,
            }

    def test_the_documented_fix_passes_without_warnings(self):
        result = validate_jwt_secret(base64.b64encode(os.urandom(48)).decode("ascii"))
        assert result["valid"] is True
        assert result["warnings"] == []

    def test_no_default_word_can_occur_in_a_hex_string(self):
        hex_digits = set("0123456789abcdef")
        assert [word for word in DEFAULT_SECRET_WORDS if set(word) <= hex_digits] == []


class TestHumanMadeSecretsAreRejected:
    """JWT-2, JWT-3."""

    def test_rejects_every_secret_of_the_fixed_list(self):
        human = [case for case in VECTORS["cases"] if case.get("group") == "human"]
        assert len(human) >= 60
        assert [case["name"] for case in human if validate_jwt_secret(case["secret"])["valid"]] == []

    @pytest.mark.parametrize("secret", [
        "your-256-bit-secret",
        "Secret-JWT-key-2025",
        "changeme-jwt-2025!",
        "thisIsMyJwtSecretKey",
        "1q2w3e4r5t6y7u8i",
        "keyboard-cat-2025",
        "abdfhjlnprtv",
        "secret",
        "123456",
        "ChangeMe",
        "jwt_secret",
        "password",
        "aaaaaaaaaa",
        "1111111111",
        "abcabcabcabc",
    ])
    def test_rejects_audit_examples_and_classic_weak_values(self, secret):
        assert validate_jwt_secret(secret)["valid"] is False

    def test_requires_32_bytes(self):
        result = validate_jwt_secret("aZ3$kP9!mQxT")
        assert result["valid"] is False
        assert JWT_SECRET_MESSAGES["too_short"] in result["errors"]

    def test_rejects_long_secrets_built_from_default_words(self):
        result = validate_jwt_secret("super-secret-jwt-key-change-me-in-production")
        assert result["errors"] == [JWT_SECRET_MESSAGES["default_value"]]


class TestBasics:
    def test_reject_none_secret(self):
        result = validate_jwt_secret(None)
        assert result["valid"] is False
        assert any("undefined" in e for e in result["errors"])

    def test_reject_empty_string_secret(self):
        result = validate_jwt_secret("")
        assert result["valid"] is False
        assert any("empty" in e for e in result["errors"])

    def test_reject_whitespace_only_secret(self):
        result = validate_jwt_secret("     ")
        assert result["valid"] is False
        assert any("empty" in e or "whitespace" in e for e in result["errors"])

    def test_reject_all_digit_secret(self):
        result = validate_jwt_secret("83920174650219384756102938475610")
        assert result["errors"] == [JWT_SECRET_MESSAGES["low_strength"]]

    def test_accept_strong_secret(self):
        result = validate_jwt_secret("aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%")
        assert result["valid"] is True
        assert result["errors"] == []

    def test_accept_unicode_secret(self):
        assert validate_jwt_secret("şğüöçıİĞÜÖÇŞ∂ƒ©˙∆˚¬…æ≈")["valid"] is True


class TestInputTypes:
    """JWT-4."""

    def test_accepts_bytes_bytearray_and_memoryview(self):
        raw = os.urandom(32)
        assert validate_jwt_secret(raw)["valid"] is True
        assert validate_jwt_secret(bytearray(raw))["valid"] is True
        assert validate_jwt_secret(memoryview(raw))["valid"] is True

    def test_text_secret_as_bytes_gets_the_same_checks(self):
        text = "super-secret-jwt-key-change-me-in-production"
        assert validate_jwt_secret(text.encode()) == validate_jwt_secret(text)

    @pytest.mark.parametrize("value", [
        12345678901234567890, True, 1.5, [STRONG_SECRET], {"secret": STRONG_SECRET}, (STRONG_SECRET,),
        {STRONG_SECRET}, object(), lambda: STRONG_SECRET,
    ])
    def test_unsupported_type_is_a_validation_error(self, value):
        assert validate_jwt_secret(value) == {
            "valid": False,
            "errors": [JWT_SECRET_MESSAGES["unsupported_type"]],
            "warnings": [],
            "estimated_bits": 0,
        }

    def test_lone_surrogate_does_not_raise(self):
        assert validate_jwt_secret("\ud800" * 40)["valid"] is False


class TestEstimatedStrength:
    def test_reports_length_times_log2_pool(self):
        import math

        hex_secret = "9f2c4e7a1b8d3f60c5e2a7b4d9f1038e6c2b5a7d4e9f1c3b8a6d0e2f5c7b9a14"
        assert validate_jwt_secret(hex_secret)["estimated_bits"] == math.floor(64 * math.log2(36))
        assert validate_jwt_secret(STRONG_SECRET)["estimated_bits"] == math.floor(44 * math.log2(95))

    def test_fullwidth_digits_are_not_ascii_digits(self):
        """G-37: no extra 'only digits' verdict from Unicode-aware \\d."""
        result = validate_jwt_secret("１２３４５６７８９０１２３４５６７８９０")
        assert result["errors"] == [JWT_SECRET_MESSAGES["repeated_unit"]]


class TestMessagesNeverContainTheSecret:
    """JWT-5."""

    @pytest.mark.parametrize("secret", [
        "Super_Secret", "your_secret_here", "changeme", "my-Unique-Marker-Zq7 secret key",
        "qwertyuiopasdfghjklzxcvbnm1234567890",
    ])
    def test_not_in_errors_or_warnings(self, secret):
        text = json.dumps(validate_jwt_secret(secret)).lower()
        assert secret.lower() not in text
        assert "".join(ch for ch in secret.lower() if ch.isalnum()) not in text
        assert "marker" not in text

    def test_only_fixed_messages(self):
        allowed = set(JWT_SECRET_MESSAGES.values())
        for case in VECTORS["cases"]:
            for message in case["expected"]["errors"] + case["expected"]["warnings"]:
                assert message in allowed


class TestLinearTime:
    """JWT-6."""

    def test_over_long_input_is_rejected_without_analysis(self):
        all_distinct = "".join(chr(0x4E00 + (i % 20000)) for i in range(1_000_000))
        started = time.perf_counter()
        assert validate_jwt_secret(all_distinct)["errors"] == [JWT_SECRET_MESSAGES["too_long"]]
        assert validate_jwt_secret("a" * 1_000_000)["errors"] == [JWT_SECRET_MESSAGES["too_long"]]
        assert validate_jwt_secret(bytes(1_000_000))["errors"] == [JWT_SECRET_MESSAGES["too_long"]]
        assert time.perf_counter() - started < 0.05

    def test_hostile_input_at_the_cap_is_fast(self):
        hostile = [
            "".join(chr(0x4E00 + i) for i in range(4096)),
            "ab" * 2048,
            "a" * 4095 + "b",
            "secret" * 682,
            "abcdefghijklmnopqrstuvwxyz" * 157,
        ]
        started = time.perf_counter()
        verdicts = [validate_jwt_secret(secret)["valid"] for secret in hostile]
        assert time.perf_counter() - started < 1.0
        # Hepsi farklı 4096 karakter gerçekten güçlüdür; diğerleri reddedilir.
        assert verdicts == [True, False, False, False, False]


class TestIsProductionEnvironment:
    @pytest.mark.parametrize("case", VECTORS["environment"], ids=[json.dumps(c["env"]) for c in VECTORS["environment"]])
    def test_shared_cases(self, case):
        assert is_production_environment(case["env"]) is case["production"]

    def test_unset_is_production(self):
        assert is_production_environment({}) is True

    def test_reads_the_process_environment(self, monkeypatch):
        for name in ENVIRONMENT_VARIABLES:
            monkeypatch.delenv(name, raising=False)
        assert is_production_environment() is True
        monkeypatch.setenv("PYTHON_ENV", "Development")
        assert is_production_environment() is False
        monkeypatch.setenv("NODE_ENV", "production")
        assert is_production_environment() is True


# ══════════════════════════════════════════════════════════════════════════
# JWT Security Guard
# ══════════════════════════════════════════════════════════════════════════

def _set_environment(monkeypatch, value):
    for name in ENVIRONMENT_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.delenv("FLASK_ENV", raising=False)
    if value is not None:
        monkeypatch.setenv("PYTHON_ENV", value)


@pytest.fixture(autouse=True)
def _development_by_default(monkeypatch):
    _set_environment(monkeypatch, "test")
    reset_jwt_security_notices()


class TestJwtSecurityGuardDevelopment:
    def test_block_insecure_secret(self):
        result = enforce_jwt_security("secret")
        assert result["allowed"] is False
        assert result["tracking_id"].startswith("VS-JWT-")
        assert result["validation"]["valid"] is False

    def test_allow_strong_secret(self, caplog):
        with caplog.at_level(logging.DEBUG, logger="VibeShield"):
            result = enforce_jwt_security(STRONG_SECRET)
        assert result["allowed"] is True
        assert result["tracking_id"].startswith("VS-JWT-")
        assert caplog.records == []

    def test_reports_the_failure_once_per_process(self, caplog):
        with caplog.at_level(logging.ERROR, logger="VibeShield"):
            enforce_jwt_security("weak")
            first = len(caplog.records)
            assert first > 0
            assert JWT_SECRET_MESSAGES["too_short"] in caplog.text
            enforce_jwt_security("weak")
            enforce_jwt_security("another weak one")
            assert len(caplog.records) == first

    def test_raises_when_throw_on_insecure_is_true(self):
        with pytest.raises(VibeShieldJwtSecurityError):
            enforce_jwt_security("secret", throw_on_insecure=True)

    def test_warns_once_about_a_valid_secret_below_256_bits(self, caplog):
        with caplog.at_level(logging.WARNING, logger="VibeShield"):
            assert enforce_jwt_security("aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%")["allowed"] is True
            count = len(caplog.records)
            assert count > 0
            enforce_jwt_security("aB3$xYz!qW8#mL2@pQ7&nK4*jR9^tF1%")
            assert len(caplog.records) == count


class TestJwtSecurityGuardProduction:
    """JWT-8, T8."""

    @pytest.mark.parametrize("value", ["production", "Production", "PRODUCTION", None, "staging", ""])
    def test_raises_for_an_insecure_secret(self, monkeypatch, value):
        _set_environment(monkeypatch, value)
        with pytest.raises(VibeShieldJwtSecurityError) as info:
            enforce_jwt_security("secret")
        assert info.value.tracking_id.startswith("VS-JWT-")
        assert info.value.errors
        assert info.value.tracking_id in str(info.value)

    def test_flask_env_alone_does_not_switch_to_development(self, monkeypatch):
        _set_environment(monkeypatch, None)
        monkeypatch.setenv("FLASK_ENV", "development")
        with pytest.raises(VibeShieldJwtSecurityError):
            enforce_jwt_security("secret")

    @pytest.mark.parametrize("secret", [None, 42, {}, "short", b"short"])
    def test_raises_for_missing_wrong_type_and_short_secrets(self, monkeypatch, secret):
        _set_environment(monkeypatch, "production")
        with pytest.raises(VibeShieldJwtSecurityError):
            enforce_jwt_security(secret)

    def test_returns_not_allowed_when_throw_on_insecure_is_false(self, monkeypatch):
        _set_environment(monkeypatch, "production")
        result = enforce_jwt_security("secret", throw_on_insecure=False)
        assert result["allowed"] is False
        assert result["validation"]["valid"] is False

    def test_allows_random_secrets_without_logging(self, monkeypatch, caplog):
        _set_environment(monkeypatch, "production")
        with caplog.at_level(logging.DEBUG, logger="VibeShield"):
            assert enforce_jwt_security(base64.b64encode(os.urandom(48)).decode())["allowed"] is True
            assert enforce_jwt_security(os.urandom(32).hex())["allowed"] is True
            assert enforce_jwt_security(os.urandom(32))["allowed"] is True
        assert caplog.records == []

    def test_logs_one_generic_line_per_failure(self, monkeypatch, caplog):
        _set_environment(monkeypatch, "production")
        with caplog.at_level(logging.ERROR, logger="VibeShield"):
            for _ in range(2):
                with pytest.raises(VibeShieldJwtSecurityError):
                    enforce_jwt_security("secret")
        assert len(caplog.records) == 2
        assert "JWT security check FAILED" in caplog.records[0].getMessage()
        assert "VS-JWT-" in caplog.records[0].getMessage()


class TestSecretNeverLeaks:
    """JWT-5."""

    @pytest.mark.parametrize("environment", ["test", "Production", "production", None])
    @pytest.mark.parametrize("secret", ["Super_Secret", "your_secret_here", "MyUniqueMarkerZq7-secret", "changeme"])
    def test_not_in_logs_results_or_errors(self, monkeypatch, caplog, environment, secret):
        _set_environment(monkeypatch, environment)
        reset_jwt_security_notices()
        with caplog.at_level(logging.DEBUG, logger="VibeShield"):
            try:
                output = json.dumps(enforce_jwt_security(secret))
            except VibeShieldJwtSecurityError as error:
                output = f"{error}\n{error.errors!r}\n{error.args!r}"
        everything = (output + "\n" + caplog.text).lower()
        assert secret.lower() not in everything
        assert "marker" not in everything
        assert "super_secret" not in everything


class TestOptionsAreValidated:
    @pytest.mark.parametrize("value", ["yes", 1, 0, [], {}])
    def test_throw_on_insecure_must_be_bool(self, value):
        with pytest.raises(TypeError):
            enforce_jwt_security(STRONG_SECRET, throw_on_insecure=value)
