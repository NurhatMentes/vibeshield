import json
import re
import time
from pathlib import Path

import pytest

from vibeshield import VibeShieldSchemaError, assert_valid_schema, validate_query_pairs, validate_schema
from vibeshield.core.validation.formats import is_date, is_email, is_ipv4, is_ipv6, is_phone, is_url, is_uuid
from vibeshield.core.validation.request_validation import is_json_content_type, pairs_to_record, parse_json_strict
from vibeshield.core.validation.validation import validate_payload

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "schema-validator.json").read_text(encoding="utf-8")
)["cases"]


def elapsed_ms(func) -> float:
    start = time.perf_counter()
    func()
    return (time.perf_counter() - start) * 1000


def is_valid(rule, value) -> bool:
    return validate_schema({"v": value}, {"v": rule})["valid"]


# ---------------------------------------------------------------------------
# Shared vectors: parity with the TypeScript implementation (G-12 … G-15)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", VECTORS, ids=lambda case: f"{case['kind']}: {case['name']}"[:80])
def test_shared_vectors_match_typescript(case):
    if case["kind"] == "schema":
        result = validate_schema(case["data"], case["schema"], case.get("options"))
    else:
        result = validate_query_pairs([tuple(pair) for pair in case["pairs"]], case["schema"])
    expected = case["expected"]
    assert result["valid"] is expected["valid"]
    assert result["errors"] == expected["errors"]
    assert _same_json_value(result["sanitized_data"], expected.get("sanitizedData"))


def _same_json_value(actual, expected) -> bool:
    """Katı karşılaştırma: `1.0` ile `1` aynı JSON sayısıdır, ama `True == 1` kabul edilmez."""
    if isinstance(actual, bool) or isinstance(expected, bool):
        return actual is expected
    if isinstance(actual, dict):
        return isinstance(expected, dict) and actual.keys() == expected.keys() and all(
            _same_json_value(actual[key], expected[key]) for key in actual
        )
    if isinstance(actual, list):
        return isinstance(expected, list) and len(actual) == len(expected) and all(
            _same_json_value(a, b) for a, b in zip(actual, expected)
        )
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return actual == expected
    return type(actual) is type(expected) and actual == expected


def test_vectors_cover_every_format():
    names = [case["name"] for case in VECTORS]
    for name in ("email", "uuid", "url", "ipv4", "ipv6", "date", "phone"):
        assert any(n.startswith(f"{name} accepts") for n in names)
        assert any(n.startswith(f"{name} rejects") for n in names)


# ---------------------------------------------------------------------------
# P-23: a trailing newline never passes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fmt,value", [
    ("email", "a@b.co"), ("ipv4", "1.2.3.4"), ("phone", "+12345678901"),
    ("uuid", "123e4567-e89b-12d3-a456-426614174000"), ("date", "2023-01-01"), ("ipv6", "::1"), ("url", "https://a.com"),
])
def test_formats_reject_a_trailing_newline(fmt, value):
    rule = {"type": "string", "format": fmt}
    assert is_valid(rule, value) is True
    for suffix in ("\n", "\r\n", "\x00", " "):
        assert is_valid(rule, value + suffix) is False


@pytest.mark.parametrize("pattern", [r"^[a-z]+$", re.compile(r"^[a-z]+$"), r"^(?:[a-z]+)$", re.compile(r"^[A-Z]+$", re.IGNORECASE)])
def test_pattern_dollar_does_not_accept_a_trailing_newline(pattern):
    rule = {"type": "string", "pattern": pattern}
    assert is_valid(rule, "abc") is True
    assert is_valid(rule, "abc\n") is False


def test_pattern_dollar_keeps_its_meaning_where_it_is_literal_or_multiline():
    assert is_valid({"type": "string", "pattern": r"^\$[0-9]+$"}, "$15") is True
    assert is_valid({"type": "string", "pattern": r"^[$€][0-9]+$"}, "$15") is True
    assert is_valid({"type": "string", "pattern": re.compile(r"^b$", re.MULTILINE)}, "a\nb\nc") is True
    assert is_valid({"type": "string", "pattern": r"(?m)^b$"}, "a\nb\nc") is True
    assert is_valid({"type": "string", "pattern": r"[0-9]"}, "ab1cd") is True


def test_ascii_only_digits_in_formats():
    assert is_ipv4("1.2.3.４") is False
    assert is_phone("+1234567890١") is False
    assert is_date("２０２３-01-01") is False


# ---------------------------------------------------------------------------
# P-51 / A23: fail closed on an unenforceable schema
# ---------------------------------------------------------------------------

INVALID_SCHEMAS = {
    "unknown type": {"v": {"type": "integer"}},
    "missing type": {"v": {"required": True}},
    "type is not a string": {"v": {"type": ["string"]}},
    "unknown format": {"v": {"type": "string", "format": "hostname"}},
    "misspelled rule": {"v": {"type": "string", "requried": True}},
    "min on object": {"v": {"type": "object", "min": 1}},
    "format on number": {"v": {"type": "number", "format": "email"}},
    "schema on string": {"v": {"type": "string", "schema": {}}},
    "element_schema on object": {"v": {"type": "object", "element_schema": {"type": "string"}}},
    "non-numeric min": {"v": {"type": "string", "min": "3"}},
    "boolean max": {"v": {"type": "number", "max": True}},
    "nan max": {"v": {"type": "number", "max": float("nan")}},
    "enum that is not a list": {"v": {"type": "string", "enum": "admin"}},
    "enum with a dict": {"v": {"type": "string", "enum": [{}]}},
    "invalid pattern": {"v": {"type": "string", "pattern": "("}},
    "bytes pattern": {"v": {"type": "string", "pattern": re.compile(b"a")}},
    "pattern that is not a pattern": {"v": {"type": "string", "pattern": 5}},
    "non-boolean required": {"v": {"type": "string", "required": "yes"}},
    "nested unknown type": {"o": {"type": "object", "schema": {"v": {"type": "int"}}}},
    "unknown element type": {"a": {"type": "array", "elementSchema": {"type": "any"}}},
    "rule that is not a dict": {"v": "string"},
}


@pytest.mark.parametrize("schema", INVALID_SCHEMAS.values(), ids=INVALID_SCHEMAS.keys())
def test_unenforceable_schema_raises(schema):
    with pytest.raises(VibeShieldSchemaError):
        validate_schema({"v": "not a number"}, schema)
    with pytest.raises(VibeShieldSchemaError):
        assert_valid_schema(schema)


def test_schema_must_be_a_dict():
    for schema in (None, [], "x"):
        with pytest.raises(VibeShieldSchemaError):
            validate_schema({}, schema)


def test_every_documented_rule_is_accepted_in_both_spellings():
    assert_valid_schema({
        "s": {"type": "string", "required": True, "allowNull": True, "trim": True, "min": 1, "max": 5,
              "format": "email", "pattern": "a", "enum": ["a"]},
        "n": {"type": "number", "min": 0, "max": 1.5, "enum": [0, 1], "allow_null": True},
        "b": {"type": "boolean", "enum": [True]},
        "o": {"type": "object", "schema": {"x": {"type": "string"}}},
        "a": {"type": "array", "min": 0, "max": 2, "element_schema": {"type": "number"}},
        "a2": {"type": "array", "elementSchema": {"type": "number"}},
        "optional_rule": {"type": "string", "min": None},
    })


def test_enum_is_strict_about_booleans_and_numbers():
    assert is_valid({"type": "boolean", "enum": [1]}, True) is False
    assert is_valid({"type": "number", "enum": [True]}, 1) is False
    assert is_valid({"type": "number", "enum": [1]}, 1.0) is True
    assert is_valid({"type": "number", "enum": [1.5]}, 1.5) is True
    assert is_valid({"type": "string", "enum": [1]}, "1") is False
    assert is_valid({"type": "boolean", "enum": [False]}, False) is True


def test_messages_use_json_type_names():
    def message(rule, value):
        return validate_schema({"v": value}, {"v": rule})["errors"][0]["message"]

    assert message({"type": "string"}, True) == "Expected type string, got boolean"
    assert message({"type": "string"}, 1.5) == "Expected type string, got number"
    assert message({"type": "number"}, "1") == "Expected type number, got string"
    assert message({"type": "number"}, True) == "Expected type number, got boolean"
    assert message({"type": "number"}, float("nan")) == "Expected type number, got NaN"
    assert message({"type": "number"}, float("inf")) == "Expected type number, got Infinity"
    assert message({"type": "number"}, float("-inf")) == "Expected type number, got -Infinity"
    assert message({"type": "object"}, [1]) == "Expected type object, got array"
    assert message({"type": "array"}, {"a": 1}) == "Expected type array, got object"
    assert message({"type": "number", "min": 1.0}, 0) == "Value must be at least 1"
    assert message({"type": "number", "max": 2.5}, 3) == "Value must be at most 2.5"
    assert message({"type": "boolean", "enum": [True]}, False) == "Value must be one of: [true]"
    assert validate_schema([], {})["errors"] == [{"field": "", "message": "Root data must be an object"}]


# ---------------------------------------------------------------------------
# A15: errors never echo submitted values
# ---------------------------------------------------------------------------

def test_errors_carry_field_and_message_only():
    result = validate_schema(
        {"password": "hunter2", "ssn": "123-45-6789", "role": "root", "extra": "top-secret-token", "n": "4111111111111111"},
        {"password": {"type": "string", "min": 12}, "ssn": {"type": "string", "pattern": r"^\d{9}$"},
         "role": {"type": "string", "enum": ["user"]}, "n": {"type": "number"}},
    )
    assert result["valid"] is False and len(result["errors"]) == 5
    assert all(set(error) <= {"field", "message", "expected"} for error in result["errors"])
    text = json.dumps(result)
    for secret in ("hunter2", "123-45-6789", "root", "top-secret-token", "4111111111111111", r"\d{9}"):
        assert secret not in text


# ---------------------------------------------------------------------------
# Value edge cases
# ---------------------------------------------------------------------------

def test_required_string_cannot_be_empty_even_after_trim():
    assert is_valid({"type": "string", "required": True}, "") is False
    assert is_valid({"type": "string", "required": True, "trim": True}, " \t  ") is False
    assert is_valid({"type": "string"}, "") is True


def test_trim_matches_javascript():
    result = validate_schema({"v": "﻿  x \x1f"}, {"v": {"type": "string", "trim": True}})
    # U+001F Python `strip()` tarafından kırpılır ama JavaScript `trim()` tarafından kırpılmaz.
    assert result["sanitized_data"] == {"v": "x \x1f"}


def test_freeform_values_are_deep_copied_and_depth_limited():
    data = {"o": {"a": {"b": 1}}, "l": [{"x": 1}]}
    result = validate_schema(data, {"o": {"type": "object"}, "l": {"type": "array"}})
    result["sanitized_data"]["o"]["a"]["b"] = 2
    result["sanitized_data"]["l"][0]["x"] = 2
    assert data == {"o": {"a": {"b": 1}}, "l": [{"x": 1}]}

    deep = "leaf"
    for _ in range(5000):
        deep = [deep]
    result = validate_schema({"l": deep}, {"l": {"type": "array"}})
    assert result["valid"] is False
    assert result["errors"][0]["message"] == "Nesting exceeds the maximum depth of 64"


def test_strip_mode_and_option_spellings():
    schema = {"a": {"type": "string"}}
    for options in ({"unknown_fields": "strip"}, {"unknownFields": "strip"}):
        assert validate_schema({"a": "x", "utm": "y"}, schema, options) == {"valid": True, "errors": [], "sanitized_data": {"a": "x"}}
    assert validate_schema({"a": "x", "utm": "y"}, schema)["valid"] is False


# ---------------------------------------------------------------------------
# P-28 / P-29: validate_payload is a thin wrapper over the same engine
# ---------------------------------------------------------------------------

def test_validate_payload_enforces_every_rule():
    schema = {"role": {"type": "string", "enum": ["user"]}, "id": {"type": "string", "format": "uuid"},
              "code": {"type": "string", "pattern": r"^\d+$"}}
    ok, errors = validate_payload({"role": "superadmin", "id": "not-a-uuid", "code": "zzz"}, schema)
    assert ok is False
    assert errors == {"role": "Value must be one of: [user]", "id": "Invalid uuid format", "code": "Value does not match pattern"}
    assert validate_payload({"role": "user"}, schema) == (True, None)
    assert validate_payload("x", schema) == (False, {"_root": "Root data must be an object"})
    assert validate_payload({"role": "user", "isAdmin": True}, schema)[0] is False


def test_validate_payload_email_is_linear():
    hostile = "a@" + "." * 40000 + "@"
    took = elapsed_ms(lambda: validate_payload({"v": hostile}, {"v": {"type": "string", "format": "email"}}))
    assert took < 100


# ---------------------------------------------------------------------------
# Linear time on hostile input (100 KB, < 100 ms)
# ---------------------------------------------------------------------------

SIZE = 100_000
HOSTILE = {
    "email": ["a@" + "." * SIZE + "@", "a" * SIZE + "@", "a@" + "a." * (SIZE // 2), "a@" * (SIZE // 2), "a@" + "-" * SIZE + ".com"],
    "url": ["http://" + "a." * (SIZE // 2), "http://a/" + "%" * SIZE, "http://" + "[" * SIZE, "http://" + ":" * SIZE, "https://a/" + " " * SIZE],
    "ipv4": ["1." * (SIZE // 2), "1" * SIZE],
    "ipv6": [":" * SIZE, "1:" * (SIZE // 2), "::" + "f" * SIZE],
    "uuid": ["0" * SIZE, "-" * SIZE],
    "date": ["2023-01-01T" + "1" * SIZE, "2023-01-01T10:00:00." + "9" * SIZE],
    "phone": ["+" + "1" * SIZE, "1" * SIZE + "x"],
}


@pytest.mark.parametrize("fmt,value", [(fmt, value) for fmt, values in HOSTILE.items() for value in values],
                         ids=lambda value: value[:12] if isinstance(value, str) else None)
def test_formats_are_linear_on_hostile_input(fmt, value):
    schema = {"v": {"type": "string", "format": fmt}}
    validate_schema({"v": "warm-up"}, schema)
    result = {}
    took = elapsed_ms(lambda: result.update(validate_schema({"v": value}, schema)))
    assert result["valid"] is False
    assert took < 100


def test_trim_and_pattern_rewrite_are_linear():
    assert elapsed_ms(lambda: validate_schema({"v": " " * SIZE + "x" * SIZE}, {"v": {"type": "string", "trim": True, "max": 10}})) < 100
    assert elapsed_ms(lambda: assert_valid_schema({"v": {"type": "string", "pattern": "$" * 20000 + "\\" * 20000}})) < 200


# ---------------------------------------------------------------------------
# Format spot checks (A23 / G-13) and helpers
# ---------------------------------------------------------------------------

def test_format_decisions():
    assert all(is_ipv6(v) for v in ("::1", "2001:db8::1", "fe80::1ff:fe23:4567:890a", "::ffff:10.0.0.1"))
    assert not any(is_ipv6(v) for v in ("1::2::3", ":::", "fe80::1%eth0"))
    assert is_uuid("00000000-0000-0000-0000-000000000000") and is_uuid("018f4b3c-7b1a-7c3e-8f2a-1b2c3d4e5f60")
    assert not any(is_date(v) for v in ("2023-02-30", "2023-06-31", "0000-01-01", "2023-01-01T24:00:00"))
    assert is_date("2023-01-01T10:00Z") and is_date("2024-02-29")
    assert is_url("http://a") and not any(is_url(v) for v in ("http://a b", "http://ex\x00ample.com", 'https://x.y/"><script>', "ftp://a"))
    assert not is_ipv4("010.010.010.010")
    assert is_email("o'brien@example.com") and is_email("üser@example.com")
    assert not any(is_email(v) for v in ("a@b..com", ".@..aa", "a@-.-.cc"))
    assert not is_phone("12")


def test_is_json_content_type():
    for value in ("application/json", "Application/JSON", " application/json ;charset=UTF-8", "application/vnd.api+json", "application/problem+JSON",
                  # FastAPI'nin JSON saydığı her alt tip (gevşek kural, bulgu P5)
                  "application/a+b+json", "application/*+json", "application/x y+json", "application/+json"):
        assert is_json_content_type(value) is True
    for value in ("", None, "text/json", "application/jsonp", "application/json-seq", "text/plain; application/json", "text/x+json", "application/json+xml", "application/"):
        assert is_json_content_type(value) is False


def test_pairs_to_record_keeps_every_repeated_value():
    assert pairs_to_record([("a", "1"), ("a", "2"), ("a", "3"), ("b", "")]) == {"a": ["1", "2", "3"], "b": ""}


def test_parse_json_strict():
    assert parse_json_strict(b'{"a": [1, 2.5, "x", null, true]}') == ({"a": [1, 2.5, "x", None, True]}, False)
    assert parse_json_strict(b'{"a": 1, "b": {"c": 1, "c": 2}}') == ({"a": 1, "b": {"c": 2}}, True)
    for raw in (b'{"a": NaN}', b"[Infinity]", b"[-Infinity]", b"[1e999]", b"[-1e999]", b"", b"{", b"\xff"):
        with pytest.raises(ValueError):
            parse_json_strict(raw)
