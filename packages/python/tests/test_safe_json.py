import json
import sys
import time
from pathlib import Path

import pytest

from vibeshield.core.exec.deserialization_protector import VibeShieldDeserializationError, safe_json_parse
from vibeshield.core.exec.safe_parser import enforce_safe_json

PREFIX = "[VibeShield] Deserialization Protection: "
CASES = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "safe-json.json").read_text(encoding="utf-8")
)["cases"]
OPTION_NAMES = {"maxDepth": "max_depth", "maxBytes": "max_bytes"}
# Hata metinleri iki dilde aynıdır; yalnızca seçenek adı dilin yazım kuralını izler.
MESSAGE_NAMES = {"maxDepth must": "max_depth must", "maxBytes must": "max_bytes must"}


def input_of(case):
    nested = case.get("nested")
    if nested:
        return nested["open"] * nested["count"] + nested["inner"] + nested["close"] * nested["count"]
    return case["text"]


def options_of(case):
    return {OPTION_NAMES.get(key, key): value for key, value in (case.get("options") or {}).items()}


def array_depth(value):
    depth = 0
    while isinstance(value, list):
        depth += 1
        value = value[0] if value else None
    return depth


def check(run, expected):
    if "error" in expected:
        message = expected["error"]
        for camel, snake in MESSAGE_NAMES.items():
            message = message.replace(camel, snake)
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            run()
        assert str(exc_info.value) == PREFIX + message
    elif "valueDepth" in expected:
        assert array_depth(run()) == expected["valueDepth"]
    else:
        result = run()
        assert result == expected["value"]
        assert type(result) is type(expected["value"])


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_safe_json_parse_matches_typescript(case):
    check(lambda: safe_json_parse(input_of(case), **options_of(case)), case["parse"])


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
def test_enforce_safe_json_matches_typescript(case):
    check(lambda: enforce_safe_json(input_of(case), **options_of(case)), case["enforce"])


@pytest.mark.parametrize("case", CASES, ids=lambda case: case["name"])
@pytest.mark.parametrize("wrap", [bytes, bytearray], ids=["bytes", "bytearray"])
def test_bytes_input_behaves_like_text_p14(case, wrap):
    """Every check runs on the decoded text, so a bytes body cannot skip a limit."""
    try:
        raw = wrap(input_of(case).encode("utf-8"))
    except UnicodeEncodeError:
        pytest.skip("not encodable")
    check(lambda: safe_json_parse(raw, **options_of(case)), case["parse"])
    check(lambda: enforce_safe_json(raw, **options_of(case)), case["enforce"])


class TestInputType:
    def test_deep_bytes_body_is_rejected_p14(self):
        deep = ("[" * 500 + "]" * 500).encode()
        for raw in (deep, bytearray(deep)):
            with pytest.raises(VibeShieldDeserializationError, match="Maximum JSON depth of 64 exceeded"):
                enforce_safe_json(raw, 64)
            with pytest.raises(VibeShieldDeserializationError, match="Maximum JSON depth of 64 exceeded"):
                safe_json_parse(raw)

    def test_bytes_body_is_parsed(self):
        assert enforce_safe_json(b'{"key": "caf\xc3\xa9"}') == {"key": "café"}
        assert enforce_safe_json(b"") == {}
        assert enforce_safe_json(bytearray(b"  \r\n")) == {}

    @pytest.mark.parametrize("raw", [b'{"a": "\xff"}', b"\xff\xfe{\x00}\x00", b'{"a": "\xed\xa0\x80"}'])
    def test_invalid_utf8_is_a_typed_error(self, raw):
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(raw)
        assert str(exc_info.value) == PREFIX + "Input is not valid UTF-8."
        with pytest.raises(VibeShieldDeserializationError):
            enforce_safe_json(raw)

    def test_utf16_bytes_are_not_guessed(self):
        """json.loads detects UTF-16/32 in bytes by itself; the guard only accepts UTF-8."""
        with pytest.raises(VibeShieldDeserializationError):
            safe_json_parse('{"a": 1}'.encode("utf-16"))

    @pytest.mark.parametrize("value", [None, 42, True, {"a": 1}, ["{}"], memoryview(b"{}"), 1.5])
    def test_other_types_raise_the_typed_error(self, value):
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(value)
        assert str(exc_info.value) == PREFIX + "Input must be a string."
        with pytest.raises(VibeShieldDeserializationError):
            enforce_safe_json(value)

    def test_size_limit_applies_to_bytes_before_decoding(self):
        with pytest.raises(VibeShieldDeserializationError, match="exceeds the maximum size of 4 bytes"):
            safe_json_parse(b"\xff" * 10, max_bytes=4)


class TestOptions:
    @pytest.mark.parametrize("max_depth", [float("nan"), float("inf"), "abc", "5", None, True, 0, -1, 2.0, [], {}])
    def test_invalid_max_depth_does_not_disable_the_limit(self, max_depth):
        deep = "[" * 200 + "]" * 200
        with pytest.raises(VibeShieldDeserializationError, match="max_depth must be a positive integer"):
            safe_json_parse(deep, max_depth=max_depth)
        with pytest.raises(VibeShieldDeserializationError, match="max_depth must be a positive integer"):
            enforce_safe_json(deep, max_depth)

    @pytest.mark.parametrize("max_bytes", [float("inf"), "1000", None, True, 0, -1, 10.0])
    def test_invalid_max_bytes(self, max_bytes):
        with pytest.raises(VibeShieldDeserializationError, match="max_bytes must be a positive integer"):
            safe_json_parse("{}", max_bytes=max_bytes)

    def test_huge_max_depth_cannot_become_a_recursion_error(self):
        deep = "[" * 15000 + "]" * 15000
        with pytest.raises(VibeShieldDeserializationError, match="Maximum JSON depth of 256 exceeded"):
            safe_json_parse(deep, max_depth=10 ** 9)

    def test_depth_256_parses_from_a_deep_call_stack(self):
        """The cleaner must not need more Python frames than the clamp allows."""
        deep = "[" * 256 + "]" * 256

        def nested_call(levels):
            return safe_json_parse(deep, max_depth=256) if levels == 0 else nested_call(levels - 1)

        assert array_depth(nested_call(200)) == 256

    def test_recursion_error_is_reported_as_a_depth_error(self):
        deep = "[" * 256 + "]" * 256
        limit = sys.getrecursionlimit()

        def nested_call(levels):
            return safe_json_parse(deep, max_depth=256) if levels == 0 else nested_call(levels - 1)

        sys.setrecursionlimit(400)
        try:
            with pytest.raises(VibeShieldDeserializationError, match="Maximum JSON depth"):
                nested_call(250)
        finally:
            sys.setrecursionlimit(limit)


class TestNumbers:
    @pytest.mark.parametrize("text", ["NaN", "Infinity", "-Infinity", '{"a": NaN}', "[1, Infinity]", '{"a": -Infinity}'])
    def test_non_standard_constants_are_rejected_g20(self, text):
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(text)
        assert str(exc_info.value) == PREFIX + "Malformed JSON payload."

    @pytest.mark.parametrize("text", ["1e999", "-1e999", "1" + "0" * 400, "-1" + "0" * 400, "1" + "0" * 5000, "[" + "9" * 310 + "]"])
    def test_numbers_outside_the_double_range_are_rejected(self, text):
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(text, max_bytes=10_000)
        assert str(exc_info.value) == PREFIX + "Non-finite numbers are not allowed."

    def test_large_finite_integers_still_parse(self):
        assert safe_json_parse("9007199254740993") == 9007199254740993
        assert safe_json_parse("1" + "0" * 308) == 10 ** 308


class TestErrorsAndLimits:
    def test_malformed_error_does_not_echo_the_payload(self):
        secret = "hunter2-secret-token"
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse('{"password": "%s" oops}' % secret)
        assert str(exc_info.value) == PREFIX + "Malformed JSON payload."
        assert exc_info.value.__cause__ is None and exc_info.value.__suppress_context__

    def test_50_mb_body_is_rejected_by_size_without_parsing(self):
        big = "[" + "1," * 25_000_000 + "1]"
        started = time.monotonic()
        with pytest.raises(VibeShieldDeserializationError, match="exceeds the maximum size of 1048576 bytes"):
            safe_json_parse(big)
        with pytest.raises(VibeShieldDeserializationError):
            enforce_safe_json(big)
        assert time.monotonic() - started < 0.5

    def test_hostile_megabyte_input_is_linear(self):
        inputs = ['"' + "\\" * 1_000_000, "[" * 1_000_000, '{"a":' * 200_000, '"' + "[" * 1_000_000, '"\\' * 500_000]
        started = time.monotonic()
        for text in inputs:
            with pytest.raises(VibeShieldDeserializationError):
                safe_json_parse(text, max_bytes=2_000_000)
        assert time.monotonic() - started < 1.5

    def test_megabyte_of_strings_is_scanned_quickly(self):
        text = json.dumps(["x" * 100 + '\\"[{' for _ in range(9000)])
        started = time.monotonic()
        assert len(safe_json_parse(text)) == 9000
        assert time.monotonic() - started < 1.0

    def test_enforce_returns_a_dict_as_documented(self):
        assert enforce_safe_json('{"user": "alice"}') == {"user": "alice"}
        for text in ("null", "[]", "1", '"x"', "true"):
            with pytest.raises(VibeShieldDeserializationError, match="JSON body must be an object"):
                enforce_safe_json(text)

    def test_lone_surrogate_text_is_handled(self):
        assert safe_json_parse('"\ud800"') == "\ud800"
