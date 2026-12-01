import pytest
from vibeshield.core.exec.deserialization_protector import (
    safe_json_parse,
    detect_unsafe_deserialization,
    VibeShieldDeserializationError
)
from vibeshield.core.exec.safe_parser import enforce_safe_json

class TestDeserializationProtector:
    # ── safe_json_parse Depth Tests ──────────────────────────────────────────

    def test_safe_json_parse_valid_simple(self):
        """Should successfully parse a simple JSON object."""
        result = safe_json_parse('{"a": 1, "b": 2}')
        assert result == {"a": 1, "b": 2}

    def test_safe_json_parse_valid_list(self):
        """Should successfully parse a simple JSON list."""
        result = safe_json_parse('[1, 2, 3]')
        assert result == [1, 2, 3]

    def test_safe_json_parse_valid_nested(self):
        """Should successfully parse a nested JSON object within the depth limit."""
        # Depth 3: object -> object -> array
        payload = '{"a": {"b": [1, 2]}}'
        result = safe_json_parse(payload, max_depth=5)
        assert result == {"a": {"b": [1, 2]}}

    def test_safe_json_parse_max_depth_reached(self):
        """Should successfully parse when the depth matches max_depth exactly."""
        # Depth 2: object -> object
        payload = '{"a": {"b": 1}}'
        result = safe_json_parse(payload, max_depth=2)
        assert result == {"a": {"b": 1}}

    def test_safe_json_parse_depth_exceeded_dict(self):
        """Should raise VibeShieldDeserializationError when dict depth exceeds max_depth."""
        # Depth 3: object -> object -> object
        payload = '{"a": {"b": {"c": 1}}}'
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(payload, max_depth=2)
        assert "Maximum JSON depth of 2 exceeded." in str(exc_info.value)

    def test_safe_json_parse_depth_exceeded_array(self):
        """Should raise VibeShieldDeserializationError when array depth exceeds max_depth."""
        # Depth 3: array -> array -> array
        payload = '[[[1]]]'
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(payload, max_depth=2)
        assert "Maximum JSON depth of 2 exceeded." in str(exc_info.value)

    def test_safe_json_parse_depth_exceeded_mixed(self):
        """Should raise VibeShieldDeserializationError when mixed depth exceeds max_depth."""
        # Depth 4: object -> array -> object -> array
        payload = '{"a": [{"b": [1]}]}'
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse(payload, max_depth=3)
        assert "Maximum JSON depth of 3 exceeded." in str(exc_info.value)

    def test_safe_json_parse_string_with_brackets(self):
        """Should not count brackets inside string literals towards JSON depth."""
        payload = '{"a": "[[[[[[[not_nested]]]]]]]"}'
        result = safe_json_parse(payload, max_depth=2)
        assert result == {"a": "[[[[[[[not_nested]]]]]]]"}

    def test_safe_json_parse_string_with_escaped_quotes(self):
        """Should correctly skip escaped quotes inside string literals."""
        payload = '{"a": "some \\"escaped\\" text", "b": {"c": 1}}'
        result = safe_json_parse(payload, max_depth=3)
        assert result == {"a": 'some "escaped" text', "b": {"c": 1}}

    # ── safe_json_parse Key Sanitisation Tests ───────────────────────────────

    def test_safe_json_parse_proto_sanitized(self):
        """Should remove the __proto__ key from JSON objects."""
        payload = '{"a": 1, "__proto__": {"polluted": true}}'
        result = safe_json_parse(payload)
        assert result == {"a": 1}

    def test_safe_json_parse_constructor_sanitized(self):
        """`constructor` is an ordinary data key and is preserved (it used to be dropped silently, A28a)."""
        payload = '{"a": 1, "constructor": {"polluted": true}}'
        result = safe_json_parse(payload)
        assert result == {"a": 1, "constructor": {"polluted": True}}

    def test_safe_json_parse_prototype_sanitized(self):
        """`prototype` is an ordinary data key and is preserved (it used to be dropped silently, A28a)."""
        payload = '{"a": 1, "prototype": {"polluted": true}}'
        result = safe_json_parse(payload)
        assert result == {"a": 1, "prototype": {"polluted": True}}

    def test_safe_json_parse_nested_key_sanitized(self):
        """Should recursively remove forbidden keys from nested JSON objects."""
        payload = '{"nested": {"__proto__": "danger", "safe": 123}}'
        result = safe_json_parse(payload)
        assert result == {"nested": {"safe": 123}}

    def test_safe_json_parse_list_key_sanitized(self):
        """Should recursively remove forbidden keys from JSON objects nested inside lists."""
        payload = '[{"__proto__": "danger", "safe": 1}, {"prototype": "danger", "safe": 2}]'
        result = safe_json_parse(payload)
        assert result == [{"safe": 1}, {"prototype": "danger", "safe": 2}]

    def test_safe_json_parse_primitive_values(self):
        """Should parse primitive values correctly."""
        assert safe_json_parse('123') == 123
        assert safe_json_parse('"hello"') == 'hello'
        assert safe_json_parse('null') is None

    def test_safe_json_parse_malformed(self):
        """Should raise VibeShieldDeserializationError for malformed JSON payloads."""
        with pytest.raises(VibeShieldDeserializationError) as exc_info:
            safe_json_parse('{"invalid": json}')
        # The parser's own message (which quotes the input position) is no longer appended.
        assert str(exc_info.value) == "[VibeShield] Deserialization Protection: Malformed JSON payload."

    # ── enforce_safe_json Middleware Tests ────────────────────────────────────

    def test_enforce_safe_json_empty_string(self):
        """Should return empty dict when request body is empty string."""
        assert enforce_safe_json("") == {}

    def test_enforce_safe_json_whitespace_string(self):
        """Should return empty dict when request body is whitespace string."""
        assert enforce_safe_json("   ") == {}

    def test_enforce_safe_json_none(self):
        """None is not a body: only str / bytes / bytearray are accepted (it used to return {})."""
        with pytest.raises(VibeShieldDeserializationError):
            enforce_safe_json(None)

    def test_enforce_safe_json_valid_body(self):
        """Should successfully parse a valid request body using middleware."""
        assert enforce_safe_json('{"key": "value"}') == {"key": "value"}

    def test_enforce_safe_json_depth_limit_middleware(self):
        """Should enforce maximum depth check within the middleware wrapper."""
        with pytest.raises(VibeShieldDeserializationError):
            enforce_safe_json('{"a": {"b": {"c": 1}}}', max_depth=2)

    # ── detect_unsafe_deserialization Static Analysis Tests ───────────────

    @staticmethod
    def _scan(code, language=None):
        return [(f["rule"], f["line"]) for f in detect_unsafe_deserialization(code, language=language)["findings"]]

    def test_detect_unsafe_deserialization_empty(self):
        """Verify that scanning empty code returns safe=True."""
        res = detect_unsafe_deserialization("")
        assert res == {"safe": True, "heuristic": True, "complete": True, "findings": []}

    def test_detect_unsafe_deserialization_rejects_non_strings(self):
        """Input that is not a string is an error, not a safe result."""
        for value in (None, 123, b"pickle.loads(x)", ["pickle.loads(x)"]):
            with pytest.raises(TypeError, match="code must be a string"):
                detect_unsafe_deserialization(value)

    def test_detect_unsafe_deserialization_safe_code(self):
        """Verify that clean code returns safe=True."""
        code = "x = 1\ny = json.loads('{}')"
        res = detect_unsafe_deserialization(code)
        assert res["safe"] is True
        assert res["findings"] == []

    def test_detect_unsafe_deserialization_pickle_loads(self):
        """Verify that pickle.loads is caught."""
        res = detect_unsafe_deserialization("import pickle\npickle.loads(payload)")
        assert res["safe"] is False
        assert len(res["findings"]) == 1
        assert res["findings"][0]["line"] == 2
        assert res["findings"][0]["rule"] == "py-pickle-load"
        assert res["findings"][0]["severity"] == "critical"
        assert res["findings"][0]["excerpt"] == "pickle.loads(payload)"

    def test_detect_unsafe_deserialization_pickle_load(self):
        """Verify that pickle.load is caught."""
        assert self._scan("import pickle\npickle.load(file_handle)") == [("py-pickle-load", 2)]

    def test_detect_unsafe_deserialization_marshal(self):
        """Verify that marshal.loads is caught."""
        assert self._scan("import marshal\nmarshal.loads(bytes_data)") == [("py-marshal-load", 2)]

    def test_detect_unsafe_deserialization_shelve(self):
        """Verify that shelve.open is caught."""
        res = detect_unsafe_deserialization("import shelve\nshelve.open('database')")
        assert [(f["rule"], f["line"], f["severity"]) for f in res["findings"]] == [("py-shelve-open", 2, "high")]

    def test_detect_unsafe_deserialization_dill(self):
        """Verify that dill.loads is caught."""
        assert self._scan("import dill\ndill.loads(payload)") == [("py-pickle-load", 2)]

    def test_detect_unsafe_deserialization_jsonpickle(self):
        """Verify that jsonpickle.decode is caught."""
        assert self._scan("import jsonpickle\njsonpickle.decode(payload)") == [("py-jsonpickle-decode", 2)]

    def test_detect_unsafe_deserialization_yaml_load_unsafe(self):
        """Verify that yaml.load without SafeLoader is caught."""
        res = detect_unsafe_deserialization("import yaml\nyaml.load(data)")
        assert [(f["rule"], f["line"], f["pattern"]) for f in res["findings"]] == [
            ("py-yaml-load", 2, "yaml.load, load_all or full_load without a safe loader")
        ]

    def test_detect_unsafe_deserialization_yaml_load_safe_loader(self):
        """Verify that yaml.load with Loader=yaml.SafeLoader is considered safe."""
        res = detect_unsafe_deserialization("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)")
        assert res["safe"] is True
        assert res["findings"] == []

    def test_detect_unsafe_deserialization_yaml_safe_load(self):
        """yaml.safe_load is safe; the word safe_load passed as a loader or written in a comment is not a safe loader."""
        assert self._scan("import yaml\nyaml.safe_load(data)") == []
        assert self._scan("import yaml\nyaml.load(data, Loader=yaml.safe_load)") == [("py-yaml-load", 2)]
        assert self._scan("import yaml\nyaml.load(data)  # SafeLoader") == [("py-yaml-load", 2)]

    def test_detect_unsafe_deserialization_multiple_findings(self):
        """Verify that multiple patterns are caught and sorted by line number."""
        assert self._scan("pickle.loads(a)\nshelve.open(b)\nyaml.load(c)") == [
            ("py-pickle-load", 1), ("py-shelve-open", 2), ("py-yaml-load", 3)
        ]

    def test_detect_unsafe_deserialization_ignores_comments_and_strings(self):
        """Audit R15 / T21: a mention in a comment or a string is not a call."""
        code = "# pickle.loads(data)\nmsg = 'use pickle.loads(data) never'\ndoc = \"\"\"yaml.load(x)\"\"\""
        assert detect_unsafe_deserialization(code)["safe"] is True

    def test_detect_unsafe_deserialization_follows_import_aliases(self):
        """Audit R15 / T21: `from pickle import loads`, `import pickle as p`, yaml.unsafe_load."""
        assert self._scan("from pickle import loads\nloads(x)") == [("py-pickle-load", 2)]
        assert self._scan("import pickle as p\np.loads(x)") == [("py-pickle-load", 2)]
        assert self._scan("from pickle import loads as unpickle\nunpickle(x)") == [("py-pickle-load", 2)]
        assert self._scan("import yaml\nyaml.unsafe_load(x)") == [("py-yaml-unsafe-load", 2)]
        assert self._scan("from json import loads\nloads(x)") == []

    def test_detect_unsafe_deserialization_javascript_source(self):
        code = "const s = require('node-serialize');\ns.unserialize(cookie);\nconst v = eval('(' + body + ')');"
        assert self._scan(code, "javascript") == [
            ("js-unsafe-deserializer-import", 1), ("js-unsafe-deserializer-call", 2), ("js-eval", 3)
        ]
