import json
import time
from pathlib import Path

import pytest

from vibeshield.core.sanitization.sanitizer import (
    VibeShieldSanitizationError,
    escape_html,
    sanitize,
    sanitize_query_pairs,
    sanitize_string,
    strip_html_tags,
)

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "test-vectors" / "sanitizer.json").read_text(encoding="utf-8"))["cases"]
OPTION_NAMES = {"skipFields": "skip_fields", "maxDepth": "max_depth"}


@pytest.mark.parametrize("case", VECTORS, ids=lambda case: json.dumps(case["input"], ensure_ascii=False)[:60])
def test_shared_vectors_match_typescript(case):
    options = {OPTION_NAMES.get(key, key): value for key, value in (case.get("options") or {}).items()}
    assert sanitize(case["input"], options) == case["expected"]


def test_sanitize_strings_basic():
    assert sanitize("hello") == "hello"
    assert sanitize(123) == 123
    assert sanitize(None) is None
    assert sanitize(False) is False


def test_strip_tags():
    assert sanitize("<script>alert(1)</script>") == ""
    assert sanitize("<script>malicious</script>Clean Text") == "Clean Text"
    assert sanitize("<p>Hello <b>World</b></p>") == "Hello World"
    assert strip_html_tags("<p>Hi</p>") == "Hi"


def test_unterminated_tag_is_neutralized():
    cleaned = sanitize("<img src=x onerror=alert(1)")
    assert "<" not in cleaned
    assert cleaned == "img src=x onerror=alert(1)"


def test_non_tag_angle_brackets_and_punctuation_are_kept():
    for text in ["if price < 100 then buy, else wait for 5 > 3", "x <3 you", "O'Brien", "Ankara'da", 'He said "hi"', "a -- b /* c */"]:
        assert sanitize(text) == text


def test_dangerous_schemes():
    assert sanitize("javascript:alert(1)") == "unsafe-protocol:alert(1)"
    assert sanitize("JAVASCRIPT:alert(1)") == "unsafe-protocol:alert(1)"
    assert sanitize("javascript :alert(1)").startswith("unsafe-protocol")
    assert sanitize("jav&#x61;script:alert(1)").startswith("unsafe-protocol")
    assert sanitize("I love javascript: it's great") == "I love javascript: it's great"


def test_sql_escaping_is_opt_in():
    assert sanitize("admin' OR '1'='1") == "admin' OR '1'='1"
    assert sanitize("admin' OR '1'='1", {"sql": "escape"}) == "admin'' OR ''1''=''1"
    assert sanitize("SELECT 1; -- c /* x */", {"sql": "escape"}) == "SELECT 1; __ c /+ x +/"


def test_escape_mode_and_helper():
    assert sanitize_string("<b>\"O'Brien\" & co</b>", {"xss": "escape"}) == "&lt;b&gt;&quot;O&#39;Brien&quot; &amp; co&lt;/b&gt;"
    assert sanitize_string("<b>x</b>", {"xss": "off"}) == "<b>x</b>"
    assert escape_html("<a href=\"x\">&</a>") == "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;"


def test_nosql_operator_keys_are_removed():
    payload = {"username": "admin", "credentials": {"$ne": "pwd"}, "nested": {"valid": "ok", "$gt": 10}}
    assert sanitize(payload) == {"username": "admin", "credentials": {}, "nested": {"valid": "ok"}}
    assert sanitize({"<b>$where": "sleep(1)", "<b>role": "admin", "role": "user"}) == {"role": "user"}


def test_prototype_keys_are_removed():
    assert sanitize({"user": "bob", "__proto__": {"isAdmin": True}, "constructor": 1, "prototype": 2}) == {"user": "bob"}


def test_password_fields_are_never_modified():
    secret = "p<a>ss'--\"w0rd<script>"
    assert sanitize({"password": secret, "new_password": secret, "note": "<b>x</b>"}) == {
        "password": secret, "new_password": secret, "note": "x",
    }
    assert sanitize({"html": "<p>kept</p>", "password": "<b>p</b>"}, {"skip_fields": ["html"]}) == {
        "html": "<p>kept</p>", "password": "p",
    }


def test_non_plain_objects_pass_through():
    class Money:
        def __init__(self, amount):
            self.amount = amount

    money, data = Money(5), b"<b>raw</b>"
    result = sanitize({"money": money, "data": data})
    assert result["money"] is money and result["data"] is data


def test_tuples_and_container_subclasses_are_sanitized():
    from collections import OrderedDict, defaultdict

    class Tags(list):
        pass

    assert sanitize({"t": ("<script>alert(1)</script>ok", {"$where": "1"})}) == {"t": ("ok", {})}
    assert sanitize(OrderedDict({"$where": "x", "a": "<b>1</b>"})) == {"a": "1"}
    assert sanitize(defaultdict(list, {"$ne": 1, "k": ["<i>v</i>"]})) == {"k": ["v"]}
    assert sanitize(Tags(["<b>x</b>"])) == ["x"]


def test_depth_limit_and_cycles():
    deep = "x"
    for _ in range(500):
        deep = {"a": deep}
    with pytest.raises(VibeShieldSanitizationError):
        sanitize(deep)
    with pytest.raises(VibeShieldSanitizationError):
        sanitize({"a": {"b": {"c": 1}}}, {"max_depth": 2})

    loop = {"name": "x"}
    loop["self"] = loop
    with pytest.raises(VibeShieldSanitizationError):
        sanitize(loop)

    shared = {"v": "<b>1</b>"}
    assert sanitize({"a": shared, "b": shared}) == {"a": {"v": "1"}, "b": {"v": "1"}}


def test_query_pairs_drop_operator_and_markup_keys():
    pairs = [
        ("user[$ne]", "x"), ("$where", "1"), ("<script>k</script>", "v"), ("a[__proto__][x]", "1"),
        ("constructor[prototype][y]", "2"), ("a.$ne", "1"), ("q", "<b>ok</b>"), ("price$", "5"),
    ]
    assert sanitize_query_pairs(pairs) == [("q", "ok"), ("price$", "5")]


def test_scheme_detection_requires_colon_and_never_emits_decoded_markup():
    for text in ["JavaScript developer", "Javascript", "vbscript", "java\u017fcript:alert(1)", "&newl\u0131ne; x"]:
        assert sanitize(text) == text
    payload = "&#106;avascript:&#60;img src=x onerror=alert(1)&#62;"
    assert sanitize(payload) == "unsafe-protocol:" + payload
    assert sanitize("&#00000106;avascript:alert(1)").startswith("unsafe-protocol:")
    assert sanitize("data:text&sol;html;base64,AAAA").startswith("unsafe-protocol:")


def test_unknown_xss_mode_falls_back_to_strip():
    for mode in ["Strip", "", False, 0, "none"]:
        assert sanitize("<b>x", {"xss": mode}) == "x"


def test_max_depth_must_be_an_integer_and_is_clamped():
    def nested(levels):
        value = "x"
        for _ in range(levels):
            value = [value]
        return value

    with pytest.raises(VibeShieldSanitizationError):
        sanitize(nested(70), {"max_depth": 2.5})
    with pytest.raises(VibeShieldSanitizationError):
        sanitize(nested(5000), {"max_depth": 10**9})
    assert sanitize(nested(200), {"max_depth": 10**9}) == nested(200)


def test_shared_structures_are_sanitized_in_linear_time():
    shared = ["<b>x</b>"]
    for _ in range(40):
        shared = [shared, shared]
    start = time.perf_counter()
    result = sanitize(shared)
    assert time.perf_counter() - start < 0.5
    assert result[0][0] is result[1][1]


def test_linear_time_on_hostile_input():
    for payload in ["<script " * 200000, "<" * 300000, "<a" * 500000, "<script>" * 40000, "&#106;" * 100000]:
        start = time.perf_counter()
        sanitize(payload)
        assert time.perf_counter() - start < 1.5


def test_output_never_contains_a_tag_start_fuzz():
    import random
    import re

    rng = random.Random(1337)
    alphabet = ["<", ">", "/", "b", "s", "script", " ", "!", "?", "3", "é", '"', "'", "</script", "<style>", "x"]
    tag_start = re.compile(r"<[a-zA-Z/!?]")
    for _ in range(3000):
        payload = "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 14)))
        clean = sanitize(payload)
        assert not tag_start.search(clean), payload
        assert sanitize(clean) == clean, payload
