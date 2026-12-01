"""Review findings F6-F14, F19, F21, F22, F25 for the stack sanitizer, error masking and logging."""

import json
import random
import re
from pathlib import Path

import pytest

from vector_codec import decode_vector_value
from vibeshield.core.errors.audit_log import log_audit, log_performance_warning
from vibeshield.core.errors.errors import handle_exception
from vibeshield.core.errors.log_format import format_log_integer, format_log_text, format_milliseconds, to_single_line
from vibeshield.core.errors.stack_sanitizer import (
    MAX_SANITIZED_LENGTH,
    describe_throwable,
    redact_sensitive_text,
    sanitize_text,
    sanitize_traceback,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "stack-sanitizer.json").read_text(encoding="utf-8")
)
CASES = VECTORS["cases"]
BACKSLASH = chr(92)
HOSTILE_CODES = (0x85, 0x9B, 0x202E, 0x2066, 0x200E, 0xFEFF, 0x2028)
UNSAFE = re.compile("[" + "".join(f"{BACKSLASH}u{code:04x}" for code in (0x80, 0x85, 0x9B, 0x9F, 0x200E, 0x200F, 0x2028, 0x2029, 0x202A, 0x202E, 0x2066, 0x2069, 0xFEFF)) + "\x00-\x1f\x7f]")


class TestSharedVectors:
    def test_f22_plain_values_are_described_as_the_same_compact_json_as_typescript(self):
        for entry in VECTORS["describe"]:
            assert describe_throwable(entry["value"]) == entry["expected"], entry["value"]

    def test_f19_single_line_escaping_matches_typescript(self):
        for entry in VECTORS["singleLine"]:
            assert to_single_line(entry["input"]) == entry["expected"], entry["input"]

    def test_f21_log_values_are_formatted_by_one_rule(self):
        for entry in VECTORS["logValues"]:
            value = decode_vector_value(entry["value"])
            assert [format_log_text(value), format_log_integer(value), format_milliseconds(value)] == [
                entry["text"], entry["integer"], entry["milliseconds"],
            ], entry["value"]


FRAGMENTS = [
    "/", BACKSLASH, ":", "::", ".", "..", " ", "  ", "\n", "\r\n", "\t", '"', "'", "`", "(", ")", "[", "]", "{", "}", ",", ";", "=", "@", "?",
    "&", "*", "<", ">", "|", "~", "$", "%", "+", "-", "_", "a", "b", "f", "C", "home", "Users", "var", "src", "lib", "node_modules", "app",
    "db.ts", "x.py", "notes.txt", "42", "10", "0", "1", "255", "256", "127", "192", "168", "fe80", "ffff", "2001", "db8", "postgres",
    "postgresql+psycopg2", "https", "http", "file", "amqp", "://", "user", "pass", "password", "pwd", "token", "secret", "api_key", "Bearer",
    "Basic", "Authorization", "Cookie", "Set-Cookie", "sk-", "sk_live_", "ghp_", "AKIA", "eyJ", "whsec_", "abcdefghijklmnopqrstuvwxyz0123",
    "ABCDEFGHIJKLMNOP", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "SELECT", "select", "FROM", "from", "WHERE", "UPDATE",
    "SET", "INSERT", "INTO", "DELETE", "VALUES", "JOIN", "AND", "ON", "TABLE", "DROP", "AS", "LIKE", "IN", "IS", "NULL", "CALL", "EXEC",
    "IDENTIFIED", "BY", "relation", "table", "key", "users", "u", "id", "email", "the", "server", "at", "Error", "version", "[parameters:",
    "ş", "İ", "é", "😀", "[PATH]", "[REDACTED]", "[REDACTED_IP]", "[REDACTED_DB_INFO]", "[REDACTED_SECRET]", "[REDACTED_CREDENTIALS]",
]


class TestIdempotence:
    def test_f25_generated_strings(self):
        generator = random.Random(20261130)
        for _ in range(4000):
            text = "".join(generator.choice(FRAGMENTS) for _ in range(generator.randint(1, 30)))
            once = redact_sensitive_text(text)
            assert redact_sensitive_text(once) == once, text

    def test_f25_shared_vectors_and_their_concatenations(self):
        generator = random.Random(7)
        for case in CASES:
            assert redact_sensitive_text(case["expected"]) == case["expected"], case["input"]
        for index in range(1500):
            joined = [" ", "\n", ": ", " at "][index % 4].join(generator.choice(CASES)["input"] for _ in range(3))
            once = redact_sensitive_text(joined)
            assert redact_sensitive_text(once) == once, joined


class TestSanitizerFindings:
    def test_f7_f8_no_directory_name_survives(self):
        assert sanitize_traceback("at load (/Users/John Smith/Secret Project/src/db.ts:42:7)") == "at load ([PATH]/db.ts:42:7)"
        assert sanitize_traceback("/var/lib/secrets/prod-db-password.txt") == "[PATH]/prod-db-password.txt"
        assert sanitize_traceback("C:\\Users\\John Smith\\Documents\\secret.txt not found") == "[PATH]/secret.txt not found"
        assert sanitize_traceback('  File "/home/alice/app/src/x.py", line 5, in f') == '  File "[PATH]/x.py", line 5, in f'
        assert sanitize_traceback("cd /opt/app && npm start") == "cd [PATH] && npm start"

    @pytest.mark.parametrize("text", [
        "GET /api/users/42 failed", "Cannot GET /api/users/42", "text/html and application/json", "on 11/30/2026 3/4 passed", "and/or",
    ])
    def test_f11_routes_are_not_file_paths(self, text):
        assert sanitize_traceback(text) == text

    @pytest.mark.parametrize("url", [
        "https://registry.npmjs.org/@types/node", "https://api.example.com/users/@me", "https://example.com/path?email=a@b.com",
    ])
    def test_f10_at_sign_outside_the_authority_is_not_a_credential(self, url):
        assert sanitize_traceback(url) == url

    def test_f9_f13_secrets_and_prose(self):
        assert sanitize_traceback('password="abc def" x') == "password=[REDACTED] x"
        assert sanitize_traceback('{"password": "a\\"bc"}') == '{"password": [REDACTED]}'
        assert sanitize_traceback('password="abc def') == "password=[REDACTED]"
        assert sanitize_traceback("Authorization: Bearer abc") == "Authorization: Bearer [REDACTED]"
        assert sanitize_traceback("authorization: token 0123456789") == "authorization: token [REDACTED]"
        for prose in [
            "Bearer authentication is required",
            "Basic authentication failed for request",
            "Invalid token: signature mismatch for user",
            "password: must be at least 8 characters",
        ]:
            assert sanitize_traceback(prose) == prose

    def test_f6_f12_sql_by_upper_case_structure_across_lines(self):
        assert sanitize_traceback("UPDATE users\nSET ssn = '078-05-1120'\nWHERE id = 5\nafter") == "UPDATE [REDACTED_DB_INFO]\nafter"
        assert (
            sanitize_traceback("[SQL: INSERT INTO users (ssn) VALUES (?)]\n[parameters: ('078-05-1120',)]")
            == "[SQL: INSERT [REDACTED_DB_INFO]"
        )
        assert sanitize_traceback("ALTER USER app WITH PASSWORD 'hunter2'") == "ALTER [REDACTED_DB_INFO]"
        for prose in [
            "select one from the list",
            "Failed to delete from cache: key missing",
            "Expected values (1, 2) but got (3)",
            "in the case where n = 0 the loop ends",
            "could not create index for search",
            "insert into the queue failed",
        ]:
            assert sanitize_traceback(prose) == prose

    @pytest.mark.parametrize("text", ["Foo::bar", "abc::def", "dead::beef", "at 12:30:45", "version 1.2.3.4", "1.2.3.4.5"])
    def test_f13_identifiers_times_and_versions_stay(self, text):
        assert sanitize_traceback(text) == text

    def test_f14_the_result_is_cut_after_redaction(self):
        for padding in [MAX_SANITIZED_LENGTH - 30, MAX_SANITIZED_LENGTH - 20, MAX_SANITIZED_LENGTH - 14, MAX_SANITIZED_LENGTH - 5]:
            for secret in [
                "https://user:Zq9hunterZq9@host.example.com/db",
                "Bearer Zq9hunterZq9abcdefghijklmnopqrstuvwxyz0123456789",
                "sk-Zq9hunterZq9abcdefghijklmnopqrstuvwxyz0123456789",
                "password=Zq9hunterZq9-and-more",
            ]:
                output = sanitize_traceback("x" * padding + " " + secret)
                assert not re.search("Zq9|hunter", output), (padding, secret)
                assert len(output) <= MAX_SANITIZED_LENGTH + 20

    def test_f14_oversized_input_is_cut_at_a_whitespace_boundary(self):
        output = sanitize_text("word " * 52_000 + "y" * 2_100 + "sk-Zq9hunterabcdefghijklmnopqrstuvwxyz0123456789")
        assert not re.search("Zq9|hunter", output)
        assert output.endswith("…[truncated]")
        assert sanitize_text("z" * 400_000) == "…[truncated]"

    def test_describe_is_bounded_for_wide_and_cyclic_data(self):
        cyclic = {"name": "loop"}
        cyclic["self"] = cyclic
        assert len(describe_throwable(cyclic)) < 400
        assert len(describe_throwable(list(range(100_000)))) < 10_000


class TestMaskingAndLogging:
    def test_f19_a_typed_backslash_n_is_distinguishable_from_a_line_break(self, caplog):
        typed = "typed " + BACKSLASH + "n and real \n"
        assert to_single_line(typed) == "typed " + BACKSLASH * 2 + "n and real " + BACKSLASH + "n"
        with caplog.at_level("ERROR", logger="VibeShield"):
            handle_exception(RuntimeError("typed " + BACKSLASH + "n[VibeShield] forged\nreal"))
        assert "typed " + BACKSLASH * 2 + "n[VibeShield] forged" + BACKSLASH + "nreal" in caplog.records[0].getMessage()

    def test_f19_invisible_and_control_characters_are_escaped(self, caplog, capsys):
        hostile = "".join(letter + chr(code) for letter, code in zip("abcdefg", HOSTILE_CODES)) + "h"
        assert to_single_line(hostile) == "a\\x85b\\x9bc\\u202ed\\u2066e\\u200ef\\ufeffg\\u2028h"
        with caplog.at_level("ERROR", logger="VibeShield"):
            handle_exception(RuntimeError(hostile))
        log_audit("GET" + hostile, "/x" + hostile, 200, 1)
        for line in [caplog.records[0].getMessage(), capsys.readouterr().out.rstrip("\n")]:
            assert not UNSAFE.search(line)

    def test_f21_logging_never_raises_and_prints_question_marks(self, capsys):
        class Hostile:
            def __str__(self):
                raise RuntimeError("boom")

            __repr__ = __str__
            __int__ = __str__
            __float__ = __str__
            __format__ = lambda self, spec: (_ for _ in ()).throw(RuntimeError("boom"))  # noqa: E731

        for value in [None, object(), Hostile(), [], {}, float("nan"), float("inf"), -5, "200\nforged", 200.7, 10 ** 400, True, b"GET"]:
            log_audit(value, value, value, value)
            log_performance_warning(value, value, value, value)
        capsys.readouterr()
        log_audit({}, None, "200\nx", float("nan"))
        log_audit("GET", "/x", 200.7, -1)
        log_audit("GET", "/x", 204, 0.0005)
        log_audit("GET", "/x", 200.0, 10 ** 400)
        log_performance_warning("POST", "/a b", float("inf"), -5)
        assert capsys.readouterr().out.splitlines() == [
            "[VIBESHIELD AUDIT] ? ? - Status: ? - Duration: ?ms",
            "[VIBESHIELD AUDIT] GET /x - Status: ? - Duration: ?ms",
            "[VIBESHIELD AUDIT] GET /x - Status: 204 - Duration: 0.001ms",
            "[VIBESHIELD AUDIT] GET /x - Status: 200 - Duration: ?ms",
            "[VIBESHIELD PERFORMANCE WARNING] POST /a b - Duration: ?ms - Threshold: ?ms",
        ]

    def test_f22_an_unmasked_message_is_cut_after_redaction(self, caplog):
        payload, _ = handle_exception(RuntimeError("B" * 50_000), mask_errors=False, log_errors=False)
        assert len(payload["message"]) == MAX_SANITIZED_LENGTH + len("…[truncated]")
        for padding in [MAX_SANITIZED_LENGTH - 25, MAX_SANITIZED_LENGTH - 12, MAX_SANITIZED_LENGTH - 3]:
            error = RuntimeError("x" * padding + " https://user:Zq9hunterZq9@host.example.com/db")
            with caplog.at_level("ERROR", logger="VibeShield"):
                payload, _ = handle_exception(error, mask_errors=False)
            assert not re.search("Zq9|hunter", payload["message"])
            assert not re.search("Zq9|hunter", caplog.text)

    def test_f22_unmasked_plain_values_are_compact_json(self):
        payload, _ = handle_exception({"secret": "x", "a": 1, "nested": [True, None]}, mask_errors=False, log_errors=False)
        assert payload["message"] == '{"secret":[REDACTED],"a":1,"nested":[true,null]}'
        assert handle_exception(42, mask_errors=False, log_errors=False)[0]["message"] == "42"
        assert handle_exception(None, mask_errors=False, log_errors=False)[0]["message"] == "null"
        assert handle_exception(["a", 1.5], mask_errors=False, log_errors=False)[0]["message"] == '["a",1.5]'
