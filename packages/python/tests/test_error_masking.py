"""Error masking, stack sanitizing and audit logging: audit findings and TypeScript parity."""

import importlib
import json
import logging
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

from vibeshield.core.errors import audit_log
from vibeshield.core.errors.audit_log import end_audit_timer, log_audit, log_performance_warning, start_audit_timer
from vibeshield.core.errors.errors import generate_tracking_id, handle_exception
from vibeshield.core.errors.log_format import format_milliseconds, to_single_line
from vibeshield.core.errors.stack_sanitizer import describe_throwable, redact_sensitive_text, sanitize_traceback

VECTORS = json.loads(
    (Path(__file__).resolve().parents[3] / "test-vectors" / "stack-sanitizer.json").read_text(encoding="utf-8")
)["cases"]

TRACKING_ID = re.compile(r"^VS-[A-Z2-7]{8}$")


def raised(exception: BaseException) -> BaseException:
    """Returns the exception after actually raising it, so it carries a traceback."""
    try:
        raise exception
    except BaseException as caught:  # noqa: BLE001 - test helper
        return caught


# ==========================================
# 1. STACK SANITIZER
# ==========================================
class TestStackSanitizerVectors:
    @pytest.mark.parametrize("case", VECTORS, ids=lambda case: case["name"])
    def test_vector(self, case):
        assert redact_sensitive_text(case["input"]) == case["expected"]

    def test_is_idempotent_on_every_vector(self):
        for case in VECTORS:
            assert redact_sensitive_text(case["expected"]) == case["expected"]


class TestStackSanitizerFindings:
    def test_s_01_paths_with_spaces_leave_no_partial_user_directory(self):
        clean = sanitize_traceback("at load (/Users/John Smith/Secret Project/src/db.ts:42:10)")
        assert clean == "at load ([PROJECT_ROOT]/.../src/db.ts:42:10)"

    def test_p_33_home_path_with_a_space_in_a_real_traceback_line(self):
        clean = sanitize_traceback('  File "/home/john doe/app/secret.py", line 3, in <module>')
        assert clean == '  File "[PROJECT_ROOT]/...", line 3, in <module>'
        assert "doe" not in clean

    @pytest.mark.parametrize("url", [
        "postgres://admin:pa,ssw0rd@db.internal:5432/prod",
        "postgresql+psycopg2://admin:s3cret@db.internal:5432/prod",
        "amqp://guest:guest@mq/",
        "sqlserver://sa:P@ss;w0rd@sql01:1433",
        'clickhouse://default:hun"ter2@ch.internal:9000/metrics',
    ])
    def test_p_33_connection_strings_of_any_data_store_scheme(self, url):
        assert sanitize_traceback(f"connect failed: {url}") == "connect failed: [REDACTED_DB_INFO]"

    def test_s_01_credentials_in_an_https_url(self):
        clean = sanitize_traceback("GET https://svc-user:S3cr3t,P%40ss@billing.internal/v1 failed")
        assert clean == "GET https://[REDACTED_CREDENTIALS]@billing.internal/v1 failed"

    @pytest.mark.parametrize("path", [
        "c:\\inetpub\\wwwroot\\acme\\App.dll",
        "D:/deploy/acme-prod/settings.json",
        "\\\\fileserver01\\finance$\\payroll.xlsx",
        "/workspaces/acme/app/config.yaml",
        "/mnt/secrets/key.pem",
        "/usr/local/acme/bin/tool",
        "../../acme-internal/auth.js",
    ])
    def test_s_01_paths_under_any_root(self, path):
        assert sanitize_traceback(f"open {path} failed") == "open [PROJECT_ROOT]/... failed"

    def test_s_02_ipv6_and_double_colon(self):
        assert sanitize_traceback("2001:db8::8a2e:370:7334") == "[REDACTED_IP]"
        assert sanitize_traceback("fe80::1") == "[REDACTED_IP]"
        assert sanitize_traceback("Foo::bar") == "Foo::bar"

    def test_s_02_english_is_not_mangled(self):
        sentence = "please update your dependencies and join us"
        assert sanitize_traceback(sentence) == sentence

    def test_s_02_statement_loses_identifiers_and_literals(self):
        clean = sanitize_traceback("""SELECT * FROM "public"."users" u WHERE email='bob@corp.com' AND api_key='sk_live_123'""")
        assert clean == "SELECT [REDACTED_DB_INFO]"

    def test_real_exception_traceback_is_sanitized(self):
        error = raised(RuntimeError("cannot reach postgres://admin:hunter2@10.0.0.5/prod"))
        clean = sanitize_traceback(error)
        assert "hunter2" not in clean and "10.0.0.5" not in clean
        assert "RuntimeError: cannot reach [REDACTED_DB_INFO]" in clean
        assert str(Path(__file__).resolve().parent.parent) not in clean
        assert "[PROJECT_ROOT]/.../tests/test_error_masking.py" in clean

    def test_describes_hostile_values_without_raising(self):
        class Hostile:
            def __str__(self):
                raise RuntimeError("boom")

        class HostileError(Exception):
            def __str__(self):
                raise RuntimeError("boom")

        assert describe_throwable(Hostile()) == "[unprintable Hostile]"
        assert "HostileError" in describe_throwable(HostileError())
        assert describe_throwable(None) == "None"
        assert len(describe_throwable("x" * 50_000)) < 17_000


HOSTILE_SIZE = 300_000
HOSTILE_INPUTS = [
    ("letters", "a" * HOSTILE_SIZE),
    ("scheme starts", "a://" * (HOSTILE_SIZE // 4)),
    ("scheme run without separator", "ab+" * (HOSTILE_SIZE // 3)),
    ("slashes", "/" * HOSTILE_SIZE),
    ("path starts with spaces", " /a" * (HOSTILE_SIZE // 3)),
    ("spaced directories", "/a b" * (HOSTILE_SIZE // 4)),
    ("directory run without end", "/" + "a " * (HOSTILE_SIZE // 2)),
    ("drive starts", " C:\\a b" * (HOSTILE_SIZE // 7)),
    ("backslashes", "\\" * HOSTILE_SIZE),
    ("dots and slashes", "../" * (HOSTILE_SIZE // 3)),
    ("colons", ":" * HOSTILE_SIZE),
    ("hex and colons", "a:" * (HOSTILE_SIZE // 2)),
    ("spaced hex groups", " a:b::" * (HOSTILE_SIZE // 6)),
    ("digits and dots", "1." * (HOSTILE_SIZE // 2)),
    ("spaced quads", " 1.1.1" * (HOSTILE_SIZE // 6)),
    ("password keys", "password" * (HOSTILE_SIZE // 8)),
    ("password with spaces", "password" + " " * HOSTILE_SIZE),
    ("unterminated quoted secrets", 'password="a ' * (HOSTILE_SIZE // 12)),
    ("select keywords", "SELECT " * (HOSTILE_SIZE // 7)),
    ("select with long gap", "SELECT " + "a, " * (HOSTILE_SIZE // 3)),
    ("from keywords", "FROM a " * (HOSTILE_SIZE // 7)),
    ("from quoted", 'FROM "a ' * (HOSTILE_SIZE // 8)),
    ("update keywords", "UPDATE a SET " * (HOSTILE_SIZE // 13)),
    ("sql continuation lines", "SELECT *" + "\n AND" * (HOSTILE_SIZE // 5)),
    ("object names", 'user "a ' * (HOSTILE_SIZE // 8)),
    ("bearer", "Bearer " * (HOSTILE_SIZE // 7)),
    ("jwt-like run", "eyJ" * (HOSTILE_SIZE // 3)),
    ("key prefixes", "sk-a " * (HOSTILE_SIZE // 5)),
    ("at signs", "@" * HOSTILE_SIZE),
    ("url with many at signs", "https://" + "a@" * (HOSTILE_SIZE // 2)),
    ("brackets", "[" * HOSTILE_SIZE),
    ("newlines", "\n" * HOSTILE_SIZE),
]


@pytest.mark.parametrize("name,text", HOSTILE_INPUTS, ids=[name for name, _ in HOSTILE_INPUTS])
def test_stack_sanitizer_runs_in_linear_time(name, text):
    started = time.perf_counter()
    output = redact_sensitive_text(text)
    elapsed = time.perf_counter() - started
    assert isinstance(output, str)
    assert elapsed < 3.0


# ==========================================
# 2. ERROR MASKING
# ==========================================
class TestErrorMasking:
    def test_g_10_one_client_shape_shared_with_typescript(self):
        payload, tracking_id = handle_exception(raised(ValueError("Database password was: secret_db_123")))
        assert TRACKING_ID.match(tracking_id)
        assert payload == {
            "error": "Internal Server Error",
            "message": f"An unexpected error occurred. Reference: {tracking_id}",
            "trackingId": tracking_id,
        }

    def test_e_01_tracking_ids_come_from_a_csprng_and_do_not_collide(self, monkeypatch):
        import random

        def forbidden(*args, **kwargs):
            raise AssertionError("tracking IDs must not use the random module")

        monkeypatch.setattr(random, "choices", forbidden)
        ids = {generate_tracking_id() for _ in range(5000)}
        assert len(ids) == 5000
        assert all(TRACKING_ID.match(tracking_id) for tracking_id in ids)

    def test_e_02_unmasked_message_is_still_sanitized(self):
        error = raised(RuntimeError("connect failed postgres://admin:hunter2@10.0.0.5/prod at /home/deploy/app/src/db.py"))
        payload, tracking_id = handle_exception(error, mask_errors=False)
        assert payload == {
            "error": "Internal Server Error",
            "message": "connect failed [REDACTED_DB_INFO] at [PROJECT_ROOT]/.../src/db.py",
            "trackingId": tracking_id,
        }

    def test_e_02_mistyped_option_does_not_disable_masking(self):
        payload, _ = handle_exception(raised(RuntimeError("secret detail")), mask_errors="false")
        assert "secret detail" not in payload["message"]

    def test_e_02_non_exception_values_are_sanitized(self, caplog):
        class Thrown:
            def __str__(self):
                return "connect failed postgres://admin:hunter2@10.0.0.5/prod"

        with caplog.at_level("ERROR", logger="VibeShield"):
            payload, _ = handle_exception(Thrown(), mask_errors=False)
        assert "hunter2" not in caplog.text
        assert "connect failed [REDACTED_DB_INFO]" in caplog.text
        assert payload["message"] == "connect failed [REDACTED_DB_INFO]"

    def test_e_02_hostile_values_cannot_break_the_handler(self):
        class Hostile:
            def __str__(self):
                raise RuntimeError("boom")

            __repr__ = __str__

        class HostileError(Exception):
            def __str__(self):
                raise RuntimeError("boom")

        for value in [Hostile(), HostileError(), None, 42, object(), KeyboardInterrupt()]:
            payload, tracking_id = handle_exception(value, mask_errors=False)
            assert set(payload) == {"error", "message", "trackingId"}
            assert TRACKING_ID.match(tracking_id)

    def test_e_02_cause_chain_is_logged_sanitized_and_bounded(self, caplog):
        try:
            try:
                try:
                    raise ConnectionError("ECONNREFUSED 10.0.0.5:5432")
                except ConnectionError as root:
                    raise RuntimeError("query failed") from root
            except RuntimeError as middle:
                raise ValueError("request failed") from middle
        except ValueError as error:
            with caplog.at_level("ERROR", logger="VibeShield"):
                handle_exception(error)
        message = caplog.records[0].getMessage()
        assert "ValueError: request failed" in message
        assert "\\nCaused by: Traceback" in message
        assert "RuntimeError: query failed" in message
        assert "ConnectionError: ECONNREFUSED [REDACTED_IP]:5432" in message

        caplog.clear()
        first, second = RuntimeError("first"), RuntimeError("second")
        first.__cause__, second.__cause__ = second, first  # döngü
        deep: BaseException = RuntimeError("level 0")
        for level in range(1, 51):
            outer = RuntimeError(f"level {level}")
            outer.__cause__ = deep
            deep = outer
        with caplog.at_level("ERROR", logger="VibeShield"):
            handle_exception(second)
            handle_exception(deep)
        cyclic, chained = [record.getMessage() for record in caplog.records]
        assert cyclic.count("Caused by:") == 1
        assert chained.count("Caused by:") == 5

    def test_e_02_implicit_context_is_logged_unless_suppressed(self, caplog):
        try:
            try:
                raise KeyError("inner detail")
            except KeyError:
                raise RuntimeError("outer")
        except RuntimeError as error:
            with caplog.at_level("ERROR", logger="VibeShield"):
                handle_exception(error)
        assert "inner detail" in caplog.records[0].getMessage()

        caplog.clear()
        try:
            try:
                raise KeyError("inner detail")
            except KeyError:
                raise RuntimeError("outer") from None
        except RuntimeError as error:
            with caplog.at_level("ERROR", logger="VibeShield"):
                handle_exception(error)
        assert "inner detail" not in caplog.records[0].getMessage()

    def test_e_02_one_error_is_one_log_line(self, caplog):
        forged = "boom\n[VibeShield] [VS-FAKEFAKE] Unhandled exception captured: forged\r\nsecond\u2028third"
        with caplog.at_level("ERROR", logger="VibeShield"):
            handle_exception(raised(RuntimeError(forged)))
        assert len(caplog.records) == 1
        message = caplog.records[0].getMessage()
        assert not re.search("[\r\n\u2028\u2029]", message)
        assert "boom\\n[VibeShield] [VS-FAKEFAKE]" in message
        assert re.match(r"^\[VibeShield\] \[VS-[A-Z2-7]{8}\] Unhandled exception captured: ", message)

    def test_log_errors_false_logs_nothing(self, caplog):
        with caplog.at_level("DEBUG", logger="VibeShield"):
            handle_exception(raised(RuntimeError("x")), log_errors=False)
        assert caplog.records == []

    def test_single_line_escapes(self):
        assert to_single_line("a\nb\rc\td\x00e\x7ff\x85g\u2028h\u2029i") == "a\\nb\\rc\\td\\x00e\\x7ff\\x85g\\u2028h\\u2029i"


class TestLibraryLogger:
    """P-39: importing the package must leave logging configuration to the application."""

    def test_import_does_not_change_levels_or_add_output_handlers(self):
        script = (
            "import logging\n"
            "import vibeshield\n"
            "logger = logging.getLogger('VibeShield')\n"
            "assert logger.level == logging.NOTSET, logger.level\n"
            "assert logging.getLogger().level == logging.WARNING\n"
            "assert logging.getLogger().handlers == []\n"
            "assert [type(h).__name__ for h in logger.handlers] == ['NullHandler'], logger.handlers\n"
            "assert logger.propagate is True\n"
        )
        source = str(Path(__file__).resolve().parents[1] / "src")
        completed = subprocess.run(
            [sys.executable, "-B", "-c", script], env={"PYTHONPATH": source}, capture_output=True, text=True
        )
        assert completed.returncode == 0, completed.stderr

    def test_warnings_reach_the_application_once_it_configures_logging(self):
        script = (
            "import logging, sys\n"
            "import vibeshield\n"
            "logging.basicConfig(stream=sys.stdout, level=logging.WARNING, format='%(levelname)s %(name)s %(message)s')\n"
            "vibeshield.enforce_cors_policy({'allowed_origins': ['*']}, production=False)\n"
        )
        source = str(Path(__file__).resolve().parents[1] / "src")
        completed = subprocess.run(
            [sys.executable, "-B", "-c", script], env={"PYTHONPATH": source}, capture_output=True, text=True
        )
        assert completed.returncode == 0, completed.stderr
        assert re.match(
            r'^WARNING VibeShield \[VibeShield\] \[VS-CORS-[A-Z2-7]{8}\] CORS warning: Wildcard origin "\*" allows every origin\.',
            completed.stdout,
        )

    def test_reimporting_does_not_reset_an_application_level(self):
        logger = logging.getLogger("VibeShield")
        previous = logger.level
        try:
            logger.setLevel(logging.DEBUG)
            import vibeshield.core.errors.errors as errors_module

            importlib.reload(errors_module)
            assert logger.level == logging.DEBUG
        finally:
            logger.setLevel(previous)


# ==========================================
# 3. AUDIT LOGGING
# ==========================================
class TestAuditLogging:
    def test_timer_uses_integer_nanoseconds_and_reports_milliseconds(self):
        start = start_audit_timer()
        assert isinstance(start, int)
        time.sleep(0.025)
        duration = end_audit_timer(start)
        assert isinstance(duration, float)
        assert 20 <= duration < 2000

    def test_timer_reads_perf_counter_ns(self, monkeypatch):
        readings = iter([1_000_000_000, 1_012_345_678])
        monkeypatch.setattr(audit_log.time, "perf_counter_ns", lambda: next(readings))
        assert end_audit_timer(start_audit_timer()) == 12.345678

    def test_emits_the_documented_audit_line(self, capsys):
        log_audit("GET", "/api/users", 200, 12.3456)
        assert capsys.readouterr().out == "[VIBESHIELD AUDIT] GET /api/users - Status: 200 - Duration: 12.346ms\n"

    def test_emits_the_documented_performance_warning_line(self, capsys):
        log_performance_warning("POST", "/api/checkout", 600, 500)
        assert capsys.readouterr().out == (
            "[VIBESHIELD PERFORMANCE WARNING] POST /api/checkout - Duration: 600.000ms - Threshold: 500.000ms\n"
        )

    @pytest.mark.parametrize("duration,expected", [
        (0, "0.000"),
        (0.0004, "0.000"),
        (0.0005, "0.001"),
        (0.0625, "0.063"),
        (1.0005, "1.001"),
        (12.3456, "12.346"),
        (999.9996, "1000.000"),
        (1234567.891, "1234567.891"),
        (-1, "0.000"),
        (float("nan"), "0.000"),
        (float("inf"), "0.000"),
    ])
    def test_formats_milliseconds_like_typescript(self, duration, expected):
        assert format_milliseconds(duration) == expected

    def test_forged_line_break_in_the_path_stays_on_one_line(self, capsys):
        log_audit("GET", "/a\n[VIBESHIELD AUDIT] DELETE /admin - Status: 200 - Duration: 1.000ms", 404, 1)
        assert capsys.readouterr().out == (
            "[VIBESHIELD AUDIT] GET /a\\n[VIBESHIELD AUDIT] DELETE /admin - Status: 200 - Duration: 1.000ms"
            " - Status: 404 - Duration: 1.000ms\n"
        )

    def test_middleware_writes_the_audit_line_and_the_warning_for_a_real_request(self, capsys):
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        from vibeshield import VibeShieldASGIMiddleware

        app = FastAPI()
        app.add_middleware(VibeShieldASGIMiddleware, logging={"audit": True, "performance_threshold_ms": 5})

        @app.post("/api/orders", status_code=201)
        def create_order():
            time.sleep(0.015)
            return {"ok": True}

        capsys.readouterr()
        response = TestClient(app).post("/api/orders?x=1", json={})
        assert response.status_code == 201
        lines = capsys.readouterr().out.splitlines()
        assert len(lines) == 2
        assert re.match(r"^\[VIBESHIELD AUDIT\] POST /api/orders - Status: 201 - Duration: \d+\.\d{3}ms$", lines[0])
        assert re.match(
            r"^\[VIBESHIELD PERFORMANCE WARNING\] POST /api/orders - Duration: \d+\.\d{3}ms - Threshold: 5\.000ms$",
            lines[1],
        )

    def test_flask_error_response_has_the_shared_shape(self):
        from flask import Flask

        from vibeshield import VibeShieldWSGIMiddleware

        app = Flask(__name__)
        app.config["PROPAGATE_EXCEPTIONS"] = True
        app.wsgi_app = VibeShieldWSGIMiddleware(app.wsgi_app)

        @app.route("/boom")
        def boom():
            raise RuntimeError("postgres://admin:hunter2@10.0.0.5/prod")

        response = app.test_client().get("/boom")
        assert response.status_code == 500
        body = response.get_json()
        assert TRACKING_ID.match(body["trackingId"])
        assert body == {
            "error": "Internal Server Error",
            "message": f"An unexpected error occurred. Reference: {body['trackingId']}",
            "trackingId": body["trackingId"],
        }
