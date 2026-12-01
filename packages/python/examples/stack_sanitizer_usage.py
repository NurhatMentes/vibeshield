"""VibeShield stack sanitizer: usage example.

`sanitize_traceback` redacts what error messages and tracebacks tend to leak before they are logged.
`handle_exception` uses it for the server-side log line and answers the client with a masked body.
The script exits non-zero when a claim does not hold.

Run with: python examples/stack_sanitizer_usage.py
"""
import logging
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import handle_exception, sanitize_traceback

failures = 0


def check(label: str, ok: bool) -> None:
    global failures
    print(f"  {'✅' if ok else '❌'} {label}")
    if not ok:
        failures += 1


LEAKS = [
    ("a file path", "at /home/user/myapp/src/db.py:42", "myapp"),
    ("a database connection string", "connect failed: postgres://admin:s3cret@192.168.1.100/db", "s3cret"),
    ("credentials in an https URL", "GET https://user:hunter2@api.example.com/v1/items failed", "hunter2"),
    ("an Authorization header", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789", "abcdefghijklmnop"),
    ("a password pair", "login failed password=Tr0ub4dor3 for user", "Tr0ub4dor"),
    ("an API key", "using key sk-abcdefghijklmnopqrstuvwxyz123456", "abcdefghijklmnopqrstuv"),
    ("an IP address", "timeout talking to 10.20.30.40", "10.20.30.40"),
]

print("1. What is redacted")
for label, text, secret in LEAKS:
    output = sanitize_traceback(text)
    print(f"     {text}\n  -> {output}")
    check(f"{label} does not survive", secret not in output)

print("\n2. Ordinary text stays readable")
route = "GET /api/users/42 returned 500: text/html"
check("routes and content types are unchanged", sanitize_traceback(route) == route)

print("\n3. Sanitizing twice changes nothing (idempotent)")
once = sanitize_traceback("\n".join(text for _, text, _ in LEAKS))
check("sanitize(sanitize(x)) == sanitize(x)", sanitize_traceback(once) == once)

print("\n4. handle_exception: masked response, sanitized log")
records = []


class Collect(logging.Handler):
    def emit(self, record):
        records.append(record.getMessage())


logger = logging.getLogger("VibeShield")
collector = Collect()
logger.addHandler(collector)
logger.propagate = False
body, tracking_id = handle_exception(Exception("db down: postgres://admin:s3cret@10.0.0.5/app"))
logger.removeHandler(collector)
check("the client gets a masked body with a tracking ID", body["error"] == "Internal Server Error" and re.fullmatch(r"VS-[A-Z0-9]{8}", tracking_id) is not None)
check("the client body has no error text", "postgres" not in str(body))
check("the log line carries the same tracking ID", any(tracking_id in line for line in records))
check("the log line has no credentials", "s3cret" not in "\n".join(records))

if failures:
    print(f"\n{failures} check(s) failed", file=sys.stderr)
    sys.exit(1)
