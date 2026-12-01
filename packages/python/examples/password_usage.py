"""
VibeShield Weak Password Policy Protector — Usage Example

Demonstrates how to validate passwords, calculate Shannon entropy,
generate reports, and use the decorator. Every case states the verdict it
expects; the script exits with an error if a verdict differs.

Run with: python examples/password_usage.py
"""

import os
import sys

# Reconfigure stdout to support UTF-8 characters (like emojis) on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import (
    validate_password,
    calculate_shannon_entropy,
    generate_password_policy_report,
    validate_password_policy,
)

print("=============================================================")
print("[SECURE] VIBESHIELD WEAK PASSWORD POLICY PROTECTOR DEMO")
print("=============================================================\n")

mismatches = 0

# 1. Shannon entropy: alphabet spread per character, not strength
print("--- 1. Shannon Entropy (bits per character) vs. Estimated Strength ---")
for pwd in ["aaaaa", "abcdef", "password123", "Tr0ub4dor&3Secure!"]:
    entropy = calculate_shannon_entropy(pwd)
    bits = validate_password(pwd)["estimated_bits"]
    print(f"Password: {pwd:<22} Entropy: {entropy:.4f} bits/char   Estimated strength: {bits} bits")
print()

# 2. Validation & Assessment Reports
print("--- 2. Validation & Assessment Reports ---")
user_context = {
    "username": "john_doe",
    "firstName": "John",
    "lastName": "Doering",
    "email": "john.doe@company.com",
    "birthDate": "1990-12-31",
}

passwords_to_assess = [
    ("Common password", "123456", False),
    ("Decorated common password", "P@ssw0rd1234", False),
    ("Common word + year", "Welcome2025!", False),
    ("Context leak (username)", "john_doe_Kq7!vTx2", False),
    ("Too short (minimum 12)", "Zk7!vTx2#Lm", False),
    ("No complexity (only lowercase)", "vkqmzwpxhgtbnr", False),
    ("Repetitive characters", "aaabbbccc123!!!", False),
    ("Sequential characters", "abcdef123xyz!!!", False),
    ("Keyboard walk", "1qaz2wsx3edc!Q", False),
    ("Padded common word", "Summer2025!!x", False),
    ("Name with decoration", "Elizabeth123!", False),
    ("Disguised common word", "P.a.s.s.w.o.r.d.1", False),
    ("Published passphrase", "correct horse battery staple", False),
    ("Valid, strong", "Tr0ub4dor&3Secure!", True),
    ("Long passphrase (no digits or symbols needed)", "plum tangle vortex harbor", True),
]

for label, pwd, expect_valid in passwords_to_assess:
    # Demo girdileri sahtedir; gerçek parolaları asla günlüğe yazmayın.
    print(f'Analyzing: "{pwd}" - {label} (expected: {"ACCEPTED" if expect_valid else "REJECTED"})')
    print(generate_password_policy_report(pwd, context=user_context))
    print()
    if validate_password(pwd, user_context)["valid"] is not expect_valid:
        mismatches += 1

# 3. Decorator on a real Flask view
print("--- 3. Decorator Demonstration (Flask) ---")
try:
    from flask import Flask
except ImportError:
    print("Flask is not installed; skipping the decorator demonstration (pip install flask).")
else:
    app = Flask(__name__)

    @app.post("/password")
    @validate_password_policy(min_length=12, field="new_password", context_fields=("username", "email"))
    def change_password():
        return {"status": "password changed"}

    client = app.test_client()
    requests = [
        ("strong password (JSON)", {"json": {"username": "john_doe", "new_password": "Tr0ub4dor&3Secure!"}}, 200),
        ("strong password (form)", {"data": {"username": "john_doe", "new_password": "Tr0ub4dor&3Secure!"}}, 200),
        ("weak password", {"json": {"username": "john_doe", "new_password": "Summer2025!!"}}, 400),
        # İstemcinin gönderdiği "context" yok sayılır; karşılaştırma isteğin kendi alanlarıyla yapılır.
        ("client-supplied context", {"json": {"username": "alice", "new_password": "Alice-2025-xyzK!", "context": {}}}, 400),
        ("password is not a string", {"json": {"new_password": 123456789012}}, 400),
        ("body is not an object", {"json": [1, 2]}, 400),
    ]
    for label, kwargs, expect_status in requests:
        response = client.post("/password", **kwargs)
        print(f"{label}: HTTP {response.status_code} (expected: {expect_status})")
        if response.status_code != expect_status:
            mismatches += 1
print()

print("=============================================================")
print("TIP: Use this protector in registration and password change")
print("     endpoints to prevent users from selecting weak passwords.")
print("=============================================================")

if mismatches:
    print(f"{mismatches} case(s) did not produce the expected verdict", file=sys.stderr)
    sys.exit(1)
