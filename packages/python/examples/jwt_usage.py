"""
VibeShield JWT Security — Usage Example

This file demonstrates how to integrate VibeShield's JWT secret
validator into your application's startup routine. Every case states the
verdict it expects; the script exits with an error if a verdict differs.

Run with: python examples/jwt_usage.py
"""

import base64
import os
import sys

# Reconfigure stdout to support UTF-8 characters (like emojis) on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield.core.auth.jwt_validator import validate_jwt_secret
from vibeshield.core.auth.jwt_security import VibeShieldJwtSecurityError, enforce_jwt_security


print("=============================================================")
print("🔐 VIBESHIELD JWT SECRET VALIDATION DEMO")
print("=============================================================\n")

cases = [
    ("AI-Generated Weak Secret", "mysecret", False),
    ("Short Secret (HS256 needs 32 bytes)", "Ab3$zQ9!", False),
    ("All-Digit Secret", "98765432101234567890123456789012", False),
    ("Repeating Pattern", "abcabcabcabcabcabcabcabcabcabcabcabc", False),
    ("Long, But Built From Defaults", "super-secret-jwt-key-change-me-in-production", False),
    ('Published Documentation Value (sha256 of "password")', "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8", False),
    ("Structured, Not Random", "00112233445566778899aabbccddeeff", False),
    ("Keyboard Walk", "qwertyuiopasdfghjklzxcvbnm1234567890", False),
    ("Strong Secret: openssl rand -base64 48 (PASS)", base64.b64encode(os.urandom(48)).decode("ascii"), True),
    ("Strong Secret: openssl rand -hex 32 (PASS)", os.urandom(32).hex(), True),
    ("Random Secret Behind a Prefix (PASS)", "sk_test_" + os.urandom(24).hex(), True),
]

mismatches = 0
for index, (title, secret, expect_valid) in enumerate(cases, start=1):
    result = validate_jwt_secret(secret)
    print(f"--- CASE {index}: {title} ---")
    # Örnek girdiler sahte veya tek kullanımlıktır; gerçek bir sırrı asla yazdırmayın.
    print(f'Input:  "{secret}"')
    print(f"Valid: {result['valid']} (expected: {expect_valid})")
    print(f"Estimated strength: {result['estimated_bits']} bits")
    print(f"Errors: {result['errors']}")
    print(f"Warnings: {result['warnings']}")
    print()
    if result["valid"] is not expect_valid:
        mismatches += 1

# ── Enforcement ──────────────────────────────────────────────────────
print(f"--- CASE {len(cases) + 1}: Enforcement at Startup ---")
configured = os.environ.get("JWT_SECRET", "changeme")

# Without raising: inspect the result yourself.
soft = enforce_jwt_security(configured, throw_on_insecure=False)
print(f"throw_on_insecure=False -> allowed: {soft['allowed']} | tracking ID: {soft['tracking_id']}")

# The production default: an insecure secret raises, so the app cannot start with it.
try:
    enforce_jwt_security(configured, throw_on_insecure=True)
    print("throw_on_insecure=True  -> secret accepted")
except VibeShieldJwtSecurityError as error:
    print(f"throw_on_insecure=True  -> raised VibeShieldJwtSecurityError [{error.tracking_id}]")
print()

print("=============================================================")
print("💡 TIP: Set a strong secret via env var:")
print("   export JWT_SECRET=$(openssl rand -base64 48)")
print("=============================================================")

if mismatches:
    print(f"{mismatches} case(s) did not produce the expected verdict", file=sys.stderr)
    sys.exit(1)
