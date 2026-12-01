"""
VibeShield CORS Security — Usage Example

Validates CORS configurations, refuses insecure ones at startup and resolves the response
headers for a request origin.

Run with: python examples/cors_usage.py

The environment is passed explicitly (`production=True/False`) so the output does not depend on
environment variables. Without it VibeShield assumes production unless NODE_ENV / ENV /
PYTHON_ENV / VIBESHIELD_ENV is development, dev, test or local.
"""

import logging
import os
import re
import sys

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield.core.network.cors_validator import validate_cors_config
from vibeshield.core.network.cors_security import VibeShieldCorsError, enforce_cors_policy, resolve_cors_headers

# VibeShield does not configure logging; the application decides where its findings go.
logging.basicConfig(stream=sys.stdout, level=logging.WARNING, format="%(levelname)s %(message)s")

print("=============================================================")
print("🔒 VIBESHIELD CORS SECURITY VALIDATION DEMO")
print("=============================================================\n")

# === CASE 1: Wildcard origin with credentials (always an error) ===
print("--- CASE 1: Wildcard Origin With Credentials ---")
wildcard_result = validate_cors_config({"allowed_origins": ["*"], "allow_credentials": True}, production=True)
print(f"Valid: {wildcard_result['valid']}")
print(f"Errors: {wildcard_result['errors']}")
print()

# === CASE 2: The `cors` package shape is understood too ===
print("--- CASE 2: cors-Package Shape, Reflecting Every Origin ---")
reflect_result = validate_cors_config({"origin": True, "credentials": True}, production=True)
print(f"Valid: {reflect_result['valid']}")
print(f"Errors: {reflect_result['errors']}")
print()

# === CASE 3: Subdomain wildcard over a hosting domain, regular-expression origin (never accepted) ===
print("--- CASE 3: Over-Broad Wildcard And Regular-Expression Origin ---")
broad_result = validate_cors_config(
    {"allowed_origins": ["https://*.vercel.app", re.compile(r"example\.com$")]}, production=True
)
print(f"Valid: {broad_result['valid']}")
print(f"Errors: {broad_result['errors']}")
print()

# === CASE 4: Dangerous methods and sensitive exposed headers ===
print("--- CASE 4: Dangerous Methods (error) And Sensitive Exposed Headers (warning) ---")
methods_result = validate_cors_config(
    {
        "allowed_origins": ["https://example.com"],
        "allowed_methods": "GET, POST, TRACE",
        "exposed_headers": ["Authorization", "Set-Cookie"],
    },
    production=True,
)
print(f"Valid: {methods_result['valid']}")
print(f"Errors: {methods_result['errors']}")
print(f"Warnings: {methods_result['warnings']}")
print()

# === CASE 5: A misspelled key is reported, not silently ignored ===
print("--- CASE 5: Unknown Key ---")
typo_result = validate_cors_config({"alowed_origins": ["https://myapp.com"]}, production=True)
print(f"Valid: {typo_result['valid']}")
print(f"Warnings: {typo_result['warnings']}")
print()

# === CASE 6: Secure production config ===
secure_config = {
    "allowed_origins": ["https://myapp.com", "https://*.customers.myapp.com"],
    "allowed_methods": ["GET", "POST", "PUT"],
    "allowed_headers": ["Content-Type", "Authorization"],
    "exposed_headers": ["X-Request-Id"],
    "max_age": 3600,
}
print("--- CASE 6: Secure Production Config ---")
secure_result = validate_cors_config(secure_config, production=True)
print(f"Valid: {secure_result['valid']}")
print(f"Warnings: {secure_result['warnings']}")
print()

# === CASE 7: Enforcement at startup ===
print("--- CASE 7: Enforcement (development returns allowed=False, production raises) ---")
enforcement = enforce_cors_policy({"allowed_origins": ["*"], "allow_credentials": True}, production=False)
print(f"Development -> allowed: {enforcement['allowed']} | tracking ID: {enforcement['tracking_id']}")
try:
    enforce_cors_policy({"allowed_origins": ["*"], "allow_credentials": True}, production=True)
    print("Production -> NOT REFUSED (unexpected)")
except VibeShieldCorsError as error:
    print(f"Production -> raised: {error}")
print(f"Secure config -> allowed: {enforce_cors_policy(secure_config, production=True)['allowed']}")
print()

# === CASE 8: Resolving headers per request ===
print("--- CASE 8: Response Headers Per Request Origin ---")
for origin in [
    "https://myapp.com",
    "https://acme.customers.myapp.com",
    "https://myapp.com.evil.example",
    "https://evilmyapp.com",
    "null",
]:
    print(f"{origin} -> {resolve_cors_headers(origin, secure_config, production=True)}")
print(f"Preflight -> {resolve_cors_headers('https://myapp.com', secure_config, production=True, preflight=True)}")

print("\n=============================================================")
print("💡 TIP: Call enforce_cors_policy once at startup and")
print("   resolve_cors_headers for every request.")
print("=============================================================")
