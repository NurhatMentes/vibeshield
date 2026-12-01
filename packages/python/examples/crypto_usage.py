"""
VibeShield Crypto Helpers — Usage Example

Field encryption (AES-256-GCM), HMAC signatures and password hashing.

Run with: python examples/crypto_usage.py
"""

import asyncio
import json
import os
import re
import secrets
import sys

# Allow importing from vibeshield/
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from vibeshield import (
    VibeShieldCryptoError,
    decrypt_aes,
    encrypt_aes,
    generate_hmac,
    hash_password_async,
    needs_rehash,
    process_crypto_fields,
    verify_hmac,
    verify_password_async,
)

# In production: a random secret from the environment, e.g. `openssl rand -base64 32`.
SECRET = secrets.token_urlsafe(32)


def attempt(run) -> str:
    try:
        return f"returned {json.dumps(run())}"
    except VibeShieldCryptoError as error:
        return f"raised VibeShieldCryptoError ({error.code}): {error}"


async def main() -> None:
    print("=============================================================")
    print("🔐 VIBESHIELD CRYPTO HELPERS DEMO")
    print("=============================================================\n")

    print("--- CASE 1: Types survive encryption ---")
    for value in ("123", 123, True, None, {"last4": "4444"}):
        cipher_text = encrypt_aes(value, SECRET, context="card")
        back = decrypt_aes(cipher_text, SECRET, context="card")
        print(f"{json.dumps(value)} -> {cipher_text[:18]}… -> {json.dumps(back)} ({type(back).__name__})")
    print()

    print("--- CASE 2: Failures raise, they never return a placeholder ---")
    cipher_text = encrypt_aes("999-88-7777", SECRET, context="ssn")
    parts = cipher_text.split(":")
    parts[5] = ("B" if parts[5].startswith("A") else "A") + parts[5][1:]  # change the authentication tag
    tampered = ":".join(parts)
    print("Right key and field:   ", attempt(lambda: decrypt_aes(cipher_text, SECRET, context="ssn")))
    print("Wrong key:             ", attempt(lambda: decrypt_aes(cipher_text, os.urandom(32), context="ssn")))
    print("Moved to another field:", attempt(lambda: decrypt_aes(cipher_text, SECRET, context="iban")))
    print("Tampered:              ", attempt(lambda: decrypt_aes(tampered, SECRET, context="ssn")))
    print("Not a ciphertext:      ", attempt(lambda: decrypt_aes("999-88-7777", SECRET)))
    print("Short secret:          ", attempt(lambda: encrypt_aes("x", "too-short")))
    print()

    print("--- CASE 3: Encrypting named fields of a record ---")
    record = {"user": "Ada", "ssn": "999-88-7777", "cards": [{"creditCard": "4111-2222-3333-4444", "expiryYear": 2030}]}
    stored = process_crypto_fields(record, ["ssn", "creditCard"], True, SECRET)
    print("Stored:   ", re.sub(r'vs2:[^"]+', lambda match: match.group()[:14] + "…", json.dumps(stored)))
    print("Read back:", json.dumps(process_crypto_fields(stored, ["ssn", "creditCard"], False, SECRET)))
    print()

    print("--- CASE 4: HMAC signatures (constant-time verification) ---")
    payload = '{"event":"invoice.paid","id":42}'
    signature = generate_hmac(payload, SECRET)
    print("Signature:", signature)
    print("Valid signature:        ", verify_hmac(payload, signature, SECRET))
    print("Changed payload:        ", verify_hmac(payload.replace("42", "43"), signature, SECRET))
    print("Signature + extra bytes:", verify_hmac(payload, signature + "00", SECRET))
    print()

    print("--- CASE 5: Password hashing (PBKDF2-HMAC-SHA512, in a worker thread) ---")
    hashed = await hash_password_async("correct horse battery staple")
    print("Stored hash:", hashed[:40] + "…")
    print("Correct password:", await verify_password_async("correct horse battery staple", hashed))
    print("Wrong password:  ", await verify_password_async("Tr0ub4dor&3", hashed))
    print("Malformed hash:  ", await verify_password_async("correct horse battery staple", hashed + "zz"))
    print("Needs rehash (current settings):   ", needs_rehash(hashed))
    print("Needs rehash (target 600,000):     ", needs_rehash(hashed, iterations=600_000))


if __name__ == "__main__":
    asyncio.run(main())
