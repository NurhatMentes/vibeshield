"""
Kripto yardımcılarının tek hata türü. İletiler sabittir ve iki dilde aynıdır (test-vectors/crypto.json);
hiçbir ileti gizli anahtarı, düz metni ya da şifreli metni taşımaz.
"""

from types import MappingProxyType
from typing import Optional

CRYPTO_ERROR_MESSAGES = MappingProxyType({
    "invalid_secret": "Secret must be a string of at least 32 characters or a byte sequence of at least 32 bytes",
    "invalid_input": "Input must be a well-formed string or a byte sequence",
    "invalid_plaintext": "Value cannot be encrypted",
    "malformed_ciphertext": "Malformed ciphertext",
    "decryption_failed": "Decryption failed",
    "legacy_not_allowed": "Legacy ciphertext is not allowed",
    "plaintext_not_allowed": "Value is not encrypted",
    "nesting_too_deep": "Value nesting exceeds the maximum depth",
    "invalid_password_options": "Invalid password hashing options",
})


class VibeShieldCryptoError(Exception):
    """Raised by the crypto helpers. `code` is one of `CRYPTO_ERROR_MESSAGES`; `field` is the
    (configured) field name when the error comes from field encryption. Never carries a value."""

    def __init__(self, code: str, field: Optional[str] = None):
        super().__init__(CRYPTO_ERROR_MESSAGES[code])
        self.code = code
        self.field = field
