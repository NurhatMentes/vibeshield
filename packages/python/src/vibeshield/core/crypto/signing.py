"""HMAC-SHA256 imzaları."""

import hashlib
import hmac
import re
from typing import Any

from .encoding import BytesInput, require_bytes, require_secret

# İmza tam 64 onaltılık karakterdir: tümü küçük ya da tümü büyük harf. Karışık harf, fazladan
# karakter ya da kısaltılmış imza reddedilir (TypeScript ile aynı kural).
_SIGNATURE = re.compile(r"(?:[0-9a-f]{64}|[0-9A-F]{64})\Z")


def _mac(data: Any, secret: Any) -> bytes:
    return hmac.new(require_secret(secret), require_bytes(data), hashlib.sha256).digest()


def generate_hmac(data: BytesInput, secret: BytesInput) -> str:
    """HMAC-SHA256 signature of `data` as 64 lower-case hex characters.

    Raises `VibeShieldCryptoError` for an empty / non-str, non-bytes `secret` or `data`.
    """
    return _mac(data, secret).hex()


def verify_hmac(data: BytesInput, signature: str, secret: BytesInput) -> bool:
    """Constant-time verification of a `generate_hmac` signature.

    The signature must be exactly 64 hex characters (all lower-case or all upper-case); anything
    else is `False`. Raises `VibeShieldCryptoError` only for an unusable `secret` or `data`.
    """
    expected = _mac(data, secret)
    if not isinstance(signature, str) or not _SIGNATURE.match(signature):
        return False
    return hmac.compare_digest(expected, bytes.fromhex(signature))
