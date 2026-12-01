"""
Parola özeti: `pbkdf2-sha512$<iterations>$<salt b64>$<hash b64>`.

Tuz 16 rastgele bayttır ve HAM bayt olarak kullanılır; biçim iki dilde aynıdır, özetler diller arasında
doğrulanır. Yineleme sayısı özetin içinde durur; böylece ileride artırılabilir.
"""

import asyncio
import hashlib
import hmac
import os
import re
from typing import Any, NamedTuple, Optional

from .crypto_error import VibeShieldCryptoError
from .encoding import BytesInput, decode_base64, encode_base64, to_bytes

PBKDF2_DEFAULT_ITERATIONS = 210_000
# Eski biçimin sayısından zayıf özet üretilmez ve doğrulanmaz.
PBKDF2_MIN_ITERATIONS = 100_000
# Saklanan özetteki dev bir sayı tek doğrulamayla işlemciyi kilitleyemesin diye üst sınır.
PBKDF2_MAX_ITERATIONS = 10_000_000

_ALGORITHM = "pbkdf2-sha512"
_SALT_BYTES = 16
_MAX_SALT_BYTES = 64
_HASH_BYTES = 64
_LEGACY_ITERATIONS = 100_000
# Parola girdisinin üst sınırı (bayt). PBKDF2-HMAC, özet bloğundan (SHA-512 için 128 bayt) uzun parolayı
# önce özetler; sınırsız girdi yalnızca işlemci harcatır.
MAX_PASSWORD_BYTES = 4096

_ITERATIONS = re.compile(r"[1-9][0-9]{0,7}\Z")
_LEGACY_SALT = re.compile(r"[0-9a-f]{32}\Z")
_LEGACY_HASH = re.compile(r"[0-9a-f]{128}\Z")


class _ParsedHash(NamedTuple):
    legacy: bool
    iterations: int
    salt: bytes
    derived: bytes


def _resolve_iterations(iterations: Any) -> int:
    if iterations is None:
        return PBKDF2_DEFAULT_ITERATIONS
    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise VibeShieldCryptoError("invalid_password_options")
    if not PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
        raise VibeShieldCryptoError("invalid_password_options")
    return iterations


def _require_password(password: Any) -> bytes:
    data = to_bytes(password)
    if not data or len(data) > MAX_PASSWORD_BYTES:
        raise VibeShieldCryptoError("invalid_input")
    return data


def _derive(password: bytes, salt: bytes, iterations: int) -> bytes:
    return hashlib.pbkdf2_hmac("sha512", password, salt, iterations, dklen=_HASH_BYTES)


def _parse(stored_hash: Any) -> Optional[_ParsedHash]:
    """
    Saklanan özeti katı biçimde ayrıştırır: parça sayısı, kurallı base64, uzunluklar ve yineleme
    sınırları tutmuyorsa `None`.
    """
    if not isinstance(stored_hash, str) or len(stored_hash) > 512:
        return None
    parts = stored_hash.split("$")

    if len(parts) == 4 and parts[0] == _ALGORITHM:
        if not _ITERATIONS.match(parts[1]):
            return None
        iterations = int(parts[1])
        if not PBKDF2_MIN_ITERATIONS <= iterations <= PBKDF2_MAX_ITERATIONS:
            return None
        salt = decode_base64(parts[2])
        derived = decode_base64(parts[3])
        if salt is None or derived is None:
            return None
        if not _SALT_BYTES <= len(salt) <= _MAX_SALT_BYTES or len(derived) != _HASH_BYTES:
            return None
        return _ParsedHash(False, iterations, salt, derived)

    # Eski biçim `pbkdf2$<salt hex>$<hash hex>`: Python tuzu çözülmüş BAYT olarak kullanıyordu
    # (TypeScript ise onaltılık metni); bu yüzden eski özetler yalnızca üretildikleri dilde doğrulanır.
    if len(parts) == 3 and parts[0] == "pbkdf2":
        if not _LEGACY_SALT.match(parts[1]) or not _LEGACY_HASH.match(parts[2]):
            return None
        return _ParsedHash(True, _LEGACY_ITERATIONS, bytes.fromhex(parts[1]), bytes.fromhex(parts[2]))
    return None


def hash_password(password: BytesInput, *, iterations: Optional[int] = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA512 and a random 16-byte salt.

    The password must be 1 to 4,096 bytes of UTF-8. Note that PBKDF2-HMAC replaces a password longer
    than 128 bytes with its SHA-512 digest, so such a password and the raw bytes of that digest verify
    against the same hash.

    `iterations` defaults to 210,000 (minimum 100,000, maximum 10,000,000). BLOCKS the calling
    thread for the whole derivation; in async code use `hash_password_async`. The function is
    thread-safe and releases the GIL while deriving, so it can also be run in a worker thread.
    """
    count = _resolve_iterations(iterations)
    secret = _require_password(password)
    salt = os.urandom(_SALT_BYTES)
    return f"{_ALGORITHM}${count}${encode_base64(salt)}${encode_base64(_derive(secret, salt, count))}"


def verify_password(password: BytesInput, stored_hash: str) -> bool:
    """Verify a password against a stored hash in constant time.

    Returns `False` (never raises) for a wrong password, a malformed stored hash or an iteration
    count outside the accepted bounds. BLOCKS the calling thread; see `verify_password_async`.
    """
    parsed = _parse(stored_hash)
    secret = to_bytes(password)
    if parsed is None or secret is None or len(secret) > MAX_PASSWORD_BYTES:
        return False
    return hmac.compare_digest(_derive(secret, parsed.salt, parsed.iterations), parsed.derived)


async def hash_password_async(password: BytesInput, *, iterations: Optional[int] = None) -> str:
    """Non-blocking `hash_password`: the derivation runs in a worker thread."""
    return await asyncio.to_thread(lambda: hash_password(password, iterations=iterations))


async def verify_password_async(password: BytesInput, stored_hash: str) -> bool:
    """Non-blocking `verify_password`: the derivation runs in a worker thread."""
    return await asyncio.to_thread(verify_password, password, stored_hash)


def needs_rehash(stored_hash: str, *, iterations: Optional[int] = None) -> bool:
    """`True` when a stored hash should be replaced after the next successful login: the legacy
    `pbkdf2$...` format, fewer iterations than `iterations` (default: the current default), or a
    string that is not a valid hash at all."""
    target = _resolve_iterations(iterations)
    parsed = _parse(stored_hash)
    return parsed is None or parsed.legacy or parsed.iterations < target
