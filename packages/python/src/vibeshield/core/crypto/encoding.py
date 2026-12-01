"""Gizli anahtar / veri girdileri ve katı (kurallı) base64, base64url, hex çözücüleri."""

import base64
import binascii
import re
from typing import Any, Optional, Union

from .crypto_error import VibeShieldCryptoError

# Metin (UTF-8) ya da ham baytlar.
BytesInput = Union[str, bytes, bytearray]

MIN_SECRET_LENGTH = 32

_BASE64URL = re.compile(r"[A-Za-z0-9_-]*\Z")
_BASE64 = re.compile(r"[A-Za-z0-9+/]*={0,2}\Z")
_HEX = re.compile(r"[0-9a-fA-F]*\Z")


def to_bytes(value: Any) -> Optional[bytes]:
    """Metni ya da baytları `bytes`'a çevirir; başka tür ve eşsiz vekil taşıyan metin için `None`."""
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError:
            return None
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    return None


def require_bytes(value: Any) -> bytes:
    """İmzalanacak / özetlenecek veri: metin ya da bayt; başka tür hatadır."""
    data = to_bytes(value)
    if data is None:
        raise VibeShieldCryptoError("invalid_input")
    return data


def require_secret(secret: Any) -> bytes:
    """Boş olmayan gizli anahtar (HMAC ve eski biçimlerin çözümü için)."""
    data = to_bytes(secret)
    if not data:
        raise VibeShieldCryptoError("invalid_secret")
    return data


def require_strong_secret(secret: Any) -> bytes:
    """
    Şifreleme anahtarı: en az 32 karakterlik metin ya da en az 32 bayt. HKDF bir parola güçlendirme
    işlevi DEĞİLDİR; kısa/tahmin edilebilir bir anahtar kaba kuvvetle bulunur, bu yüzden reddedilir.
    """
    data = require_secret(secret)
    if len(secret) < MIN_SECRET_LENGTH:
        raise VibeShieldCryptoError("invalid_secret")
    return data


def encode_base64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def encode_base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def decode_base64url(text: str) -> Optional[bytes]:
    """Dolgusuz base64url; yalnızca kurallı (yeniden kodlandığında aynı) metin kabul edilir."""
    if not _BASE64URL.match(text) or len(text) % 4 == 1:
        return None
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    return data if encode_base64url(data) == text else None


def decode_base64(text: str) -> Optional[bytes]:
    """Dolgulu standart base64; geçersiz karakterleri sessizce atlamaz."""
    if not _BASE64.match(text):
        return None
    try:
        data = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None
    return data if encode_base64(data) == text else None


def decode_hex(text: str) -> Optional[bytes]:
    if len(text) % 2 != 0 or not _HEX.match(text):
        return None
    return bytes.fromhex(text)
