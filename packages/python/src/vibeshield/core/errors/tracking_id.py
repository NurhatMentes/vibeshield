"""
VibeShield tracking IDs.

İzleme kimliği bir log kaydını tekil olarak bulmak içindir; `random` modülüyle üretilen
4 karakterlik kimlikler birkaç bin hatada çakışıyordu. Burada 40 bit CSPRNG çıktısı
sabit uzunlukta (8 karakter) base32 olarak yazılır.
"""

import base64
import secrets

# 5 bytes are exactly 8 base32 characters (no padding).
TRACKING_ID_BYTES = 5


def generate_tracking_id(prefix: str = "VS-") -> str:
    """Generates ``<prefix>XXXXXXXX``: eight upper-case base32 characters from a CSPRNG."""
    return prefix + base64.b32encode(secrets.token_bytes(TRACKING_ID_BYTES)).decode("ascii")
