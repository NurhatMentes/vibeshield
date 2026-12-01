"""
AES-256-GCM değer şifrelemesi.

Şifreli metin biçimi v2 (iki dilde aynı, test-vectors/crypto.json):

    vs2:<kind>:<salt b64url>:<iv b64url>:<ciphertext b64url>:<tag b64url>

- `kind`: `s` = düz metin özgün METİNDİR (çözülünce aynen o metin döner, JSON olarak yorumlanmaz);
  `j` = değer metin olmayan bir JSON değeriydi (sayı, bool, None, liste, sözlük) ve JSON olarak yazıldı.
  Böylece türler gidiş-dönüşte korunur: `"123"` metin, `123` sayı kalır.
- Anahtar: HKDF-SHA256(secret, salt, info = `vibeshield-encryption-v2:<kind>`); tür anahtara bağlıdır,
  `s` <-> `j` değiştirilen şifreli metin doğrulanmaz.
- AES-256-GCM, 12 baytlık IV, TAM 16 baytlık etiket; AAD = `vibeshield:v2:<context>` (alan adı):
  başka bir alana taşınan şifreli metin çözülmez.
"""

import hashlib
import hmac
import os
from typing import Any, Callable, List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .crypto_error import VibeShieldCryptoError
from .json_value import canonical_json, parse_stored_json
from .encoding import (
    BytesInput,
    decode_base64,
    decode_base64url,
    decode_hex,
    encode_base64url,
    require_secret,
    require_strong_secret,
)

V2_PREFIX = "vs2:"
LEGACY_PREFIX = "gcm:"

_SALT_BYTES = 16
_IV_BYTES = 12
_TAG_BYTES = 16
_KEY_BYTES = 32
_V2_INFO = "vibeshield-encryption-v2:"
_V2_AAD = "vibeshield:v2:"
_LEGACY_INFO = b"vibeshield-encryption-v1"

# Daha uzun metinler ayrıştırılmadan reddedilir (20 MB'lık bozuk bir metin `split` ile bölünmez).
MAX_CIPHERTEXT_LENGTH = 16 * 1024 * 1024


def _hkdf_sha256(secret: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 (RFC 5869); Python'un standart kitaplığında yoktur."""
    pseudo_random_key = hmac.new(salt, secret, hashlib.sha256).digest()
    output = b""
    block = b""
    counter = 1
    while len(output) < length:
        block = hmac.new(pseudo_random_key, block + info + bytes([counter]), hashlib.sha256).digest()
        output += block
        counter += 1
    return output[:length]


def _context_of(context: Any) -> str:
    if context is None:
        return ""
    if not isinstance(context, str):
        raise VibeShieldCryptoError("invalid_input")
    try:
        context.encode("utf-8")
    except UnicodeEncodeError:
        raise VibeShieldCryptoError("invalid_input") from None
    return context


def _encode_plaintext(value: Any) -> Tuple[str, bytes]:
    if isinstance(value, str):
        try:
            return "s", value.encode("utf-8")
        except UnicodeEncodeError:
            # Eşsiz vekil: UTF-8 olarak yazılamaz.
            raise VibeShieldCryptoError("invalid_plaintext") from None
    # Düz JSON değeri olmayan her şey (bytes, set, tuple, NaN, güvensiz tam sayı ...) reddedilir.
    return "j", canonical_json(value).encode("utf-8")


def _derive_v2_key(secret: bytes, salt: bytes, kind: str) -> bytes:
    return _hkdf_sha256(secret, salt, (_V2_INFO + kind).encode("ascii"), _KEY_BYTES)


def _seal(kind: str, plaintext: bytes, secret: bytes, context: str, salt: bytes, iv: bytes) -> str:
    sealed = AESGCM(_derive_v2_key(secret, salt, kind)).encrypt(iv, plaintext, (_V2_AAD + context).encode("utf-8"))
    encrypted, tag = sealed[:-_TAG_BYTES], sealed[-_TAG_BYTES:]
    result = f"{V2_PREFIX}{kind}:" + ":".join(encode_base64url(part) for part in (salt, iv, encrypted, tag))
    # Çözülemeyecek kadar uzun bir şifreli metin hiç üretilmez.
    if len(result) > MAX_CIPHERTEXT_LENGTH:
        raise VibeShieldCryptoError("invalid_plaintext")
    return result


def encrypt_aes(value: Any, secret: BytesInput, *, context: Optional[str] = None) -> str:
    """Encrypt a value with AES-256-GCM (fresh salt and IV per call) and return a `vs2:` string.

    A `str` is stored as-is; any other JSON value (number, bool, None, list, dict) is serialised,
    and `decrypt_aes` returns it with the same type. `context` (the field name) is bound to the
    ciphertext as associated data.

    Raises `VibeShieldCryptoError` for a secret shorter than 32 characters / bytes and for a value
    that is not a plain JSON value (NaN, bytes, set, tuple, a dict with non-str keys, an integer beyond
    ±(2**53 − 1), -0.0, a string with a lone surrogate ...). Send large integers as strings.
    """
    key = require_strong_secret(secret)
    bound = _context_of(context)
    kind, plaintext = _encode_plaintext(value)
    return _seal(kind, plaintext, key, bound, os.urandom(_SALT_BYTES), os.urandom(_IV_BYTES))


def seal_for_test_vectors(value: Any, secret: BytesInput, context: str, salt: bytes, iv: bytes) -> str:
    """
    YALNIZCA ortak test vektörleri için: tuz ve IV dışarıdan verilir, böylece iki dilin aynı girdiden
    aynı şifreli metni ürettiği sınanabilir. Aynı (anahtar, tuz, IV) üçlüsünü iki kez kullanmak GCM'i
    kırar; uygulama kodu `encrypt_aes` kullanmalıdır. Paket kökünden dışa aktarılmaz.
    """
    if len(salt) != _SALT_BYTES or len(iv) != _IV_BYTES:
        raise VibeShieldCryptoError("invalid_input")
    kind, plaintext = _encode_plaintext(value)
    return _seal(kind, plaintext, require_strong_secret(secret), _context_of(context), bytes(salt), bytes(iv))


def _open(key: bytes, iv: bytes, encrypted: bytes, tag: bytes, aad: Optional[bytes]) -> bytes:
    """GCM çözümü; etiket tam 16 bayt olmalıdır (kısaltılmış etiket sahteciliği kolaylaştırır)."""
    if len(iv) != _IV_BYTES or len(tag) != _TAG_BYTES:
        raise VibeShieldCryptoError("malformed_ciphertext")
    try:
        return AESGCM(key).decrypt(iv, encrypted + tag, aad)
    except InvalidTag:
        raise VibeShieldCryptoError("decryption_failed") from None


def _decode_text(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise VibeShieldCryptoError("decryption_failed") from None


def _decode_all(parts: List[str], decode: Callable[[str], Optional[bytes]]) -> List[bytes]:
    decoded = [decode(part) for part in parts]
    if any(item is None for item in decoded):
        raise VibeShieldCryptoError("malformed_ciphertext")
    return decoded


def _decrypt_v2(cipher_text: str, secret: Any, context: str) -> Any:
    parts = cipher_text.split(":")
    if len(parts) != 6 or parts[1] not in ("s", "j"):
        raise VibeShieldCryptoError("malformed_ciphertext")
    kind = parts[1]
    salt, iv, encrypted, tag = _decode_all(parts[2:], decode_base64url)
    if len(salt) != _SALT_BYTES:
        raise VibeShieldCryptoError("malformed_ciphertext")

    key = _derive_v2_key(require_strong_secret(secret), salt, kind)
    text = _decode_text(_open(key, iv, encrypted, tag, (_V2_AAD + context).encode("utf-8")))
    if kind == "s":
        return text
    try:
        return parse_stored_json(text)
    except (ValueError, RecursionError):
        raise VibeShieldCryptoError("decryption_failed") from None


def _decrypt_legacy(cipher_text: str, secret: Any) -> str:
    """
    Eski biçimler (yalnızca çözme): AAD yoktur, bu yüzden alana bağlı değildirler.
        gcm:enc:<salt>:<ciphertext>:<iv>:<tag>   (base64, HKDF)
        gcm:enc:<ciphertext>:<iv>:<tag>          (base64, SHA-256 anahtar)
        gcm:<iv>:<tag>:<ciphertext>              (hex, SHA-256 anahtar)
    Değer her zaman tuttuğu METİN olarak döner (JSON olarak yorumlanmaz).
    """
    parts = cipher_text.split(":")
    material = require_secret(secret)

    if len(parts) == 6 and parts[1] == "enc":
        salt, encrypted, iv, tag = _decode_all(parts[2:], decode_base64)
        if len(salt) != _SALT_BYTES:
            raise VibeShieldCryptoError("malformed_ciphertext")
        key = _hkdf_sha256(material, salt, _LEGACY_INFO, _KEY_BYTES)
        return _decode_text(_open(key, iv, encrypted, tag, None))
    if len(parts) == 5 and parts[1] == "enc":
        encrypted, iv, tag = _decode_all(parts[2:], decode_base64)
        return _decode_text(_open(hashlib.sha256(material).digest(), iv, encrypted, tag, None))
    if len(parts) == 4:
        iv, tag, encrypted = _decode_all(parts[1:], decode_hex)
        return _decode_text(_open(hashlib.sha256(material).digest(), iv, encrypted, tag, None))
    raise VibeShieldCryptoError("malformed_ciphertext")


def decrypt_aes(
    cipher_text: str,
    secret: BytesInput,
    *,
    context: Optional[str] = None,
    allow_legacy_ciphertext: bool = False,
) -> Any:
    """Decrypt a string produced by `encrypt_aes` and return the original value with its original type.

    Always RAISES `VibeShieldCryptoError` on failure (wrong key, tampering, a tag that is not 16
    bytes, wrong `context`, malformed input, a value that is not a ciphertext); it never returns a
    placeholder and never returns its input.

    The deprecated `gcm:` formats are rejected unless `allow_legacy_ciphertext=True` is passed; they
    are decrypt-only and return the string they hold. Strings longer than 16 MiB are rejected unparsed.
    """
    require_secret(secret)
    bound = _context_of(context)
    if not isinstance(allow_legacy_ciphertext, bool):
        raise VibeShieldCryptoError("invalid_input")
    if not isinstance(cipher_text, str) or len(cipher_text) > MAX_CIPHERTEXT_LENGTH:
        raise VibeShieldCryptoError("malformed_ciphertext")

    if cipher_text.startswith(V2_PREFIX):
        return _decrypt_v2(cipher_text, secret, bound)
    if cipher_text.startswith(LEGACY_PREFIX):
        if not allow_legacy_ciphertext:
            raise VibeShieldCryptoError("legacy_not_allowed")
        return _decrypt_legacy(cipher_text, secret)
    raise VibeShieldCryptoError("malformed_ciphertext")
