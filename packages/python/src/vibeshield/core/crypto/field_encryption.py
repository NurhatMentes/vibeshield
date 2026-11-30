"""JSON benzeri yapılarda adı verilen alanların şifrelenmesi / çözülmesi."""

from typing import Any, Iterable, NamedTuple

from ..sanitization.sanitizer import MAX_DEPTH_LIMIT, VibeShieldSanitizationError
from .aes import LEGACY_PREFIX, V2_PREFIX, decrypt_aes, encrypt_aes
from .crypto_error import VibeShieldCryptoError
from .encoding import BytesInput, require_strong_secret

# Prototip anahtarları (temizleyicideki ve TypeScript tarafındaki listeyle aynı) sonuca taşınmaz.
_UNSAFE_KEYS = frozenset({"__proto__", "constructor", "prototype"})


class FieldCryptoSettings(NamedTuple):
    fields: frozenset
    secret: Any
    allow_plaintext: bool
    allow_legacy_ciphertext: bool


def resolve_field_crypto_settings(
    fields: Any, secret: Any, allow_plaintext: Any = True, allow_legacy_ciphertext: Any = True
) -> FieldCryptoSettings:
    """
    Alan şifreleme ayarlarını bir kez doğrular (ara katman kurulumda, `process_crypto_fields` her
    çağrıda kullanır). Uygulanamayan ayar sessizce yok sayılmaz: `TypeError` (alan listesi, seçenekler)
    ya da `VibeShieldCryptoError` (`invalid_secret`).
    """
    if isinstance(fields, (str, bytes, bytearray)) or not isinstance(fields, Iterable):
        # Bir metin (`"ssn"`) verilseydi `in` alt dize araması yapardı.
        raise TypeError("[VibeShield] encrypted fields must be a list of non-empty strings")
    names = list(fields)
    if any(not isinstance(name, str) or not name for name in names):
        raise TypeError("[VibeShield] encrypted fields must be a list of non-empty strings")
    for name, value in (("allow_plaintext", allow_plaintext), ("allow_legacy_ciphertext", allow_legacy_ciphertext)):
        if not isinstance(value, bool):
            raise TypeError(f"[VibeShield] {name} must be a bool")
    require_strong_secret(secret)
    return FieldCryptoSettings(frozenset(names), secret, allow_plaintext, allow_legacy_ciphertext)


def _authenticates(value: str, field: str, settings: FieldCryptoSettings) -> bool:
    try:
        decrypt_aes(value, settings.secret, context=field, allow_legacy_ciphertext=False)
        return True
    except VibeShieldCryptoError:
        return False


def _encrypt_field(value: Any, field: str, settings: FieldCryptoSettings) -> Any:
    # Bu alan için zaten geçerli bir şifreli metin ikinci kez şifrelenmez. Doğrulanmayan `vs2:` metni
    # sıradan bir metindir ve şifrelenir.
    if isinstance(value, str) and value.startswith(V2_PREFIX) and _authenticates(value, field, settings):
        return value
    return encrypt_aes(value, settings.secret, context=field)


def _decrypt_field(value: Any, field: str, settings: FieldCryptoSettings) -> Any:
    if isinstance(value, str) and value.startswith((V2_PREFIX, LEGACY_PREFIX)):
        return decrypt_aes(
            value, settings.secret, context=field, allow_legacy_ciphertext=settings.allow_legacy_ciphertext
        )
    # `None` korunacak bir değer taşımaz (alanı hiç yazılmamış kayıt); katı kipte de geçer.
    if value is None or settings.allow_plaintext:
        return value
    raise VibeShieldCryptoError("plaintext_not_allowed")


def _walk(value: Any, encrypt: bool, settings: FieldCryptoSettings, depth: int) -> Any:
    # Yalnızca düz `dict` ve `list` dolaşılır; alt sınıflar, tuple ve diğer nesneler olduğu gibi geçer.
    kind = type(value)
    if kind is not dict and kind is not list:
        return value
    if depth > MAX_DEPTH_LIMIT:
        raise VibeShieldSanitizationError(f"Input nesting exceeds the maximum depth of {MAX_DEPTH_LIMIT}")
    if kind is list:
        return [_walk(item, encrypt, settings, depth + 1) for item in value]

    result = {}
    for key, item in value.items():
        if key in _UNSAFE_KEYS:
            continue
        if not isinstance(key, str) or key not in settings.fields:
            result[key] = _walk(item, encrypt, settings, depth + 1)
            continue
        try:
            result[key] = _encrypt_field(item, key, settings) if encrypt else _decrypt_field(item, key, settings)
        except VibeShieldCryptoError as error:
            # Alan adı yapılandırmadan gelir; değer hataya asla eklenmez.
            raise VibeShieldCryptoError(error.code, key) from None
    return result


def process_crypto_fields(
    value: Any,
    fields: Iterable[str],
    encrypt: bool,
    secret: BytesInput,
    *,
    allow_plaintext: bool = True,
    allow_legacy_ciphertext: bool = True,
) -> Any:
    """Recursively encrypt (`encrypt=True`) or decrypt the named fields of a JSON-like value and
    return a new structure.

    - Only plain `dict` and `list` objects are traversed; anything else passes through untouched.
    - The field name is bound to each ciphertext: a ciphertext copied into another field fails.
    - Types survive: a string comes back as the same string, a number as a number.
    - Encrypt mode leaves a value alone when it already is a valid ciphertext for that field.
    - Decrypt mode RAISES `VibeShieldCryptoError` when a ciphertext cannot be decrypted. A value that
      is not a ciphertext is returned unchanged while `allow_plaintext` is true (rows written before
      encryption was turned on) and is an error otherwise; `allow_legacy_ciphertext=False` rejects
      the deprecated `gcm:` formats.
    """
    if not isinstance(encrypt, bool):
        raise TypeError("[VibeShield] encrypt must be a bool")
    settings = resolve_field_crypto_settings(fields, secret, allow_plaintext, allow_legacy_ciphertext)
    return _walk(value, encrypt, settings, 0)
