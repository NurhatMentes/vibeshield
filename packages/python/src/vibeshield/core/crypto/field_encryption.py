"""JSON benzeri yapılarda ve JSON metninde adı verilen alanların şifrelenmesi / çözülmesi."""

import json
import logging
import re
from typing import Any, Dict, Iterable, List, NamedTuple, Optional

from ..sanitization.sanitizer import MAX_DEPTH_LIMIT, VibeShieldSanitizationError
from .aes import LEGACY_PREFIX, V2_PREFIX, decrypt_aes, encrypt_aes
from .crypto_error import VibeShieldCryptoError
from .encoding import BytesInput, require_strong_secret
from .json_value import canonical_json

logger = logging.getLogger("VibeShield")

# Prototip anahtarları (temizleyicideki ve TypeScript tarafındaki listeyle aynı).
_UNSAFE_KEYS = frozenset({"__proto__", "constructor", "prototype"})
_PREFIXES = (V2_PREFIX, LEGACY_PREFIX)


class FieldCryptoSettings(NamedTuple):
    fields: frozenset
    secret: Any
    allow_plaintext: bool
    allow_legacy_ciphertext: bool


def resolve_field_crypto_settings(
    fields: Any, secret: Any, allow_plaintext: Any = True, allow_legacy_ciphertext: Any = False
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
    if any(name in _UNSAFE_KEYS for name in names):
        # İstek yolunda bu anahtarlar atılır; şifrelenecek alan olarak hiçbir zaman uygulanamazlar.
        raise TypeError("[VibeShield] encrypted fields cannot be named __proto__, constructor or prototype")
    for name, value in (("allow_plaintext", allow_plaintext), ("allow_legacy_ciphertext", allow_legacy_ciphertext)):
        if not isinstance(value, bool):
            raise TypeError(f"[VibeShield] {name} must be a bool")
    require_strong_secret(secret)
    return FieldCryptoSettings(frozenset(names), secret, allow_plaintext, allow_legacy_ciphertext)


class _DecryptReport:
    """Bir çözme çağrısının özeti: kaç değer çözüldü, hangi alanlarda çözülemeyen metin olduğu gibi bırakıldı."""

    def __init__(self) -> None:
        self.decrypted = 0
        self.undecryptable: Dict[str, int] = {}

    def warn(self) -> None:
        """Değerler asla loglanmaz; çağrı başına tek satır yazılır (binlerce satırlık liste logu doldurmasın)."""
        if not self.undecryptable:
            return
        fields = ", ".join(f"{json.dumps(field)} ({count})" for field, count in self.undecryptable.items())
        # Varsayılan "VibeShield" günlükçüsü ERROR düzeyindedir; uyarı görünür kalsın diye bu düzeyde yazılır.
        logger.error(
            "[VibeShield] crypto: value(s) with a ciphertext prefix could not be decrypted and were "
            "returned unchanged in field(s): %s", fields,
        )


_UNCHANGED = object()


def _decrypt_field(value: Any, field: str, settings: FieldCryptoSettings, report: _DecryptReport) -> Any:
    """
    Şifreli alandaki bir değeri çözer; değer olduğu gibi kalacaksa `_UNCHANGED` döner.

    Bu kitaplığın yazdığı her şifreli metin doğrulanır. Öneki taşıyıp doğrulanmayan bir metin ancak
    kullanıcının gönderdiği sıradan bir metin olabilir (ör. şifrelenmeyen bir yazma yolundan saklanmış
    `vs2:hello`): `allow_plaintext` açıkken olduğu gibi döner ve bir uyarı yazılır — tek bozuk satır,
    o satırı içeren bütün yanıtları 500'e çevirmemelidir. `allow_plaintext=False` iken hatadır.
    """
    if isinstance(value, str) and value.startswith(_PREFIXES):
        try:
            decrypted = decrypt_aes(
                value, settings.secret, context=field, allow_legacy_ciphertext=settings.allow_legacy_ciphertext
            )
        except VibeShieldCryptoError as error:
            # Alan adı yapılandırmadan gelir; değer hataya asla eklenmez.
            if not settings.allow_plaintext:
                raise VibeShieldCryptoError(error.code, field) from None
            report.undecryptable[field] = report.undecryptable.get(field, 0) + 1
            return _UNCHANGED
        report.decrypted += 1
        return decrypted
    # `None` korunacak bir değer taşımaz (alanı hiç yazılmamış kayıt); katı kipte de geçer.
    if value is None or settings.allow_plaintext:
        return _UNCHANGED
    raise VibeShieldCryptoError("plaintext_not_allowed", field)


def encrypt_field_value(value: Any, field: str, settings: FieldCryptoSettings) -> str:
    """
    Encrypt one value for the named field (also used for form fields).

    Gönderilen değer neye benzerse benzesin HER ZAMAN şifrelenir: `vs2:…` ile başlayan bir metin de
    yalnızca bir metindir. (Geçerli şifreli metni olduğu gibi saklamak, ele geçirilmiş bir şifreli
    metni kendi alanına yazıp yanıtta düz metnini okumaya yarayan bir çözme kâhini olurdu.)
    """
    try:
        return encrypt_aes(value, settings.secret, context=field)
    except VibeShieldCryptoError as error:
        raise VibeShieldCryptoError(error.code, field) from None


def _assert_depth(depth: int) -> None:
    if depth > MAX_DEPTH_LIMIT:
        raise VibeShieldSanitizationError(f"Input nesting exceeds the maximum depth of {MAX_DEPTH_LIMIT}")


def _encrypt_tree(value: Any, settings: FieldCryptoSettings, depth: int) -> Any:
    # Yalnızca düz `dict` ve `list` dolaşılır; alt sınıflar, tuple ve diğer nesneler olduğu gibi geçer.
    kind = type(value)
    if kind is not dict and kind is not list:
        return value
    _assert_depth(depth)
    if kind is list:
        return [_encrypt_tree(item, settings, depth + 1) for item in value]

    result = {}
    for key, item in value.items():
        # İstek gövdesinden gelen prototip anahtarları uygulamaya taşınmaz.
        if key in _UNSAFE_KEYS:
            continue
        if isinstance(key, str) and key in settings.fields:
            result[key] = encrypt_field_value(item, key, settings)
        else:
            result[key] = _encrypt_tree(item, settings, depth + 1)
    return result


def _decrypt_tree(value: Any, settings: FieldCryptoSettings, report: _DecryptReport, depth: int) -> Any:
    kind = type(value)
    if kind is not dict and kind is not list:
        return value
    _assert_depth(depth)
    if kind is list:
        return [_decrypt_tree(item, settings, report, depth + 1) for item in value]

    # Çözme kipinde hiçbir anahtar atılmaz: yanıt, şifreli alanlar dışında aynen korunur.
    result = {}
    for key, item in value.items():
        if isinstance(key, str) and key in settings.fields:
            decrypted = _decrypt_field(item, key, settings, report)
            result[key] = item if decrypted is _UNCHANGED else decrypted
        else:
            result[key] = _decrypt_tree(item, settings, report, depth + 1)
    return result


def process_crypto_fields(
    value: Any,
    fields: Iterable[str],
    encrypt: bool,
    secret: BytesInput,
    *,
    allow_plaintext: bool = True,
    allow_legacy_ciphertext: bool = False,
) -> Any:
    """Recursively encrypt (`encrypt=True`) or decrypt the named fields of a JSON-like value and
    return a new structure.

    - Only plain `dict` and `list` objects are traversed; anything else passes through untouched.
    - The field name is bound to each ciphertext: a ciphertext copied into another field fails.
    - Types survive: a string comes back as the same string, a number as a number.
    - Encrypt mode always encrypts the value it is given, whatever it looks like, and drops the keys
      `__proto__`, `constructor` and `prototype`.
    - Decrypt mode keeps every key. A value that is not a ciphertext is returned unchanged while
      `allow_plaintext` is true and is an error otherwise. A string that carries a ciphertext prefix
      but cannot be decrypted is likewise returned unchanged with a logged warning while
      `allow_plaintext` is true (it can only be user-supplied text) and RAISES `VibeShieldCryptoError`
      otherwise. `allow_legacy_ciphertext=True` also decrypts the deprecated `gcm:` formats.
    """
    if not isinstance(encrypt, bool):
        raise TypeError("[VibeShield] encrypt must be a bool")
    settings = resolve_field_crypto_settings(fields, secret, allow_plaintext, allow_legacy_ciphertext)
    if encrypt:
        return _encrypt_tree(value, settings, 0)
    report = _DecryptReport()
    result = _decrypt_tree(value, settings, report, 0)
    report.warn()
    return result


# --- JSON metni üzerinde kayıpsız çözme ---

class DecryptedJsonText(NamedTuple):
    text: str
    decrypted: int
    undecryptable: int


# Doğrusal desenler: seçenekler ayrık karakter kümeleriyle başlar, iç içe niceleyici yoktur.
_SPACE = re.compile(r"[ \t\n\r]*")
_STRING = re.compile(r'"[^"\\]*(?:\\.[^"\\]*)*"', re.DOTALL)
_SCALAR = re.compile(r"[^,\]} \t\n\r]*")
_STRUCTURAL = re.compile(r'["{}\[\]]')


class _JsonFieldDecryptor:
    """
    Bir JSON metnindeki şifreli alanları çözer ve YALNIZCA o değerlerin yerini değiştirir; metnin geri
    kalanı aynen korunur (anahtar sırası, `__proto__` gibi anahtarlar, 2^53'ten büyük sayılar, `1e999`,
    yinelenen anahtarlar). Ayrıştır-yeniden yaz yaklaşımı bunların hepsini bozardı.
    """

    def __init__(self, text: str, settings: FieldCryptoSettings):
        self.text = text
        self.settings = settings
        self.report = _DecryptReport()
        self.pieces: List[str] = []
        self.copied = 0
        self.index = 0

    def _skip_space(self) -> None:
        self.index = _SPACE.match(self.text, self.index).end()

    def _skip_string(self) -> None:
        match = _STRING.match(self.text, self.index)
        if match is None:
            raise VibeShieldCryptoError("malformed_ciphertext")
        self.index = match.end()

    def _skip_scalar(self) -> None:
        self.index = _SCALAR.match(self.text, self.index).end()

    def _skip_composite(self) -> None:
        """`{` ya da `[` ile başlayan değeri, içine girmeden (yinelemesiz) atlar."""
        opened = 0
        while True:
            match = _STRUCTURAL.search(self.text, self.index)
            if match is None:
                raise VibeShieldCryptoError("malformed_ciphertext")
            char = match.group()
            if char == '"':
                self.index = match.start()
                self._skip_string()
                continue
            self.index = match.end()
            if char in "{[":
                opened += 1
            else:
                opened -= 1
                if opened == 0:
                    return

    def _char(self) -> str:
        return self.text[self.index] if self.index < len(self.text) else ""

    def _field_value(self, field: str) -> None:
        start = self.index
        char = self._char()
        if char == '"':
            self._skip_string()
            decrypted = _decrypt_field(json.loads(self.text[start:self.index]), field, self.settings, self.report)
            if decrypted is not _UNCHANGED:
                self.pieces.append(self.text[self.copied:start])
                self.pieces.append(canonical_json(decrypted))
                self.copied = self.index
            return
        # Metin olmayan değer şifreli olamaz: dolaşılmaz, olduğu gibi kalır (katı kipte yalnızca `null`).
        if char in ("{", "["):
            self._skip_composite()
        else:
            self._skip_scalar()
        if not self.settings.allow_plaintext and self.text[start:self.index] != "null":
            raise VibeShieldCryptoError("plaintext_not_allowed", field)

    def _any_value(self, depth: int) -> None:
        self._skip_space()
        char = self._char()
        if char == '"':
            return self._skip_string()
        if char not in ("{", "["):
            return self._skip_scalar()
        if depth > MAX_DEPTH_LIMIT:
            raise VibeShieldCryptoError("nesting_too_deep")
        close = "}" if char == "{" else "]"
        self.index += 1
        self._skip_space()
        if self._char() == close:
            self.index += 1
            return
        while self.index < len(self.text):
            if char == "{":
                self._skip_space()
                key_start = self.index
                self._skip_string()
                key = json.loads(self.text[key_start:self.index])
                self._skip_space()
                self.index += 1  # ':'
                if key in self.settings.fields:
                    self._skip_space()
                    self._field_value(key)
                else:
                    self._any_value(depth + 1)
            else:
                self._any_value(depth + 1)
            self._skip_space()
            self.index += 1
            if self.text[self.index - 1:self.index] == close:
                return
        raise VibeShieldCryptoError("malformed_ciphertext")

    def run(self) -> DecryptedJsonText:
        self._any_value(0)
        self.report.warn()
        undecryptable = sum(self.report.undecryptable.values())
        if not self.pieces:
            return DecryptedJsonText(self.text, 0, undecryptable)
        self.pieces.append(self.text[self.copied:])
        return DecryptedJsonText("".join(self.pieces), self.report.decrypted, undecryptable)


def decrypt_json_text(text: str, settings: FieldCryptoSettings) -> Optional[DecryptedJsonText]:
    """
    Decrypt the encrypted fields inside a JSON document without re-serialising it: only the decrypted
    string literals are replaced, every other character is kept.

    Returns `None` when `text` is not valid JSON (nothing to decrypt); otherwise the new text and the
    number of decrypted values (`decrypted == 0` means the text is the input itself).
    """
    # Hızlı yol: önek hiç geçmiyorsa çözülecek bir şey yoktur (katı kipte düz metin denetimi için yine taranır).
    if settings.allow_plaintext and V2_PREFIX not in text and LEGACY_PREFIX not in text:
        return DecryptedJsonText(text, 0, 0)
    try:
        json.loads(text)
    except RecursionError:
        raise VibeShieldCryptoError("nesting_too_deep") from None
    except ValueError:
        return None
    return _JsonFieldDecryptor(text, settings).run()
