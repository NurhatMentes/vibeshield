"""
`j` türündeki değerlerin kuralları (iki dilde aynı):

- Yalnızca düz JSON değerleri: None, bool, sonlu sayı, str, list, str anahtarlı dict. tuple, set, bytes,
  datetime, alt sınıflar ve str olmayan sözlük anahtarları (json.dumps bunları sessizce metne çevirir ve
  çakıştırır) reddedilir.
- Tam sayılar ±(2^53 − 1) aralığında olmalıdır: dışındakiler JavaScript'te başka bir değere çözülürdü.
  Büyük tam sayılar metin olarak gönderilmelidir.
- `-0.0` reddedilir (JSON.stringify işareti düşürür, Python korur).
"""

import json
import math
import re
from typing import Any

from ..sanitization.sanitizer import MAX_DEPTH_LIMIT
from .crypto_error import VibeShieldCryptoError

MAX_SAFE_INTEGER = 2 ** 53 - 1

_SURROGATE = re.compile("[\ud800-\udfff]")


def _invalid() -> VibeShieldCryptoError:
    return VibeShieldCryptoError("invalid_plaintext")


def assert_plain_json_value(value: Any, depth: int = 0) -> None:
    kind = type(value)
    if value is None or kind is bool or isinstance(value, str):
        return
    if kind is int:
        if abs(value) > MAX_SAFE_INTEGER:
            raise _invalid()
        return
    if kind is float:
        if not math.isfinite(value) or (value == 0 and math.copysign(1.0, value) < 0):
            raise _invalid()
        return
    if depth > MAX_DEPTH_LIMIT:  # döngüsel yapı da buraya düşer
        raise _invalid()
    if kind is list:
        for item in value:
            assert_plain_json_value(item, depth + 1)
        return
    if kind is dict:
        for key, item in value.items():
            if not isinstance(key, str):
                raise _invalid()
            assert_plain_json_value(item, depth + 1)
        return
    raise _invalid()


def canonical_json(value: Any) -> str:
    """Düz bir JSON değerinin sıkışık yazımı (JSON.stringify ile aynı metin; kesirli sayılar hariç)."""
    assert_plain_json_value(value)
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    # Eşsiz vekiller JSON.stringify ile aynı biçimde kaçışlanır (`\ud800`); böylece UTF-8 yazılabilir.
    return _SURROGATE.sub(lambda match: "\\u%04x" % ord(match.group()), text)


def _safe_int(literal: str) -> int:
    number = int(literal)
    if abs(number) > MAX_SAFE_INTEGER:
        raise ValueError("unsafe integer")
    return number


def _finite_float(literal: str) -> float:
    number = float(literal)
    if not math.isfinite(number):
        raise ValueError("non-finite number")
    return number


def _reject_constant(_name: str) -> Any:
    raise ValueError("non-finite number")


def parse_stored_json(text: str) -> Any:
    """`j` yükünü ayrıştırır; güvenli olmayan tam sayı ya da taşan sayı (`1e999`) taşıyan yük reddedilir."""
    return json.loads(text, parse_int=_safe_int, parse_float=_finite_float, parse_constant=_reject_constant)
