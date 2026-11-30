"""
Tek doğrulama motoru: `validate_schema`, ara katmanların `validation_schema` / `query_schema`
seçenekleri ve `@validate_request` aynı kuralları buradan uygular.

İlkeler:
- Fail-closed: bilinmeyen `type`, `format` ya da kural anahtarı şema hatasıdır (sessizce atlanmaz).
- Hata kayıtları gönderilen değeri taşımaz (alan yolu + mesaj); 400 yanıtına ve loglara sır sızmaz.
- Mesajlar ve kararlar TypeScript `schema-validator.ts` ile aynıdır
  (`test-vectors/schema-validator.json`).

Kural adları camelCase (`allowNull`, `elementSchema`) ya da snake_case (`allow_null`,
`element_schema`) yazılabilir.
"""

import functools
import math
import re
from decimal import Decimal
from typing import Any, Dict, List, Optional

from .formats import FORMAT_VALIDATORS, is_date
from ..sanitization.sanitizer import DEFAULT_MAX_DEPTH


class VibeShieldSchemaError(ValueError):
    """Uygulanamayan şema: bilinmeyen tip/biçim, yanlış yerdeki kural ya da yanlış yazılmış kural adı."""

    def __init__(self, message: str):
        super().__init__(f"[VibeShield] Schema: {message}")
        self.message = message


# Geriye dönük uyumluluk: eski ad.
is_valid_date = is_date

# Hangi kural hangi tipte anlamlıdır: yanlış yere yazılan kural sessizce yok sayılmaz.
_RULES_BY_TYPE = {
    "string": frozenset({"min", "max", "format", "pattern", "enum", "trim"}),
    "number": frozenset({"min", "max", "enum"}),
    "boolean": frozenset({"enum"}),
    "object": frozenset({"schema"}),
    "array": frozenset({"min", "max", "elementSchema"}),
}
_COMMON_RULES = frozenset({"type", "required", "allowNull"})
_ALIASES = {"allow_null": "allowNull", "element_schema": "elementSchema"}
_REQUIRED = "Field is required"
_NON_FINITE_NUMBER = "Number must be finite"

# En fazla bu kadar hata toplanır; fazlası tek bir "çok fazla hata" kaydıyla kesilir.
MAX_VALIDATION_ERRORS = 100
TOO_MANY_ERRORS = "Too many validation errors"
_MAX_FIELD_PATH_LENGTH = 100
# IEEE-754 çift duyarlıklı sayının sınırı: JavaScript daha büyük tam sayıları Infinity yapar.
_MAX_DOUBLE = 1.7976931348623157e308


class _ErrorLimitReached(Exception):
    pass


class _ErrorCollector(list):
    """
    Sınırlı hata listesi. Sınır aşılınca doğrulama tümüyle durdurulur (istisna ile): yüz binlerce
    hatalı öğe taşıyan bir gövde ne dev bir yanıt üretir ne de sonuna kadar dolaşılır.
    Alan yolu saldırganın gönderdiği anahtarlardan oluştuğu için kısaltılır.
    """

    def append(self, error: Dict[str, Any]) -> None:
        if len(self) >= MAX_VALIDATION_ERRORS:
            raise _ErrorLimitReached()
        field = error["field"]
        if len(field) > _MAX_FIELD_PATH_LENGTH:
            error = {**error, "field": field[:_MAX_FIELD_PATH_LENGTH] + "…"}
        super().append(error)

# JavaScript `String.prototype.trim()` ile aynı küme (`str.strip()` farklı karakterleri kırpar).
_TRIM_CHARS = (
    "\t\n\v\f\r              "
    "    　﻿"
)


def _rule(field_schema: Dict[str, Any], name: str, default: Any = None) -> Any:
    """Kuralı okur; snake_case eş adı da kabul edilir."""
    if name in field_schema:
        return field_schema[name]
    for alias, canonical in _ALIASES.items():
        if canonical == name and alias in field_schema:
            return field_schema[alias]
    return default


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    """Sonlu bir IEEE-754 sayısı mı? Çift duyarlık sınırını aşan tam sayılar da sonlu sayılmaz."""
    if not _is_number(value):
        return False
    if isinstance(value, float):
        return math.isfinite(value)
    return -_MAX_DOUBLE <= value <= _MAX_DOUBLE


def _type_name(value: Any) -> str:
    """JSON tip adı: hata mesajlarında iki dilde de aynı sözcükler kullanılır."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if _is_number(value):
        if _is_finite_number(value):
            return "number"
        if isinstance(value, float) and math.isnan(value):
            return "NaN"
        return "Infinity" if value > 0 else "-Infinity"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return type(value).__name__


def _format_scalar(value: Any) -> str:
    """Değerleri mesajlarda JavaScript `String(value)` ile aynı biçimde yazar."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if _is_number(value):
        return _js_number_string(value)
    return str(value)


def _js_number_string(value: Any) -> str:
    """ECMAScript `Number::toString`: `1.0` -> "1", `1e21` -> "1e+21", `1e-7` -> "1e-7"."""
    number = float(value)
    if number == 0:
        return "0"
    if not math.isfinite(number):
        return "NaN" if math.isnan(number) else ("Infinity" if number > 0 else "-Infinity")
    # `repr` en kısa gidiş-dönüş basamaklarını verir (JavaScript ile aynı basamaklar).
    sign, digit_tuple, exponent = Decimal(repr(abs(number))).as_tuple()
    digits = "".join(str(digit) for digit in digit_tuple).rstrip("0") or "0"
    exponent += len(digit_tuple) - len(digits)
    count = len(digits)
    point = count + exponent  # ondalık noktanın basamaklara göre konumu
    if count <= point <= 21:
        text = digits + "0" * (point - count)
    elif 0 < point <= 21:
        text = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        text = "0." + "0" * -point + digits
    else:
        mantissa = digits[0] + ("." + digits[1:] if count > 1 else "")
        text = f"{mantissa}e{'+' if point - 1 > 0 else '-'}{abs(point - 1)}"
    return "-" + text if number < 0 else text


def _enum_contains(values: List[Any], value: Any) -> bool:
    """Katı eşitlik: `True`, `1` ile; `"1"`, `1` ile eşleşmez (Python'da `True == 1` doğrudur)."""
    for item in values:
        if isinstance(item, bool) or isinstance(value, bool):
            if item is value:
                return True
        elif isinstance(item, (int, float)) and isinstance(value, (int, float)):
            if item == value:
                return True
        elif type(item) is type(value) and item == value:
            return True
    return False


def _anchor_dollar(source: str) -> str:
    """
    `$` işaretini `\\Z` yapar: Python'da `$` sondaki satır sonundan önce de eşleşir, böylece
    `^[a-z]+$` deseni "abc\\n" değerini kabul ederdi. Kaçışlı (`\\$`) ve sınıf içindeki (`[$]`)
    işaretlere dokunulmaz.
    """
    result = []
    in_class = False
    index = 0
    while index < len(source):
        char = source[index]
        if char == "\\" and index + 1 < len(source):
            result.append(source[index:index + 2])
            index += 2
            continue
        if char == "[" and not in_class:
            in_class = True
            # `[]...]` ve `[^]...]`: açılıştan hemen sonraki `]` sınıfı kapatmaz, sıradan karakterdir.
            head = 2 if source.startswith("^", index + 1) else 1
            if source.startswith("]", index + head):
                result.append(source[index:index + head + 1])
                index += head + 1
                continue
        elif char == "]":
            in_class = False
        result.append("\\Z" if char == "$" and not in_class else char)
        index += 1
    return "".join(result)


@functools.lru_cache(maxsize=256)
def _compile_source(source: str, flags: int) -> "re.Pattern":
    # Çok satırlı kipte `$` bilinçli olarak satır sonudur; o desenler olduğu gibi derlenir.
    if flags & re.MULTILINE or "(?m" in source:
        return re.compile(source, flags)
    return re.compile(_anchor_dollar(source), flags)


def _compile_pattern(pattern: Any) -> "re.Pattern":
    if isinstance(pattern, str):
        # Metin desenleri JavaScript gibi ASCII sınıflarıyla derlenir: `\d`, `\w`, `\s`, `\b`
        # Unicode rakam/harfleri (ör. tam genişlikli `１２３４`) kabul etmez.
        return _compile_source(pattern, re.ASCII)
    # Derlenmiş desen çağıranın bayraklarını korur.
    return _compile_source(pattern.pattern, pattern.flags)


def _assert_valid_rule(rule: Any, path: str) -> None:
    if not isinstance(rule, dict):
        raise VibeShieldSchemaError(f'rule for "{path}" must be a dict')
    field_type = rule.get("type")
    if not isinstance(field_type, str) or field_type not in _RULES_BY_TYPE:
        raise VibeShieldSchemaError(f'"{path}" has an unknown type {field_type!r}')
    allowed = _RULES_BY_TYPE[field_type]
    for key, value in rule.items():
        canonical = _ALIASES.get(key, key)
        if value is not None and canonical not in _COMMON_RULES and canonical not in allowed:
            raise VibeShieldSchemaError(f'"{path}" has rule "{key}" which is not supported for type "{field_type}"')
    for flag in ("required", "allowNull", "trim"):
        value = _rule(rule, flag)
        if value is not None and not isinstance(value, bool):
            raise VibeShieldSchemaError(f'"{path}.{flag}" must be a boolean')
    for bound in ("min", "max"):
        value = rule.get(bound)
        if value is not None and not _is_finite_number(value):
            raise VibeShieldSchemaError(f'"{path}.{bound}" must be a finite number')
    format_rule = rule.get("format")
    if format_rule is not None and not (isinstance(format_rule, str) and format_rule in FORMAT_VALIDATORS):
        raise VibeShieldSchemaError(f'"{path}" has an unknown format {format_rule!r}')
    pattern = rule.get("pattern")
    if pattern is not None:
        if not isinstance(pattern, (str, re.Pattern)) or isinstance(getattr(pattern, "pattern", ""), bytes):
            raise VibeShieldSchemaError(f'"{path}.pattern" must be a str or a compiled str pattern')
        try:
            _compile_pattern(pattern)
        except re.error:
            raise VibeShieldSchemaError(f'"{path}.pattern" is not a valid regular expression') from None
    enum_values = rule.get("enum")
    if enum_values is not None:
        if not isinstance(enum_values, (list, tuple)) or not all(
            isinstance(item, (str, bool, int, float)) for item in enum_values
        ):
            raise VibeShieldSchemaError(f'"{path}.enum" must be a list of strings, numbers or booleans')
    if rule.get("schema") is not None:
        assert_valid_schema(rule["schema"], path)
    element_schema = _rule(rule, "elementSchema")
    if element_schema is not None:
        _assert_valid_rule(element_schema, f"{path}[]")


def assert_valid_schema(schema: Any, path: str = "") -> None:
    """
    Şema yazıldığı gibi uygulanamıyorsa `VibeShieldSchemaError` fırlatır. Ara katmanlar ve
    `@validate_request` bunu kurulumda bir kez çağırır; hatalar uygulama açılırken görünür.
    """
    if not isinstance(schema, dict):
        target = f'"{path}.schema"' if path else "schema"
        raise VibeShieldSchemaError(f"{target} must be a dict of field rules")
    for key, rule in schema.items():
        _assert_valid_rule(rule, f"{path}.{key}" if path else str(key))


def _clone_freeform(value: Any, path: str, depth: int, errors: List[Dict[str, Any]]) -> Any:
    """Şeması olmayan `object` / `array` değerlerini kopyalar."""
    if _is_number(value) and not _is_finite_number(value):
        errors.append({"field": path, "message": _NON_FINITE_NUMBER})
        return None
    is_array = isinstance(value, (list, tuple))
    if not is_array and not isinstance(value, dict):
        return value
    if depth >= DEFAULT_MAX_DEPTH:
        errors.append({"field": path, "message": f"Nesting exceeds the maximum depth of {DEFAULT_MAX_DEPTH}"})
        return None
    if is_array:
        return [_clone_freeform(item, f"{path}[{index}]", depth + 1, errors) for index, item in enumerate(value)]
    return {key: _clone_freeform(item, f"{path}.{key}", depth + 1, errors) for key, item in value.items()}


_ABSENT = object()


def _validate_object(data: Dict[str, Any], schema: Dict[str, Any], path: str, errors: List[Dict[str, Any]], reject_unknown: bool) -> Dict[str, Any]:
    sanitized: Dict[str, Any] = {}

    def child_path(key: Any) -> str:
        return f"{path}.{key}" if path else str(key)

    if reject_unknown:
        for key in data:
            if key not in schema:
                # Anahtar metni mesajda yinelenmez: alan yolu onu (kısaltılmış olarak) zaten taşır.
                errors.append({"field": child_path(key), "message": "Unknown field is not allowed"})

    for key, field_schema in schema.items():
        result = _validate_field(data[key] if key in data else _ABSENT, field_schema, child_path(key), errors, reject_unknown)
        if result is not _ABSENT:
            sanitized[key] = result
    return sanitized


def _validate_field(value: Any, rule: Dict[str, Any], path: str, errors: List[Dict[str, Any]], reject_unknown: bool) -> Any:
    """Değeri doğrular; temizlenmiş değeri ya da alan çıktıya yazılmayacaksa `_ABSENT` döner."""
    field_type = rule.get("type")
    required = bool(_rule(rule, "required", False))

    if value is _ABSENT:
        if required:
            errors.append({"field": path, "message": _REQUIRED, "expected": field_type})
        return _ABSENT
    if value is None:
        if _rule(rule, "allowNull", False):
            return None
        errors.append({"field": path, "message": "Value cannot be null", "expected": field_type})
        return _ABSENT

    def type_error() -> Any:
        errors.append({"field": path, "message": f"Expected type {field_type}, got {_type_name(value)}", "expected": field_type})
        return _ABSENT

    error_count_before = len(errors)
    field_min = rule.get("min")
    field_max = rule.get("max")

    if field_type == "string":
        if not isinstance(value, str):
            return type_error()
        if rule.get("trim"):
            value = value.strip(_TRIM_CHARS)
        # Zorunlu bir metin boş olamaz ("   " kırpıldıktan sonra da boştur).
        if required and value == "":
            errors.append({"field": path, "message": _REQUIRED, "expected": field_type})
            return _ABSENT
        if field_min is not None and len(value) < field_min:
            errors.append({"field": path, "message": f"Length must be at least {_format_scalar(field_min)}"})
        if field_max is not None and len(value) > field_max:
            errors.append({"field": path, "message": f"Length must be at most {_format_scalar(field_max)}"})
        format_rule = rule.get("format")
        if format_rule is not None and not FORMAT_VALIDATORS[format_rule](value):
            errors.append({"field": path, "message": f"Invalid {format_rule} format"})
        pattern = rule.get("pattern")
        if pattern is not None and not _compile_pattern(pattern).search(value):
            errors.append({"field": path, "message": "Value does not match pattern"})
    elif field_type == "number":
        if not _is_finite_number(value):
            return type_error()
        if field_min is not None and value < field_min:
            errors.append({"field": path, "message": f"Value must be at least {_format_scalar(field_min)}"})
        if field_max is not None and value > field_max:
            errors.append({"field": path, "message": f"Value must be at most {_format_scalar(field_max)}"})
    elif field_type == "boolean":
        if not isinstance(value, bool):
            return type_error()
    elif field_type == "object":
        if not isinstance(value, dict):
            return type_error()
        sub_schema = rule.get("schema")
        if sub_schema is not None:
            value = _validate_object(value, sub_schema, path, errors, reject_unknown)
        else:
            value = _clone_freeform(value, path, 0, errors)
    elif field_type == "array":
        if not isinstance(value, (list, tuple)):
            return type_error()
        if field_min is not None and len(value) < field_min:
            errors.append({"field": path, "message": f"Array must contain at least {_format_scalar(field_min)} items"})
        if field_max is not None and len(value) > field_max:
            errors.append({"field": path, "message": f"Array must contain at most {_format_scalar(field_max)} items"})
        element_rule = _rule(rule, "elementSchema")
        if element_rule is not None:
            items = []
            for index, element in enumerate(value):
                item = _validate_field(element, element_rule, f"{path}[{index}]", errors, reject_unknown)
                if item is not _ABSENT:
                    items.append(item)
            value = items
        else:
            value = _clone_freeform(value, path, 0, errors)
    else:
        raise VibeShieldSchemaError(f'"{path}" has an unknown type {field_type!r}')

    enum_values = rule.get("enum")
    if enum_values is not None and not _enum_contains(enum_values, value):
        listed = ", ".join(_format_scalar(item) for item in enum_values)
        errors.append({"field": path, "message": f"Value must be one of: [{listed}]"})

    return value if len(errors) == error_count_before else _ABSENT


def validate_schema(data: Any, schema: Dict[str, Any], options: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """
    `data` değerini tip dönüştürmeden doğrular; geçerliyse beyaz listelenmiş kopyayı
    `sanitized_data` içinde döner. Uygulanamayan şema için `VibeShieldSchemaError` fırlatır.

    Seçenekler: `unknown_fields` — `"reject"` (varsayılan; şemada olmayan alan hatadır) ya da
    `"strip"` (sessizce atılır).
    """
    assert_valid_schema(schema)

    if not isinstance(data, dict):
        return {
            "valid": False,
            "errors": [{"field": "", "message": "Root data must be an object"}],
            "sanitized_data": None,
        }

    options = options or {}
    unknown_fields = options.get("unknown_fields", options.get("unknownFields", "reject"))
    errors = _ErrorCollector()
    try:
        sanitized_data = _validate_object(data, schema, "", errors, unknown_fields != "strip")
    except _ErrorLimitReached:
        return {"valid": False, "errors": list(errors) + [{"field": "", "message": TOO_MANY_ERRORS}], "sanitized_data": None}
    valid = len(errors) == 0
    return {"valid": valid, "errors": list(errors), "sanitized_data": sanitized_data if valid else None}
