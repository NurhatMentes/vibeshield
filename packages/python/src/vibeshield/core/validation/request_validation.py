"""
İstek doğrulamanın çatıdan bağımsız adımları. ASGI/WSGI ara katmanları ve `@validate_request`
aynı işlevleri kullanır; TypeScript karşılığı `request-validation.ts` dosyasıdır.

Kaynaklar (body / query / params) asla tek bir ad alanında birleştirilmez: her biri kendi
şemasıyla doğrulanır, böylece gövdedeki bir alan rota parametresini gölgeleyemez.
"""

import json
import math
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .schema_validator import assert_valid_schema, validate_schema

SOURCES = ("params", "query", "body")

# JSON sayı yazımı (üs, onaltılık, boşluk yok); 15 haneyle sınırlıdır ki iki dilde de aynı değer çıksın.
_NUMERIC = re.compile(r"-?(?:0|[1-9][0-9]{0,14})(?:\.[0-9]{1,15})?")
_BOOLEANS = {"true": True, "false": False}

# Gövdesi olmadan şemayı karşılayamayacak metotlar.
BODY_REQUIRED_METHODS = frozenset({"POST", "PUT", "PATCH"})
# Gövde taşıması beklenmeyen metotlar: zorunlu alanı olan şema bile gövde aratmaz.
BODYLESS_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

INVALID_JSON_BODY = "Request body must be valid JSON"
INVALID_CONTENT_TYPE = "Content-Type must be application/json"
VALIDATION_FAILED = "Schema validation failed"


def media_type(content_type: Optional[str]) -> str:
    """İçerik tipinin parametresiz, küçük harfli hali (`Application/JSON; charset=utf-8` -> `application/json`)."""
    if not isinstance(content_type, str):
        return ""
    return content_type.split(";", 1)[0].strip().lower()


def is_json_content_type(content_type: Optional[str]) -> bool:
    """
    `application/json` ve alt tipi `+json` ile biten her `application/…` tipi. Kural bilerek
    gevşektir (FastAPI'nin JSON saydığı her şeyi kapsar: `application/a+b+json`,
    `application/*+json`); dar bir kural, çatının ayrıştıracağı gövdenin temizlenmeden
    geçmesine yol açardı. Büyük/küçük harf ve parametreler önemsizdir.
    """
    kind = media_type(content_type)
    if not kind.startswith("application/"):
        return False
    subtype = kind[len("application/"):]
    return subtype == "json" or subtype.endswith("+json")


def schema_requires_body(schema: Optional[Dict[str, Any]]) -> bool:
    """Şemanın en az bir zorunlu üst düzey alanı var mı? (Gövdesiz istek onu karşılayamaz.)"""
    if not isinstance(schema, dict):
        return False
    return any(isinstance(rule, dict) and rule.get("required") is True for rule in schema.values())


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        # `1e999` gibi taşan sayılar yeniden yazılırken geçersiz JSON (`Infinity`) üretirdi.
        raise ValueError("number out of range")
    return value


def parse_json_strict(raw: bytes) -> Tuple[Any, bool]:
    """
    Katı JSON ayrıştırma: `NaN` / `Infinity` ve taşan sayılar reddedilir. Dönen ikinci değer,
    gövdede yinelenen anahtar olup olmadığıdır (farklı ayrıştırıcılar farklı kopyayı seçebilir).
    Hata durumunda `ValueError` fırlatır.
    """
    duplicates = False

    def build_object(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        nonlocal duplicates
        result = dict(pairs)
        if len(result) != len(pairs):
            duplicates = True
        return result

    try:
        data = json.loads(raw, parse_constant=_reject_constant, parse_float=_finite_float, object_pairs_hook=build_object)
    except RecursionError:
        raise ValueError("JSON nesting is too deep") from None
    return data, duplicates


def pairs_to_record(pairs: Iterable[Tuple[str, str]]) -> Dict[str, Any]:
    """Tekrarlanan anahtarlar listeye dönüşür; hiçbir değer sessizce ötekinin üzerine yazılmaz."""
    record: Dict[str, Any] = {}
    for key, value in pairs:
        if key not in record:
            record[key] = value
        elif isinstance(record[key], list):
            record[key].append(value)
        else:
            record[key] = [record[key], value]
    return record


def _coerce_scalar(value: Any, rule: Dict[str, Any]) -> Any:
    if not isinstance(value, str):
        return value
    field_type = rule.get("type")
    if field_type == "number" and _NUMERIC.fullmatch(value):
        return float(value) if "." in value else int(value)
    if field_type == "boolean":
        return _BOOLEANS.get(value, value)
    return value


def _coerce_value(value: Any, rule: Dict[str, Any]) -> Any:
    if rule.get("type") != "array":
        return _coerce_scalar(value, rule)
    items = list(value) if isinstance(value, (list, tuple)) else [value]
    element_rule = rule.get("elementSchema", rule.get("element_schema"))
    return [_coerce_scalar(item, element_rule) for item in items] if element_rule else items


def coerce_string_record(record: Dict[str, Any], schema: Dict[str, Any]) -> Dict[str, Any]:
    """
    Sorgu / rota parametreleri her zaman metindir: şemanın `number` ve `boolean` alanları
    denetimden önce dönüştürülür. Dönüştürülemeyen değer metin kalır ve tip hatası verir.
    """
    return {key: _coerce_value(value, schema[key]) if key in schema else value for key, value in record.items()}


def validate_string_record(record: Any, schema: Dict[str, Any]) -> Dict[str, Any]:
    """Metin kaynağını (sorgu, rota parametreleri) doğrular; şemada olmayan anahtarlar atılır."""
    assert_valid_schema(schema)
    source = record if isinstance(record, dict) else {}
    return validate_schema(coerce_string_record(source, schema), schema, {"unknown_fields": "strip"})


def validate_query_pairs(pairs: Iterable[Tuple[str, str]], schema: Dict[str, Any]) -> Dict[str, Any]:
    return validate_string_record(pairs_to_record(pairs), schema)


class JsonBody:
    """Şema tanımlıyken gövdenin durumu: `absent`, `invalid` (mesajla) ya da `json` (veriyle)."""

    __slots__ = ("kind", "data", "message", "has_duplicate_keys")

    def __init__(self, kind: str, data: Any = None, message: str = "", has_duplicate_keys: bool = False):
        self.kind = kind
        self.data = data
        self.message = message
        self.has_duplicate_keys = has_duplicate_keys


def read_json_body(method: str, content_type: Optional[str], raw: bytes, schema: Optional[Dict[str, Any]] = None) -> JsonBody:
    """
    Fail-closed: gövde varsa JSON içerik tipiyle gelmeli ve ayrıştırılabilmelidir. Gövdesiz
    istek: POST/PUT/PATCH her zaman reddedilir; şemanın zorunlu alanı varsa GET/HEAD/OPTIONS
    dışındaki her metot (ör. DELETE) reddedilir.
    """
    if not raw:
        verb = method.upper()
        if verb in BODY_REQUIRED_METHODS or (verb not in BODYLESS_METHODS and schema_requires_body(schema)):
            return JsonBody("invalid", message=INVALID_JSON_BODY)
        return JsonBody("absent")
    if not is_json_content_type(content_type):
        return JsonBody("invalid", message=INVALID_CONTENT_TYPE)
    try:
        data, duplicates = parse_json_strict(raw)
    except ValueError:
        return JsonBody("invalid", message=INVALID_JSON_BODY)
    return JsonBody("json", data=data, has_duplicate_keys=duplicates)


def assert_valid_source_schemas(schemas: Dict[str, Any]) -> None:
    for source in SOURCES:
        if schemas.get(source) is not None:
            assert_valid_schema(schemas[source])


def validate_sources(schemas: Dict[str, Any], inputs: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """
    Her kaynağı kendi şemasıyla doğrular. `inputs["body"]` bir `JsonBody`, `query` ve `params`
    sözlüktür. `(errors, validated)` döner; hatalar `source` alanı taşır.
    """
    errors: List[Dict[str, Any]] = []
    validated: Dict[str, Any] = {}

    def collect(source: str, result: Dict[str, Any]) -> None:
        if result["valid"]:
            validated[source] = result["sanitized_data"]
        errors.extend({"source": source, **error} for error in result["errors"])

    for source in ("params", "query"):
        if schemas.get(source) is not None:
            collect(source, validate_string_record(inputs.get(source), schemas[source]))

    body = inputs.get("body")
    if schemas.get("body") is not None and body is not None and body.kind != "absent":
        if body.kind == "invalid":
            errors.append({"source": "body", "field": "", "message": body.message})
        else:
            collect("body", validate_schema(body.data, schemas["body"]))
    return errors, validated


def validation_error_body(errors: Iterable[Dict[str, Any]], message: str = VALIDATION_FAILED) -> Dict[str, Any]:
    """400 yanıtının gövdesi: kaynak + alan yolu + mesaj. Gönderilen değerler asla yer almaz."""
    return {
        "status": "error",
        "error": "Bad Request",
        "message": message,
        "errors": [{"source": error["source"], "field": error["field"], "message": error["message"]} for error in errors],
    }
