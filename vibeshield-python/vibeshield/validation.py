from typing import Any, Dict, Optional, Tuple

from .schema_validator import validate_schema


def validate_payload(payload: Any, schema: Dict[str, Any]) -> Tuple[bool, Optional[Dict[str, str]]]:
    """
    Kullanımdan kaldırıldı: `validate_schema` kullanın. Tek doğrulama motorunun üzerinde ince bir
    uyumluluk sarmalayıcısıdır; yalnızca sonucu eski biçime çevirir (`_root` gövdenin kendisidir).
    """
    result = validate_schema(payload, schema)
    if result["valid"]:
        return True, None

    errors: Dict[str, str] = {}
    for error in result["errors"]:
        errors.setdefault(error["field"] or "_root", error["message"])
    return False, errors
