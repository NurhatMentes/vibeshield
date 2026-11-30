import json
import logging
import math
import re
from typing import Any, Dict, List, Optional, Tuple, Union

logger = logging.getLogger("VibeShield")

class VibeShieldDeserializationError(ValueError):
    """Exception raised when a deserialization security issue is detected."""
    def __init__(self, message: str):
        super().__init__(f"[VibeShield] Deserialization Protection: {message}")
        self.message = message

DEFAULT_JSON_MAX_DEPTH = 64
#: Upper clamp for ``max_depth``: beyond this the parser's own recursion would become the limit.
JSON_MAX_DEPTH_LIMIT = 256
DEFAULT_JSON_MAX_BYTES = 1024 * 1024

# Bir dize (kapanmamış olabilir) ya da tek bir parantez. Alternatifler ayrık olduğundan doğrusal çalışır.
_JSON_STRUCTURE = re.compile(r'"(?:[^"\\]|\\.)*"?|[\[\]{}]', re.DOTALL)
_JSON_BLANK = re.compile(r'[ \t\n\r]*')
# Bir double en çok 309 basamaklıdır; daha uzun bir tam sayı TypeScript'te Infinity olur.
_MAX_FINITE_INT_DIGITS = 400


def _is_positive_int(value: Any) -> bool:
    # bool, int'in alt sınıfıdır; True bir sınır değeri olarak kabul edilmez.
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _check_json_input(text: Any, max_depth: Any, max_bytes: Any) -> Tuple[str, int]:
    """
    Validates the options, the input type and the size, in that order.

    Returns the decoded text and the effective depth limit. ``bytes`` / ``bytearray`` are decoded
    as UTF-8 here so that every later check runs on text (a depth check that compares characters
    never matches anything in a bytes object).
    """
    if not _is_positive_int(max_depth):
        raise VibeShieldDeserializationError("max_depth must be a positive integer.")
    if not _is_positive_int(max_bytes):
        raise VibeShieldDeserializationError("max_bytes must be a positive integer.")
    if isinstance(text, (bytes, bytearray)):
        if len(text) > max_bytes:
            raise VibeShieldDeserializationError(f"Payload exceeds the maximum size of {max_bytes} bytes.")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise VibeShieldDeserializationError("Input is not valid UTF-8.") from None
    elif isinstance(text, str):
        if len(text) > max_bytes or len(text.encode("utf-8", errors="surrogatepass")) > max_bytes:
            raise VibeShieldDeserializationError(f"Payload exceeds the maximum size of {max_bytes} bytes.")
    else:
        raise VibeShieldDeserializationError("Input must be a string.")
    return text, min(max_depth, JSON_MAX_DEPTH_LIMIT)


def _check_json_depth(text: str, max_depth: int) -> None:
    """
    Checks the nesting depth of a JSON text without parsing it.

    Raises:
        VibeShieldDeserializationError: If the maximum depth is exceeded.
    """
    depth = 0
    for match in _JSON_STRUCTURE.finditer(text):
        token = match.group()
        if token in ("{", "["):
            depth += 1
            if depth > max_depth:
                raise VibeShieldDeserializationError(f"Maximum JSON depth of {max_depth} exceeded.")
        elif token in ("}", "]"):
            depth -= 1


def _reject_constant(_name: str) -> Any:
    # NaN / Infinity / -Infinity JSON değildir; JSON.parse gibi sözdizimi hatası sayılır.
    raise ValueError("non-standard JSON constant")


def _parse_json_int(digits: str) -> Any:
    # Double aralığını aşan tam sayı TypeScript'te Infinity olur; burada da sonsuz olarak işaretlenir
    # ve temizleme aşamasında reddedilir (çok uzun bir sayı int() dönüşüm sınırına da takılmaz).
    if len(digits) > _MAX_FINITE_INT_DIGITS:
        return float("-inf") if digits[0] == "-" else float("inf")
    value = int(digits)
    try:
        float(value)
    except OverflowError:
        return float("-inf") if value < 0 else float("inf")
    return value


def _clean_json_value(value: Any) -> Any:
    """
    Copies a parsed value into fresh containers. ``__proto__`` keys are dropped (they would become
    a prototype in a JavaScript consumer); every other key, including ``constructor`` and
    ``prototype``, is ordinary data and is kept. Non-finite numbers (``1e999``) are rejected.
    """
    if isinstance(value, float):
        if not math.isfinite(value):
            raise VibeShieldDeserializationError("Non-finite numbers are not allowed.")
        return value
    if isinstance(value, list):
        items = []
        for item in value:
            items.append(_clean_json_value(item))
        return items
    if isinstance(value, dict):
        clean = {}
        for key, item in value.items():
            if key == "__proto__":
                continue
            clean[key] = _clean_json_value(item)
        return clean
    return value


def _parse_checked_json(text: str, max_depth: int) -> Any:
    _check_json_depth(text, max_depth)
    try:
        parsed = json.loads(text, parse_constant=_reject_constant, parse_int=_parse_json_int)
        return _clean_json_value(parsed)
    except RecursionError:
        # Çağıranın yığını zaten derinse sınırın altında da taşabilir; kapalı tarafta kal.
        raise VibeShieldDeserializationError(f"Maximum JSON depth of {max_depth} exceeded.") from None
    except VibeShieldDeserializationError:
        raise
    except ValueError:
        # Ayrıştırıcının hata metni girdiden bir parça içerebilir; geri yansıtılmaz.
        raise VibeShieldDeserializationError("Malformed JSON payload.") from None


def safe_json_parse(text: Union[str, bytes, bytearray], max_depth: int = DEFAULT_JSON_MAX_DEPTH,
                    max_bytes: int = DEFAULT_JSON_MAX_BYTES) -> Any:
    """
    Safely parses JSON: size and nesting limits, no ``__proto__`` keys, no ``NaN`` / ``Infinity``
    and no numbers outside the double range.

    Keys named ``constructor`` or ``prototype`` are ordinary data and are preserved.

    Args:
        text: The JSON text as ``str``, or UTF-8 encoded ``bytes`` / ``bytearray``.
        max_depth: Maximum nesting depth (default 64; values above 256 are clamped to 256).
        max_bytes: Maximum size of the UTF-8 encoded text in bytes (default 1 MiB).

    Returns:
        The deserialized and sanitized JSON value.

    Raises:
        VibeShieldDeserializationError: On any other input type, an invalid option, a limit or malformed JSON.
    """
    decoded, depth_limit = _check_json_input(text, max_depth, max_bytes)
    return _parse_checked_json(decoded, depth_limit)


def enforce_safe_json(body_text: Union[str, bytes, bytearray], max_depth: int = DEFAULT_JSON_MAX_DEPTH,
                      max_bytes: int = DEFAULT_JSON_MAX_BYTES) -> Dict[str, Any]:
    """
    Parses an HTTP request body with the safe JSON limits.

    Args:
        body_text: The raw request body as ``str``, or UTF-8 encoded ``bytes`` / ``bytearray``.
        max_depth: Maximum nesting depth (default 64; values above 256 are clamped to 256).
        max_bytes: Maximum size of the body in bytes (default 1 MiB).

    Returns:
        The parsed JSON object; ``{}`` when the body is empty or JSON whitespace.

    Raises:
        VibeShieldDeserializationError: If the body is of another type, breaks a limit, is malformed,
            or is JSON that is not an object (``null``, an array, a number, a string).
    """
    decoded, depth_limit = _check_json_input(body_text, max_depth, max_bytes)
    # Yalnızca JSON boşlukları "boş gövde" sayılır (str.strip() başka karakterleri de siler).
    if _JSON_BLANK.fullmatch(decoded):
        return {}
    parsed = _parse_checked_json(decoded, depth_limit)
    if not isinstance(parsed, dict):
        raise VibeShieldDeserializationError("JSON body must be an object.")
    return parsed


def detect_unsafe_deserialization(code: str) -> Dict[str, Any]:
    """
    Statically analyzes source code to detect dangerous deserialization patterns.

    Args:
        code: The Python source code string to analyze.

    Returns:
        A dict containing:
            - safe: A boolean indicating if no unsafe patterns were found.
            - findings: A list of dicts detailing each unsafe finding.
    """
    findings = []
    if not code:
        return {"safe": True, "findings": findings}

    lines = code.split('\n')
    def get_line_num(index: int) -> int:
        return len(code[:index].split('\n'))

    # Rules mapping regex to description
    unsafe_libs = [
        (r'\bpickle\.(loads|load)\b', 'pickle', 'critical', 'Avoid using pickle.load/loads as it allows remote code execution.'),
        (r'\bmarshal\.(loads|load)\b', 'marshal', 'critical', 'Avoid using marshal.load/loads for untrusted payloads.'),
        (r'\bshelve\.open\b', 'shelve', 'critical', 'Avoid using shelve for untrusted persistent storage.'),
        (r'\bdill\.(loads|load)\b', 'dill', 'critical', 'dill deserialization allows remote code execution.'),
        (r'\bjsonpickle\.decode\b', 'jsonpickle', 'critical', 'jsonpickle.decode is vulnerable to arbitrary code execution.'),
    ]

    for regex, name, severity, sug in unsafe_libs:
        pattern = re.compile(regex)
        for match in pattern.finditer(code):
            line_num = get_line_num(match.start())
            findings.append({
                "line": line_num,
                "pattern": name,
                "severity": severity,
                "suggestion": sug,
                "original_code": lines[line_num - 1].strip()
            })

    # Rule: yaml.load without SafeLoader
    yaml_pattern = re.compile(r'\byaml\.load\s*\(')
    for match in yaml_pattern.finditer(code):
        line_num = get_line_num(match.start())
        # check if SafeLoader is passed
        # Safe loaders in PyYAML: SafeLoader or safe_load
        # If Loader=yaml.Loader or Loader=Loader is passed, it is unsafe.
        # We check the rest of the line or surrounding context
        context = lines[line_num - 1]
        is_safe = 'SafeLoader' in context or 'safe_load' in context
        if not is_safe:
            findings.append({
                "line": line_num,
                "pattern": "yaml.load without SafeLoader",
                "severity": "critical",
                "suggestion": "Use yaml.safe_load() or specify Loader=yaml.SafeLoader to prevent RCE.",
                "original_code": context.strip()
            })

    findings.sort(key=lambda x: x['line'])
    return {"safe": len(findings) == 0, "findings": findings}
