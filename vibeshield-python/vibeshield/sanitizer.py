"""
Girdi temizleyici.

Varsayılan davranış veriyi BOZMADAN zararlı yapıyı ayıklar:
- HTML etiketlerini (script/style içerikleriyle birlikte) çıkarır,
- değerin başındaki tehlikeli URL şemalarını (javascript:, vbscript:, data:text/html) etkisizleştirir,
- NoSQL operatör anahtarlarını (`$ne`, `$where` ...) ve prototip anahtarlarını (`__proto__` ...) atar.

Tırnak, tire, `<` gibi karakterler normal metinde olduğu gibi kalır ("O'Brien", "5 < 10").

⚠️ SQL enjeksiyonuna karşı tek doğru savunma parametreli sorgudur. `sql: "escape"` seçeneği
yalnızca eski davranışla uyumluluk içindir; meşru veriyi değiştirir ve tek başına yeterli değildir.
"""

import re
from typing import Any, Dict, FrozenSet, List, Optional


class VibeShieldSanitizationError(ValueError):
    def __init__(self, message: str):
        super().__init__(f"[VibeShield] Sanitization: {message}")
        self.message = message


# Değerleri hiçbir zaman değiştirilmeyen alanlar: parolalar olduğu gibi doğrulanmalıdır.
DEFAULT_SKIP_FIELDS = (
    "password", "currentPassword", "newPassword", "confirmPassword", "passwordConfirm",
    "current_password", "new_password", "confirm_password", "password_confirm",
)

DEFAULT_MAX_DEPTH = 64

# Prototip zincirine yazılmasına yol açan anahtarlar (TypeScript tarafıyla aynı liste).
_UNSAFE_KEYS = frozenset({"__proto__", "constructor", "prototype"})

# İçeriği de silinen etiketler (içleri metin değil, çalıştırılabilir/stil kodudur).
_RAW_TEXT_TAGS = frozenset({"script", "style"})

_HTML_ENTITIES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}
_HTML_ESCAPE_TABLE = str.maketrans(_HTML_ENTITIES)

# Yalnızca ASCII küçültme: uzunluğu korur ("İ".lower() iki karakterdir), indeksler ham metinle aynı kalır.
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def escape_html(value: str) -> str:
    """Çıktıya yazarken kullanılacak HTML kodlaması (gövde ve tırnaklı öznitelik bağlamı için)."""
    return value.translate(_HTML_ESCAPE_TABLE)


def _is_ascii_letter(char: str) -> bool:
    return ("a" <= char <= "z") or ("A" <= char <= "Z")


def _starts_tag(text: str, index: int) -> bool:
    """Bir `<` karakterinden sonra gelen karakter gerçek bir etiket başlatır mı?"""
    char = text[index]
    return _is_ascii_letter(char) or char in "/!?"


def strip_html_tags(text: str) -> str:
    """
    HTML etiketlerini doğrusal zamanda çıkarır (geri izlemeli regex yok, ReDoS'a kapalı).
    Etiket başlatmayan `<` ("5 < 10", "<3") olduğu gibi kalır. Kapanmamış bir etiketin
    yalnızca `<` karakteri atılır; böylece ardından eklenen içerikle birleşip etiket olamaz.
    """
    if "<" not in text:
        return text

    lower = text.translate(_ASCII_LOWER)
    length = len(text)
    chunks: List[str] = []
    # Etiket başlatmayan '<' karakterleri hemen yazılmaz: araya giren bir etiket silinince
    # ardından gelen metinle birleşip yeni bir etiket oluşturabilirler (`<<b>script>`).
    pending_brackets = 0
    cursor = 0

    def append(start: int, end: int) -> None:
        nonlocal pending_brackets
        if start >= end:
            return
        if pending_brackets > 0:
            if not _starts_tag(text, start):
                chunks.append("<" * pending_brackets)
            pending_brackets = 0
        chunks.append(text[start:end])

    while cursor < length:
        open_at = text.find("<", cursor)
        if open_at == -1:
            append(cursor, length)
            break
        append(cursor, open_at)

        if open_at + 1 >= length or not _starts_tag(text, open_at + 1):
            pending_brackets += 1
            cursor = open_at + 1
            continue

        close_at = text.find(">", open_at + 1)
        if close_at == -1:
            cursor = open_at + 1  # kapanmamış etiket: yalnızca '<' atılır
            continue

        name_end = open_at + 1
        while name_end < close_at and _is_ascii_letter(lower[name_end]):
            name_end += 1
        tag_name = lower[open_at + 1:name_end]

        if tag_name in _RAW_TEXT_TAGS:
            closing_tag = lower.find(f"</{tag_name}", close_at + 1)
            if closing_tag == -1:
                break  # kapanmayan script/style: kalan her şey atılır
            closing_end = text.find(">", closing_tag)
            cursor = length if closing_end == -1 else closing_end + 1
        else:
            cursor = close_at + 1

    if pending_brackets > 0:
        chunks.append("<" * pending_brackets)
    return "".join(chunks)


# Harflerin arasına sekme/satır sonu/kontrol karakteri sokularak gizlenmiş şemaları da yakalar.
_GAP = r"[\x00-\x20]*"


def _obfuscated(word: str) -> str:
    return _GAP.join(re.escape(char) for char in word)


_DANGEROUS_SCHEME = re.compile(
    r"^[\x00-\x20]*(?:%s|%s|%s%s:%s%s)" % (
        _obfuscated("javascript"), _obfuscated("vbscript"),
        _obfuscated("data"), _GAP, _GAP, _obfuscated("text/html"),
    ),
    re.IGNORECASE,
)
_IS_DATA_SCHEME = re.compile(r"^[\x00-\x20]*d", re.IGNORECASE)
_NUMERIC_ENTITY = re.compile(r"&#(x[0-9a-f]{1,6}|[0-9]{1,7});?", re.IGNORECASE)
_NAMED_SCHEME_ENTITY = re.compile(r"&(colon|tab|newline);", re.IGNORECASE)
_NAMED_ENTITY_VALUES = {"colon": ":", "tab": "\t", "newline": "\n"}


def _decode_numeric_entity(match: "re.Match") -> str:
    code = match.group(1)
    point = int(code[1:], 16) if code[0] in "xX" else int(code, 10)
    # Vekil (surrogate) kod noktaları tek başına geçerli bir karakter değildir.
    if 0 < point <= 0x10FFFF and not (0xD800 <= point <= 0xDFFF):
        return chr(point)
    return match.group(0)


def _decode_scheme_entities(value: str) -> str:
    value = _NUMERIC_ENTITY.sub(_decode_numeric_entity, value)
    return _NAMED_SCHEME_ENTITY.sub(lambda m: _NAMED_ENTITY_VALUES[m.group(1).lower()], value)


def neutralize_dangerous_scheme(text: str) -> str:
    """
    Değer tehlikeli bir URL şemasıyla BAŞLIYORSA şemayı etkisizleştirir. Cümle içindeki
    "javascript:" ifadesi ("I love javascript: it's great") olduğu gibi kalır.
    """
    value = text
    match = _DANGEROUS_SCHEME.match(value)
    if not match:
        if "&" not in value:
            return text
        # `jav&#x61;script:` gibi HTML varlıklarıyla gizlenmiş şema: yalnızca saldırıysa çözülür.
        decoded = _decode_scheme_entities(value)
        match = _DANGEROUS_SCHEME.match(decoded) if decoded != value else None
        if not match:
            return text
        value = decoded
    rest = value[match.end():]
    if _IS_DATA_SCHEME.match(match.group(0)):
        return f"unsafe-protocol:text/html{rest}"
    return f"unsafe-protocol{rest}"


def _escape_sql_legacy(value: str) -> str:
    """Eski SQL kaçışı (yalnızca `sql: "escape"` ile). Meşru veriyi değiştirir."""
    return value.replace("'", "''").replace("--", "__").replace("/*", "/+").replace("*/", "+/")


def sanitize_string(val: str, options: Optional[Dict[str, Any]] = None) -> str:
    """
    Tek bir metni temizler. Seçenekler:
    - `xss`: "strip" (varsayılan) etiketleri çıkarır; "escape" & < > " ' karakterlerini HTML
      varlığına çevirir; "off" dokunmaz.
    - `sql`: "off" (varsayılan) ya da "escape" (eski tırnak ikileme davranışı).
    """
    if not val or not isinstance(val, str):
        return val

    options = options or {}
    clean = val
    xss_mode = options.get("xss") or "strip"

    if xss_mode != "off":
        if xss_mode == "strip":
            clean = strip_html_tags(clean)
        clean = neutralize_dangerous_scheme(clean)
        if xss_mode == "escape":
            clean = escape_html(clean)

    if options.get("sql") == "escape":
        clean = _escape_sql_legacy(clean)

    return clean


def is_unsafe_key(key: Any, options: Optional[Dict[str, Any]] = None) -> bool:
    """Anahtar atılmalı mı? NoSQL operatörü, prototip anahtarı ya da içinde HTML/şema taşıyan anahtar."""
    if not isinstance(key, str):
        return False
    if key.startswith("$") or key in _UNSAFE_KEYS:
        return True
    # Temizlenince değişen bir anahtar meşru olamaz; ayrıca `<b>$where` -> `$where` dönüşümünü önler.
    return sanitize_string(key, options) != key


def is_operator_query_key(key: str) -> bool:
    """Sorgu anahtarı NoSQL operatörü taşıyor mu? (`$where`, `user[$ne]`)"""
    return key.startswith("$") or "[$" in key


def _sanitize_value(val: Any, options: Optional[Dict[str, Any]], skip: FrozenSet[str], depth: int, max_depth: int, seen: set) -> Any:
    if isinstance(val, str):
        return sanitize_string(val, options)

    # Yalnızca düz dict ve list dolaşılır; diğer nesneler düzleştirilmeden olduğu gibi döner.
    is_list = type(val) is list
    if not is_list and type(val) is not dict:
        return val

    if depth >= max_depth:
        raise VibeShieldSanitizationError(f"Input nesting exceeds the maximum depth of {max_depth}")
    marker = id(val)
    if marker in seen:
        raise VibeShieldSanitizationError("Circular reference detected in input")
    seen.add(marker)

    if is_list:
        result: Any = [_sanitize_value(item, options, skip, depth + 1, max_depth, seen) for item in val]
    else:
        result = {}
        for key, value in val.items():
            if is_unsafe_key(key, options):
                continue
            if isinstance(value, str) and key in skip:
                result[key] = value
            else:
                result[key] = _sanitize_value(value, options, skip, depth + 1, max_depth, seen)

    seen.discard(marker)
    return result


def sanitize(val: Any, options: Optional[Dict[str, Any]] = None) -> Any:
    """
    dict, list ve metinleri özyinelemeli olarak temizler.
    NoSQL operatörlerini ve prototip anahtarlarını atar; `skip_fields` içindeki alanların
    metin değerlerine dokunmaz (varsayılan: parola alanları). Aşırı derin ya da döngüsel
    girdi `VibeShieldSanitizationError` fırlatır.

    Seçenekler: `xss`, `sql`, `skip_fields`, `max_depth`.
    """
    options = options or {}
    skip_fields = options.get("skip_fields")
    skip = frozenset(DEFAULT_SKIP_FIELDS if skip_fields is None else skip_fields)
    requested_depth = options.get("max_depth")
    is_valid_depth = isinstance(requested_depth, int) and not isinstance(requested_depth, bool) and requested_depth > 0
    max_depth = requested_depth if is_valid_depth else DEFAULT_MAX_DEPTH
    return _sanitize_value(val, options, skip, 0, max_depth, set())


def sanitize_query_pairs(pairs: List[Any], options: Optional[Dict[str, Any]] = None) -> List[Any]:
    """
    Sorgu dizesi / form çiftlerini temizler: NoSQL operatörü ya da işaretleme taşıyan
    anahtarlar atılır, değerler `sanitize_string` ile temizlenir.
    """
    return [
        (key, sanitize_string(value, options))
        for key, value in pairs
        if not (isinstance(key, str) and (is_operator_query_key(key) or is_unsafe_key(key, options)))
    ]
