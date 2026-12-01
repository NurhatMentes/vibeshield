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
from collections.abc import Mapping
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
# `max_depth` için üst sınır: daha büyük değerler özyineleme sınırını aşabilir.
MAX_DEPTH_LIMIT = 256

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
    # Bir kez '>' bulunamadıysa ileride de yoktur; her kapanmamış etiket için yeniden aranmaz.
    has_closing_bracket_ahead = True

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

        close_at = text.find(">", open_at + 1) if has_closing_bracket_ahead else -1
        if close_at == -1:
            has_closing_bracket_ahead = False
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
# Şemadan sonra ':' zorunludur; aksi halde "JavaScript developer" gibi düz metin de eşleşirdi.
_GAP = r"[\x00-\x20]*"


def _obfuscated(word: str) -> str:
    return _GAP.join(re.escape(char) for char in word)


# re.ASCII: IGNORECASE'in 'ſ', 'ı', 'İ' gibi ASCII dışı harfleri eşleştirmesini önler (JS /i ile aynı sonuç).
_SCHEME_FLAGS = re.IGNORECASE | re.ASCII
_DANGEROUS_SCHEME = re.compile(
    r"^%s(?:(?:%s|%s)%s:|(%s%s:%s%s))" % (
        _GAP, _obfuscated("javascript"), _obfuscated("vbscript"), _GAP,
        _obfuscated("data"), _GAP, _GAP, _obfuscated("text/html"),
    ),
    _SCHEME_FLAGS,
)
# Tarayıcılar sayısal varlıklarda baştaki sıfırları ve sondaki ';' eksikliğini kabul eder.
_SCHEME_ENTITY = re.compile(r"&(?:#x0*([0-9a-f]{1,6})|#0*([0-9]{1,7})|(colon|tab|newline|sol));?", _SCHEME_FLAGS)
_NAMED_ENTITY_VALUES = {"colon": ":", "tab": "\t", "newline": "\n", "sol": "/"}
_SAFE_SCHEME_PREFIX = "unsafe-protocol:"


def _decode_scheme_entity(match: "re.Match") -> str:
    hex_code, decimal_code, name = match.groups()
    if name:
        return _NAMED_ENTITY_VALUES[name.lower()]
    point = int(hex_code, 16) if hex_code else int(decimal_code, 10)
    # Vekil (surrogate) kod noktaları tek başına geçerli bir karakter değildir.
    if 0 < point <= 0x10FFFF and not (0xD800 <= point <= 0xDFFF):
        return chr(point)
    return match.group(0)


def _decode_scheme_entities(value: str) -> str:
    """Yalnızca TESPİT için: şemayı gizleyebilecek HTML varlıklarını tek geçişte çözer."""
    return _SCHEME_ENTITY.sub(_decode_scheme_entity, value)


def neutralize_dangerous_scheme(text: str) -> str:
    """
    Değer tehlikeli bir URL şemasıyla BAŞLIYORSA şemayı etkisizleştirir. Cümle içindeki
    "javascript:" ifadesi ("I love javascript: it's great") olduğu gibi kalır.
    """
    match = _DANGEROUS_SCHEME.match(text)
    if match:
        rest = text[match.end():]
        return f"{_SAFE_SCHEME_PREFIX}text/html{rest}" if match.group(1) else f"{_SAFE_SCHEME_PREFIX}{rest}"
    # `jav&#x61;script:` gibi HTML varlıklarıyla gizlenmiş şema. Çözülmüş metin yalnızca tespit
    # için kullanılır; çıktıya ASLA yazılmaz (aksi halde `&#60;img&#62;` canlı bir etikete dönüşürdü).
    # Özgün metnin başına güvenli önek eklemek, değerin artık bir şemayla başlamamasını sağlar.
    if "&" in text and _DANGEROUS_SCHEME.match(_decode_scheme_entities(text)):
        return f"{_SAFE_SCHEME_PREFIX}{text}"
    return text


def _escape_sql_legacy(value: str) -> str:
    """Eski SQL kaçışı (yalnızca `sql: "escape"` ile). Meşru veriyi değiştirir."""
    return value.replace("'", "''").replace("--", "__").replace("/*", "/+").replace("*/", "+/")


def _resolve_xss_mode(mode: Any) -> str:
    """Tanınmayan bir mod korumayı sessizce kapatmamalı: bilinmeyen her değer "strip" sayılır."""
    return mode if mode in ("escape", "off") else "strip"


def _resolve_max_depth(requested: Any) -> int:
    """Geçerli derinlik sınırı: pozitif tam sayı, en fazla MAX_DEPTH_LIMIT."""
    if isinstance(requested, bool) or not isinstance(requested, int) or requested <= 0:
        return DEFAULT_MAX_DEPTH
    return min(requested, MAX_DEPTH_LIMIT)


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
    xss_mode = _resolve_xss_mode(options.get("xss"))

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


def is_unsafe_query_key(key: Any, options: Optional[Dict[str, Any]] = None) -> bool:
    """
    Sorgu anahtarı atılmalı mı? Köşeli parantez ya da nokta ile iç içe yazılmış anahtarların
    (`user[$ne]`, `a[__proto__][x]`, `a.$where`) her parçası ayrı ayrı denetlenir; sorgu
    ayrıştırıcıları bunları iç içe nesnelere çevirir.
    """
    if not isinstance(key, str):
        return False
    if is_unsafe_key(key, options):
        return True
    return any(segment.startswith("$") or segment in _UNSAFE_KEYS for segment in re.split(r"[\[\].]", key))


class _Traversal:
    def __init__(self, options: Optional[Dict[str, Any]], skip: FrozenSet[str], max_depth: int):
        self.options = options
        self.skip = skip
        self.max_depth = max_depth
        # Şu an işlenmekte olan kaplar (döngü tespiti).
        self.active: set = set()
        # İşlenmesi bitmiş kapların sonucu: paylaşılan alt ağaçlar bir kez temizlenir.
        # Girdi çağrı boyunca canlı kaldığı için id() değerleri kararlıdır.
        self.finished: Dict[int, Any] = {}


def _sanitize_value(val: Any, depth: int, traversal: _Traversal) -> Any:
    if isinstance(val, str):
        return sanitize_string(val, traversal.options)

    # dict/list/tuple ve alt sınıfları (OrderedDict, defaultdict ...) dolaşılır; JSON'a
    # dönüşebildikleri için atlanmaları korumayı sessizce devre dışı bırakırdı.
    is_sequence = isinstance(val, (list, tuple))
    if not is_sequence and not isinstance(val, Mapping):
        return val

    marker = id(val)
    if marker in traversal.finished:
        return traversal.finished[marker]
    if depth >= traversal.max_depth:
        raise VibeShieldSanitizationError(f"Input nesting exceeds the maximum depth of {traversal.max_depth}")
    if marker in traversal.active:
        raise VibeShieldSanitizationError("Circular reference detected in input")
    traversal.active.add(marker)

    if is_sequence:
        items = [_sanitize_value(item, depth + 1, traversal) for item in val]
        result: Any = tuple(items) if isinstance(val, tuple) else items
    else:
        result = {}
        for key, value in val.items():
            if is_unsafe_key(key, traversal.options):
                continue
            if isinstance(value, str) and key in traversal.skip:
                result[key] = value
            else:
                result[key] = _sanitize_value(value, depth + 1, traversal)

    traversal.active.discard(marker)
    traversal.finished[marker] = result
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
    return _sanitize_value(val, 0, _Traversal(options, skip, _resolve_max_depth(options.get("max_depth"))))


def sanitize_query_pairs(pairs: List[Any], options: Optional[Dict[str, Any]] = None) -> List[Any]:
    """
    Sorgu dizesi / form çiftlerini temizler: NoSQL operatörü ya da işaretleme taşıyan
    anahtarlar atılır, değerler `sanitize_string` ile temizlenir.
    """
    return [
        (key, sanitize_string(value, options))
        for key, value in pairs
        if not is_unsafe_query_key(key, options)
    ]


# --- sanitize_url ---------------------------------------------------------------------------------
# TypeScript sürümü tarayıcının `URL` / `URLSearchParams` sınıflarını kullanır; Python'da karşılığı yoktur.
# Aşağıdaki kod, http(s) URL'leri için WHATWG algoritmasının gereken kısmını uygular ve
# `test-vectors/sanitize-url.json` ile TypeScript sürümüne karşı sabitlenmiştir.

_BLOCKED_URL = "about:blank"
_HAS_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*:")
_CONTROL_OR_BACKSLASH = re.compile(r"[\x00-\x1f\x7f\\]")
# JavaScript'in String.prototype.trim() kümesi (Python'un strip() kümesinden farklıdır).
_JS_WHITESPACE = "\t\n\x0b\x0c\r \xa0                　﻿"
_DEFAULT_PORTS = {"http": "80", "https": "443"}
_FORBIDDEN_HOST = re.compile(r"[\x00-\x20#/:<>?@\[\\\]^|%\x7f]")
_PATH_ENCODE = frozenset(' "#<>?`{}')
_USERINFO_ENCODE = _PATH_ENCODE | frozenset("/:;=@[\\]^|")
_FORM_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789*-._")
_URI_COMPONENT_SAFE = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()")
_HEX_ESCAPE = re.compile(rb"%([0-9A-Fa-f]{2})")
_STRICT_ESCAPES_OK = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _percent_encode(text: str, encode_set: frozenset) -> str:
    out = []
    for char in text:
        if ord(char) <= 0x1F or ord(char) >= 0x7F or char in encode_set:
            out.extend("%%%02X" % byte for byte in char.encode("utf-8", "replace"))
        else:
            out.append(char)
    return "".join(out)


def _form_decode(text: str) -> str:
    """application/x-www-form-urlencoded: `+` is a space, a malformed escape stays as it is, bad UTF-8 is replaced."""
    raw = text.replace("+", " ").encode("utf-8", "replace")
    decoded = _HEX_ESCAPE.sub(lambda match: bytes([int(match.group(1), 16)]), raw)
    return decoded.decode("utf-8", "replace")


def _form_encode(text: str) -> str:
    out = []
    for byte in text.encode("utf-8", "replace"):
        char = chr(byte)
        if byte < 0x80 and char in _FORM_SAFE:
            out.append(char)
        elif char == " ":
            out.append("+")
        else:
            out.append("%%%02X" % byte)
    return "".join(out)


def _parse_query_pairs(query: str) -> List[Any]:
    if query.startswith("?"):
        query = query[1:]
    pairs = []
    for part in query.split("&"):
        if part == "":
            continue
        key, _, value = part.partition("=")
        pairs.append((_form_decode(key), _form_decode(value)))
    return pairs


def _sanitize_query_string(query: str, options: Optional[Dict[str, Any]]) -> str:
    if not query:
        return query
    original = _parse_query_pairs(query)
    sanitized = [
        (key, sanitize_string(value, options)) for key, value in original if not is_unsafe_query_key(key, options)
    ]
    if sanitized == original:
        return query
    return "&".join(f"{_form_encode(key)}={_form_encode(value)}" for key, value in sanitized)


def _decode_uri_component(text: str) -> Optional[str]:
    """JavaScript's decodeURIComponent: None where it would throw (bad escape or bad UTF-8)."""
    if _STRICT_ESCAPES_OK.search(text):
        return None
    try:
        return _HEX_ESCAPE.sub(lambda match: bytes([int(match.group(1), 16)]), text.encode("utf-8", "replace")).decode("utf-8", "strict")
    except UnicodeDecodeError:
        return None


def _encode_uri_component(text: str) -> str:
    return "".join(
        char if char in _URI_COMPONENT_SAFE else "".join("%%%02X" % byte for byte in char.encode("utf-8", "replace"))
        for char in text
    )


def _sanitize_fragment(fragment: str, options: Optional[Dict[str, Any]]) -> str:
    if not fragment:
        return fragment
    decoded = _decode_uri_component(fragment)
    if decoded is None:
        decoded = fragment
    clean = sanitize_string(decoded, options)
    return fragment if clean == decoded else _encode_uri_component(clean)


def _join_url(base: str, query: str, fragment: str) -> str:
    return f"{base}{'?' + query if query else ''}{'#' + fragment if fragment else ''}"


def _canonical_host(host: str) -> Optional[str]:
    """Host of an http(s) URL as the WHATWG parser prints it; None when the parser would fail."""
    if host == "":
        return None
    if host.startswith("["):
        from ..network.ip_classifier import format_ipv6, parse_ipv6

        groups = parse_ipv6(host[1:-1]) if host.endswith("]") else None
        return None if groups is None else f"[{format_ipv6(groups)}]"
    if not host.isascii() or "%" in host:
        # Unicode ve yüzde kodlu adlar: SSRF korumasının (daha sıkı) ad kuralları kullanılır.
        from ..network.ssrf_protector import canonicalize_host

        canonical = canonicalize_host(host)
        if canonical is None:
            return None
        return f"[{canonical.hostname}]" if canonical.kind == "ipv6" else canonical.hostname
    lowered = host.lower()
    if _FORBIDDEN_HOST.search(lowered):
        return None
    from ..network.ip_classifier import ends_in_ipv4_number, format_ipv4, parse_ipv4_value

    if ends_in_ipv4_number(lowered):
        value = parse_ipv4_value(lowered)
        return None if value is None else format_ipv4(value)
    return lowered


def _normalize_path(path: str) -> str:
    segments = (path[1:] if path.startswith("/") else path).split("/")
    out: List[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        lowered = segment.lower()
        if lowered in ("..", ".%2e", "%2e.", "%2e%2e"):
            if out:
                out.pop()
            if last:
                out.append("")
        elif lowered in (".", "%2e"):
            if last:
                out.append("")
        else:
            out.append(_percent_encode(segment, _PATH_ENCODE))
    return "/" + "/".join(out)


def _normalize_http_base(url_str: str) -> Optional[str]:
    """`scheme://userinfo@host:port/path` of an http(s) URL without query and fragment, or None."""
    text = re.sub(r"[\t\n\r]", "", url_str.strip("".join(chr(code) for code in range(0x21))))
    scheme, _, rest = text.partition(":")
    scheme = scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        return None
    rest = rest.split("#", 1)[0].split("?", 1)[0].replace("\\", "/")
    rest = rest.lstrip("/")
    authority, slash, path = rest.partition("/")
    path = slash + path
    userinfo, at, hostport = authority.rpartition("@")
    credentials = ""
    if at:
        username, colon, password = userinfo.partition(":")
        credentials = _percent_encode(username, _USERINFO_ENCODE)
        if colon and password != "":
            credentials += ":" + _percent_encode(password, _USERINFO_ENCODE)
        if credentials:
            credentials += "@"
    if hostport.startswith("["):
        close = hostport.find("]")
        if close == -1:
            return None
        host, port_text = hostport[: close + 1], hostport[close + 1:]
        if port_text and not port_text.startswith(":"):
            return None
        port_text = port_text[1:]
    else:
        host, _, port_text = hostport.partition(":")
    canonical = _canonical_host(host)
    if canonical is None:
        return None
    port = ""
    if port_text:
        if not port_text.isascii() or not port_text.isdigit() or int(port_text) > 65535:
            return None
        port = str(int(port_text))
        if port == _DEFAULT_PORTS[scheme]:
            port = ""
    return f"{scheme}://{credentials}{canonical}{':' + port if port else ''}{_normalize_path(path)}"


def sanitize_url(url_str: Any, options: Optional[Dict[str, Any]] = None) -> str:
    """
    URL'nin sorgu parametrelerini ve parçasını (#...) temizler; yol olduğu gibi kalır.
    Göreli URL'ler göreli kalır. Şu girdiler için `about:blank` döner (fail-closed):
    http/https dışındaki şemalar, ayrıştırılamayan URL'ler, başka bir sunucuya çözülebilecek
    göreli biçimler (`//evil.com`, ters eğik çizgi) ve kontrol karakteri içeren yollar.
    Mutlak URL'lerin şeması, sunucusu, bağlantı noktası ve yolu TypeScript'teki `URL` sınıfının
    yaptığı gibi normalleştirilir.
    """
    if not isinstance(url_str, str):
        return _BLOCKED_URL

    before_hash, hash_mark, fragment = url_str.partition("#")
    base, question, query = before_hash.partition("?")

    if _HAS_SCHEME.match(base.strip(_JS_WHITESPACE)):
        normalized = _normalize_http_base(url_str)
        if normalized is None:
            return _BLOCKED_URL
        return _join_url(normalized, _sanitize_query_string(query, options), _sanitize_fragment(fragment, options))

    if base.startswith("//") or _CONTROL_OR_BACKSLASH.search(base):
        return _BLOCKED_URL
    return _join_url(base, _sanitize_query_string(query, options), _sanitize_fragment(fragment, options))
