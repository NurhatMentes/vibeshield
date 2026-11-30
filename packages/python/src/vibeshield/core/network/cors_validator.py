"""
VibeShield CORS Security Validator

Detects insecure CORS configurations commonly produced by AI code generators.
Standard library only.

Tasarım notları:
- Hem bu kütüphanenin anahtarları (`allowedOrigins` / `allowed_origins`, `allowCredentials`, ...)
  hem de yaygın `cors` paketi biçimi (`origin`, `credentials`, `methods`) ve çatıların kullandığı
  adlar (`allow_origins`, ...) tanınır; tanınmayan anahtar sessizce yok sayılmaz, uyarı olarak
  bildirilir (yanlış yazılmış bir anahtar korumayı devre dışı bırakmasın).
- Her değerin türü denetlenir; bozuk yapılandırma `TypeError` fırlatmaz, doğrulama hatası üretir.
- Hata iletileri yapılandırmadaki değerleri yankılamaz, girdiyi anahtar ve sıra numarasıyla gösterir.
  İletiler TypeScript sürümüyle birebir aynıdır (`test-vectors/cors.json`).
"""

import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Mapping, Optional, Set, Tuple

from ..errors.environment import is_production_environment
from .cors_origin import ParsedOrigin, is_local_origin, parse_origin, serialize_origin
from .cors_pattern import inspect_pattern_source, matches_unrelated_origin

# Every accepted spelling of each option; the first one found in the config wins.
OPTION_ALIASES: Dict[str, Tuple[str, ...]] = {
    "allowedOrigins": ("allowedOrigins", "allowed_origins", "allow_origins", "origin", "origins"),
    "allowCredentials": ("allowCredentials", "allow_credentials", "credentials", "supports_credentials"),
    "allowedMethods": ("allowedMethods", "allowed_methods", "allow_methods", "methods"),
    "allowedHeaders": ("allowedHeaders", "allowed_headers", "allow_headers"),
    "exposedHeaders": ("exposedHeaders", "exposed_headers", "expose_headers"),
    "maxAge": ("maxAge", "max_age"),
}

# `cors`-package options that do not affect the policy; accepted without a warning.
_IGNORED_OPTIONS = frozenset({"preflightContinue", "optionsSuccessStatus"})

_OPTION_BY_KEY = {alias: option for option, aliases in OPTION_ALIASES.items() for alias in aliases}

SENSITIVE_EXPOSED_HEADERS = (
    "authorization",
    "proxy-authorization",
    "set-cookie",
    "cookie",
    "x-api-key",
    "x-csrf-token",
    "x-forwarded-for",
    "x-real-ip",
)

DANGEROUS_METHODS = ("TRACE", "CONNECT", "TRACK")

DESTRUCTIVE_METHODS = ("DELETE", "PATCH")

MAX_SAFE_MAX_AGE = 86400  # 24 hours
_MAX_ORIGINS_WITHOUT_WARNING = 20

# RFC 9110 `token`: the only characters allowed in method and header names.
_HTTP_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")
_PRINTABLE_KEY = re.compile(r"[A-Za-z0-9_.-]{1,64}\Z")
_ASCII_UPPER = {code: code - 32 for code in range(ord("a"), ord("z") + 1)}
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}

_ORIGIN_MESSAGES = {
    "whitespace": "must not contain whitespace or control characters.",
    "null": 'allows the "null" origin, which sandboxed documents and local files all share.',
    "scheme": "must start with http:// or https://.",
    "path": "must be scheme://host[:port] without a path, query, fragment or credentials.",
    "host": "has an invalid host name.",
    "port": "has an invalid port (expected 1-65535 without leading zeros).",
    "ip-form": "uses a non-canonical IP address; browsers never send that form.",
    "wildcard-position": 'may use "*" only as the whole first label, as in "https://*.example.com".',
    "wildcard-suffix": "is a subdomain wildcard over a top-level domain or public suffix; anyone can register a matching domain.",
}

_PATTERN_MESSAGES = {
    "unanchored": "is a pattern that is not anchored with ^ and $; it matches look-alike domains.",
    "unescaped-dot": 'is a pattern with an unescaped "." that matches any character; write "\\." for a literal dot.',
    "wildcard": 'is a pattern that lets an arbitrary prefix or suffix match; a repeated character class must be a whole label followed by "\\.".',
    "matches-unrelated": "is a pattern that matches unrelated origins.",
    "malformed": "is a pattern that cannot be inspected.",
}

_ABSENT = object()


@dataclass(frozen=True)
class CorsPolicy:
    """Validated, normalised policy used by `resolve_cors_headers`."""

    allow_any_origin: bool
    exact_origins: frozenset
    # (scheme, host, port): any host below `host` with the same scheme and port.
    wildcard_origins: Tuple[Tuple[str, str, Optional[int]], ...]
    origin_patterns: Tuple[Callable[[str], bool], ...]
    allow_credentials: bool
    allowed_methods: Tuple[str, ...]
    allowed_headers: Tuple[str, ...]
    exposed_headers: Tuple[str, ...]
    max_age: Optional[int]


def _trim_optional_whitespace(text: str) -> str:
    return text.strip(" \t")


class _ConfigReader:
    """Collects findings and resolves which key the user wrote for each option."""

    def __init__(self, config: Mapping[Any, Any]):
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self._config = config
        self._keys: Dict[str, Any] = {}
        for key in config:
            option = _OPTION_BY_KEY.get(key) if isinstance(key, str) else None
            if option is None:
                if isinstance(key, str) and key in _IGNORED_OPTIONS:
                    continue
                if isinstance(key, str) and _PRINTABLE_KEY.match(key):
                    self.warnings.append(f'Unknown CORS option "{key}" is ignored; check the spelling.')
                else:
                    self.warnings.append("An unrecognised CORS option is ignored; check the spelling.")
                continue
            existing = self._keys.get(option)
            if existing is not None:
                self.errors.append(f'"{existing}" and "{key}" set the same CORS option; keep only one.')
                continue
            self._keys[option] = key

    def key_of(self, option: str) -> str:
        """The key the user wrote for this option, or the canonical name when it is absent."""
        return self._keys.get(option, option)

    def value_of(self, option: str) -> Any:
        key = self._keys.get(option)
        value = _ABSENT if key is None else self._config[key]
        return _ABSENT if value is None else value


def _read_credentials(reader: _ConfigReader) -> bool:
    """
    Credentials must be a real boolean. Anything else is an error and is treated as enabled,
    so the remaining checks run against the worst case.
    """
    value = reader.value_of("allowCredentials")
    if value is _ABSENT:
        return False
    if isinstance(value, bool):
        return value
    reader.errors.append(f"{reader.key_of('allowCredentials')} must be a boolean.")
    return True


def _read_token_list(reader: _ConfigReader, option: str, kind: str) -> List[str]:
    """Reads a method/header list: strings are split on commas, trimmed, case-normalised and de-duplicated."""
    key = reader.key_of(option)
    value = reader.value_of(option)
    if value is _ABSENT:
        return []

    if isinstance(value, str):
        entries: List[Any] = [value]
    elif isinstance(value, (list, tuple)):
        entries = list(value)
    else:
        reader.errors.append(f"{key} must be a string or a list of strings.")
        return []

    tokens: List[str] = []
    invalid_name = False
    for index, entry in enumerate(entries):
        if not isinstance(entry, str):
            reader.errors.append(f"{key}[{index}] must be a string.")
            continue
        for piece in entry.split(","):
            name = _trim_optional_whitespace(piece)
            if name == "":
                continue
            if not _HTTP_TOKEN.match(name):
                invalid_name = True
                continue
            # TypeScript ile aynı sonucu vermek için yalnızca ASCII harfleri dönüştürülür.
            normalised = name.translate(_ASCII_UPPER if kind == "method" else _ASCII_LOWER)
            if normalised not in tokens:
                tokens.append(normalised)
    if invalid_name:
        reader.errors.append(f"{key} contains an invalid HTTP {kind} name.")
    return tokens


@dataclass
class _OriginRules:
    allow_any_origin: bool = False
    exact_origins: Set[str] = field(default_factory=set)
    wildcard_origins: List[Tuple[str, str, Optional[int]]] = field(default_factory=list)
    origin_patterns: List[Callable[[str], bool]] = field(default_factory=list)


def _check_parsed_origin(label: str, origin: ParsedOrigin, credentials: bool, production: bool, reader: _ConfigReader) -> bool:
    accepted = True
    if origin.wildcard and credentials:
        reader.errors.append(
            f"{label} is a subdomain wildcard combined with credentials; any compromised or user-controlled subdomain could make authenticated requests."
        )
        accepted = False
    if not production:
        return accepted
    if is_local_origin(origin):
        reader.errors.append(f"{label} is a loopback or private-network origin, which is not allowed in production.")
        return False
    if origin.scheme == "http":
        if credentials:
            reader.errors.append(
                f"{label} uses plain http:// with credentials enabled; a network attacker can act as this origin. Use https://."
            )
            return False
        reader.warnings.append(f"{label} uses plain http://; prefer https:// in production.")
    return accepted


def _check_pattern(label: str, pattern: "re.Pattern[str]", reader: _ConfigReader, rules: _OriginRules) -> None:
    structural = inspect_pattern_source(pattern.pattern, start_anchors=("\\A",), end_anchors=("\\Z",))
    if structural is not None:
        reader.errors.append(f"{label} {_PATTERN_MESSAGES[structural]}")
        return

    def matches(origin: str) -> bool:
        return pattern.search(origin) is not None

    if matches_unrelated_origin(matches):
        reader.errors.append(f"{label} {_PATTERN_MESSAGES['matches-unrelated']}")
        return
    rules.origin_patterns.append(matches)


def _is_text_pattern(value: Any) -> bool:
    return isinstance(value, re.Pattern) and isinstance(value.pattern, str)


def _read_origins(reader: _ConfigReader, credentials: bool, production: bool) -> _OriginRules:
    rules = _OriginRules()
    key = reader.key_of("allowedOrigins")
    value = reader.value_of("allowedOrigins")

    # Kimlik bilgisiyle "her origin" her ortamda hatadır; kimlik bilgisi yoksa yalnızca üretimde hatadır.
    def allow_every_origin(subject: str) -> None:
        if credentials:
            reader.errors.append(
                f"{subject} every origin while credentials are enabled; any website could make authenticated requests. List explicit origins."
            )
        elif production:
            reader.errors.append(f"{subject} every origin, which is not allowed in production. List explicit origins.")
        else:
            reader.warnings.append(f"{subject} every origin. This is tolerated outside production only.")
            rules.allow_any_origin = True

    if value is _ABSENT or value is False:
        entries: List[Any] = []
    elif value is True:
        allow_every_origin(f"{key}: true reflects")
        return rules
    elif isinstance(value, str) or _is_text_pattern(value):
        entries = [value]
    elif isinstance(value, (list, tuple)):
        entries = list(value)
    elif callable(value):
        reader.errors.append(f"{key} is a function; dynamic origin callbacks cannot be validated. Use a list of origins.")
        return rules
    else:
        reader.errors.append(f"{key} must be a string, a regular expression or a list of them.")
        return rules

    wildcard = False
    for index, entry in enumerate(entries):
        label = f"{key}[{index}]"
        if _is_text_pattern(entry):
            _check_pattern(label, entry, reader, rules)
        elif not isinstance(entry, str):
            reader.errors.append(f"{label} must be a string or a regular expression.")
        elif entry == "*":
            wildcard = True
        else:
            parsed = parse_origin(entry)
            if isinstance(parsed, str):
                reader.errors.append(f"{label} {_ORIGIN_MESSAGES[parsed]}")
            elif _check_parsed_origin(label, parsed, credentials, production, reader):
                if parsed.wildcard:
                    rules.wildcard_origins.append((parsed.scheme, parsed.host, parsed.port))
                else:
                    rules.exact_origins.add(serialize_origin(parsed))

    if wildcard:
        allow_every_origin('Wildcard origin "*" allows')
    if len(entries) == 0:
        reader.warnings.append("No allowed origins are configured; every cross-origin request will be refused.")
        if credentials:
            reader.warnings.append("Credentials are enabled but no origins are configured.")
    elif len(entries) > _MAX_ORIGINS_WITHOUT_WARNING:
        reader.warnings.append(
            f"Large number of allowed origins ({len(entries)}); review whether all of them are still needed."
        )
    return rules


def _check_methods(reader: _ConfigReader, methods: List[str], credentials: bool, production: bool) -> None:
    key = reader.key_of("allowedMethods")
    dangerous = [method for method in DANGEROUS_METHODS if method in methods]
    if dangerous:
        reader.errors.append(
            f"{key} allows dangerous HTTP methods: {', '.join(dangerous)}. They must never be enabled for CORS."
        )
    if "*" in methods:
        if credentials:
            reader.errors.append(
                f'{key} contains "*" while credentials are enabled; browsers do not treat it as a wildcard then. List the methods.'
            )
        else:
            reader.warnings.append(f'{key} contains "*", which allows every HTTP method.')
    destructive = [method for method in DESTRUCTIVE_METHODS if method in methods]
    if destructive and production:
        reader.warnings.append(
            f"{key} allows state-changing methods ({', '.join(destructive)}); make sure every such route is authorised."
        )


def _check_header_wildcard(reader: _ConfigReader, option: str, headers: List[str], credentials: bool) -> None:
    if "*" in headers and credentials:
        reader.errors.append(
            f'{reader.key_of(option)} contains "*" while credentials are enabled; browsers do not treat it as a wildcard then. List the headers.'
        )


def _check_exposed_headers(reader: _ConfigReader, headers: List[str], credentials: bool) -> None:
    key = reader.key_of("exposedHeaders")
    _check_header_wildcard(reader, "exposedHeaders", headers, credentials)
    if "*" in headers and not credentials:
        reader.warnings.append(f'{key} contains "*", which exposes every response header to scripts.')
    sensitive = [header for header in SENSITIVE_EXPOSED_HEADERS if header in headers]
    if sensitive:
        reader.warnings.append(f"{key} exposes sensitive response headers to scripts: {', '.join(sensitive)}.")


def _read_max_age(reader: _ConfigReader) -> Optional[int]:
    key = reader.key_of("maxAge")
    value = reader.value_of("maxAge")
    if value is _ABSENT:
        return None
    # `bool` bir `int` alt türüdür; `True` bir süre değildir. Çok büyük tam sayılar `float`'a
    # çevrilmeden değerlendirilir (aksi halde OverflowError).
    if isinstance(value, bool):
        is_integer = False
    elif isinstance(value, int):
        is_integer = True
    else:
        is_integer = isinstance(value, float) and math.isfinite(value) and value.is_integer()
    if not is_integer or value < 0:
        reader.errors.append(f"{key} must be a finite non-negative integer (seconds).")
        return None
    if value > MAX_SAFE_MAX_AGE:
        reader.warnings.append(
            f"{key} exceeds {MAX_SAFE_MAX_AGE} seconds (24 hours); stale preflight answers hide configuration changes."
        )
        return MAX_SAFE_MAX_AGE
    return int(value)


def compile_cors_config(config: Any = None, production: Optional[bool] = None) -> Tuple[dict, Optional[CorsPolicy]]:
    """
    Validates a CORS configuration and, when it has no errors, compiles it into a policy.
    Never raises for malformed input. Returns `(validation, policy)`; `policy` is `None`
    whenever the configuration has errors.
    """
    if config is None:
        return {"valid": False, "errors": ["CORS configuration is missing."], "warnings": []}, None
    if not isinstance(config, Mapping):
        return {"valid": False, "errors": ["CORS configuration must be an object."], "warnings": []}, None
    if not isinstance(production, bool):
        production = is_production_environment()

    reader = _ConfigReader(config)
    allow_credentials = _read_credentials(reader)
    origins = _read_origins(reader, allow_credentials, production)

    allowed_methods = _read_token_list(reader, "allowedMethods", "method")
    _check_methods(reader, allowed_methods, allow_credentials, production)
    allowed_headers = _read_token_list(reader, "allowedHeaders", "header")
    _check_header_wildcard(reader, "allowedHeaders", allowed_headers, allow_credentials)
    exposed_headers = _read_token_list(reader, "exposedHeaders", "header")
    _check_exposed_headers(reader, exposed_headers, allow_credentials)
    max_age = _read_max_age(reader)

    validation = {"valid": len(reader.errors) == 0, "errors": reader.errors, "warnings": reader.warnings}
    if not validation["valid"]:
        return validation, None
    policy = CorsPolicy(
        allow_any_origin=origins.allow_any_origin,
        exact_origins=frozenset(origins.exact_origins),
        wildcard_origins=tuple(origins.wildcard_origins),
        origin_patterns=tuple(origins.origin_patterns),
        allow_credentials=allow_credentials,
        allowed_methods=tuple(allowed_methods),
        allowed_headers=tuple(allowed_headers),
        exposed_headers=tuple(exposed_headers),
        max_age=max_age,
    )
    return validation, policy


def validate_cors_config(config: Optional[Mapping[str, Any]] = None, production: Optional[bool] = None) -> dict:
    """
    Validates a CORS configuration for security issues.

    Args:
        config: Mapping with CORS configuration options. Accepted spellings:
            - allowedOrigins / allowed_origins / allow_origins / origin / origins:
              a string, a compiled regular expression, a list of them, or `True` (reflect any origin)
            - allowCredentials / allow_credentials / credentials: boolean
            - allowedMethods / allowed_methods / allow_methods / methods: string or list of strings
            - allowedHeaders / allowed_headers / allow_headers: string or list of strings
            - exposedHeaders / exposed_headers / expose_headers: string or list of strings
            - maxAge / max_age: non-negative integer (seconds)
        production: overrides environment detection (`is_production_environment()`).

    Returns:
        Dictionary with keys 'valid' (bool), 'errors' (list), 'warnings' (list)
    """
    return compile_cors_config(config, production)[0]
