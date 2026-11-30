"""
VibeShield JWT Secret Key Validator (Python)

Judges whether an HMAC signing secret is usable: long enough for HS256 and not
guessable. It accepts essentially every cryptographically random secret of adequate
length (base64, base64url, hex, UUIDs, raw bytes) and rejects defaults, placeholders,
keyboard walks, sequences and low-diversity values.

It is a heuristic: it cannot prove that a secret is random. A long passphrase made of
words this module does not know passes. Generate secrets with a CSPRNG.

The secret, or any part of it, is never placed in a message. This module performs
validation only; it does NOT encode or decode JWT tokens.

Zero external dependencies. All checks are linear in the input length.
"""

from types import MappingProxyType
from typing import Any, List, Optional, Sequence, Tuple

from .common_passwords import COMMON_PASSWORDS
from .secret_heuristics import (
    ascii_lower,
    build_word_lookup,
    estimate_strength_bits,
    find_sequence_runs,
    from_code_points,
    repeats_short_unit,
    symbol_statistics,
    to_code_points,
    word_coverage,
)

# HS256 needs a key of at least 256 bits (RFC 7518, section 3.2).
JWT_MIN_SECRET_BYTES = 32
# Longer inputs are rejected unread so every check stays cheap.
JWT_MAX_SECRET_LENGTH = 4096

_MIN_DISTINCT_SYMBOLS = 10
_MIN_RUN_LENGTH = 8
_MIN_RESIDUE_AFTER_DEFAULT_WORDS = 16
_MIN_ERROR_FREE_BITS = 128
_RECOMMENDED_BITS = 256

JWT_SECRET_MESSAGES = MappingProxyType({
    "undefined": "JWT secret is undefined. Provide a secret via environment variable.",
    "unsupported_type": "JWT secret must be a string or a byte array.",
    "empty": "JWT secret is empty or contains only whitespace.",
    "too_long": "JWT secret exceeds the maximum supported length of 4096 characters.",
    "too_short": "JWT secret is too short. HS256 requires at least 32 bytes (256 bits) of key material.",
    "default_value": (
        "JWT secret is built from a well-known default or placeholder value. "
        "Use a cryptographically random secret."
    ),
    "common_words": "JWT secret is mostly made of common words or passwords.",
    "low_diversity": "JWT secret has too little character diversity.",
    "repeated_unit": "JWT secret repeats a short unit.",
    "sequence": "JWT secret contains a keyboard walk or a long sequential run.",
    "low_strength": "JWT secret has an estimated strength below 128 bits.",
    "below_recommended": (
        "JWT secret has an estimated strength below 256 bits. "
        "Prefer 32 or more random bytes, e.g. openssl rand -base64 48."
    ),
})


def _by_length_descending(words: Sequence[str]) -> Tuple[str, ...]:
    # Uzun kelimeler önce silinir; aksi halde "secret", "supersecret"i parçalar.
    return tuple(sorted(words, key=lambda word: (-len(word), word)))


# Defaults and placeholders that tutorials, libraries and AI code generators hardcode.
# Compared after normalisation (ASCII lower case, separators removed), by containment.
DEFAULT_SECRET_WORDS: Tuple[str, ...] = _by_length_descending([
    "secret", "password", "passwd", "passphrase", "qwerty", "admin", "root",
    "jwtsecret", "jwtkey", "tokensecret", "authsecret", "mysecret", "mysecretkey", "secretkey", "supersecret",
    "topsecret", "notasecret", "changeme", "changeit", "changethis", "test", "testing", "default", "example",
    "placeholder", "yoursecrethere", "yoursecretkey", "your256bitsecret", "replaceme", "replacethis", "todo",
    "fixme", "apikey", "keyboardcat", "letmein", "welcome", "sample", "demo", "dummy", "insecure", "temp",
    "foobar", "hunter2", "iloveyou", "lorem", "ipsum", "donotuse", "shhh", "whatever", "donttell",
])

# Glue words that add nothing once a default word is present. Only removed in that case.
FILLER_WORDS: Tuple[str, ...] = _by_length_descending([
    "jwt", "json", "web", "token", "tokens", "key", "keys", "my", "your", "our", "the", "this", "that", "is",
    "it", "for", "and", "of", "to", "in", "on", "very", "long", "strong", "secure", "security", "random",
    "string", "should", "must", "be", "at", "least", "bits", "bit", "bytes", "byte", "chars", "characters",
    "char", "app", "application", "api", "prod", "production", "dev", "development", "staging", "local", "env",
    "hs256", "hs384", "hs512", "hmac", "sha256", "signing", "sign", "signature", "auth", "authentication",
    "please", "here", "value", "private", "public", "super", "ultra", "mega", "top", "new", "old", "use",
    "used", "not", "do", "dont", "change", "me", "replace", "with", "real", "one", "generate", "generated",
    "ever", "never", "guess", "nobody", "will", "can", "you", "project", "company", "server", "backend", "node",
    "express", "django", "flask", "fastapi", "nextjs", "service", "user", "users", "session", "access",
    "refresh", "encryption", "encrypt", "hash", "salt", "pepper", "code", "pass", "phrase", "word", "safe",
    "unique", "enough", "hard", "impossible", "complex", "before", "deploy", "deployment", "later", "now",
])

_COMMON_WORD_LOOKUP = build_word_lookup(COMMON_PASSWORDS)

_ASCII_WHITESPACE = frozenset({0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20})
_WORD_REMOVED = " "


def _remove_words(text: str, words: Sequence[str]) -> str:
    for word in words:
        if word in text:
            text = text.replace(word, _WORD_REMOVED)
    return text


def _is_built_from_default_value(lower_code_points: Sequence[int]) -> bool:
    """True when what is left after removing default words, glue words, digits and separators is too short."""
    # Ayırıcılar (ASCII noktalama, boşluk, kontrol) atılır; harf, rakam ve ASCII dışı kalır.
    compact = from_code_points(
        [cp for cp in lower_code_points if cp > 0x7F or 0x61 <= cp <= 0x7A or 0x30 <= cp <= 0x39]
    )
    without_defaults = _remove_words(compact, DEFAULT_SECRET_WORDS)
    if without_defaults == compact:
        return False
    without_fillers = _remove_words(without_defaults, FILLER_WORDS)
    residue = sum(1 for ch in without_fillers if ch != _WORD_REMOVED and not ("0" <= ch <= "9"))
    return residue < _MIN_RESIDUE_AFTER_DEFAULT_WORDS


def _failure(message: str) -> dict:
    return {"valid": False, "errors": [message], "warnings": [], "estimated_bits": 0}


def _read_secret(secret: Any) -> Optional[Tuple[List[int], int, bool]]:
    """Returns (symbols, byte length, is binary), or None for an over-long secret."""
    if isinstance(secret, str):
        if len(secret) > JWT_MAX_SECRET_LENGTH:
            return None
        # surrogatepass: eşleşmemiş vekil kod noktası hata fırlatmasın (JS de 3 bayt sayar).
        return to_code_points(secret), len(secret.encode("utf-8", "surrogatepass")), False
    if len(secret) > JWT_MAX_SECRET_LENGTH:
        return None
    code_points = list(bytes(secret))
    return code_points, len(code_points), any(byte < 0x20 or byte > 0x7E for byte in code_points)


def validate_jwt_secret(secret: Any) -> dict:
    """
    Validates a JWT HMAC secret.

    Rules (identical in the TypeScript implementation, pinned by ``test-vectors/jwt-secret.json``):
    - ``str`` or bytes (``bytes`` / ``bytearray`` / ``memoryview``); any other type is a validation error,
      never an exception
    - at most 4096 characters; at least 32 bytes (UTF-8) of key material
    - not built from a known default or placeholder value, not mostly made of common passwords
    - at least 10 distinct symbols, no symbol making up more than half, no repeated unit
    - no keyboard walk or ascending/descending run of 8 or more
    - estimated strength of at least 128 bits (a warning below 256)

    Returns:
        dict with keys ``valid`` (bool), ``errors`` (list[str]), ``warnings`` (list[str]) and
        ``estimated_bits`` (int: length x log2(character pool), an upper bound that does not
        measure guessability). Messages never contain the secret.
    """
    if secret is None:
        return _failure(JWT_SECRET_MESSAGES["undefined"])
    if not isinstance(secret, (str, bytes, bytearray, memoryview)):
        return _failure(JWT_SECRET_MESSAGES["unsupported_type"])

    read = _read_secret(secret)
    if read is None:
        return _failure(JWT_SECRET_MESSAGES["too_long"])
    code_points, byte_length, binary = read

    if all(cp in _ASCII_WHITESPACE for cp in code_points):
        return _failure(JWT_SECRET_MESSAGES["empty"])

    errors: List[str] = []
    warnings: List[str] = []
    estimated_bits = byte_length * 8 if binary else estimate_strength_bits(code_points)
    lower = ascii_lower(code_points)

    if byte_length < JWT_MIN_SECRET_BYTES:
        errors.append(JWT_SECRET_MESSAGES["too_short"])
    if _is_built_from_default_value(lower):
        errors.append(JWT_SECRET_MESSAGES["default_value"])
    # Sık kullanılan parolaların art arda dizilmesi ("dragonmonkeyfootball...") uzun ama tahmin edilebilirdir.
    if word_coverage(from_code_points(lower), _COMMON_WORD_LOOKUP) * 2 >= len(lower):
        errors.append(JWT_SECRET_MESSAGES["common_words"])

    distinct, max_count = symbol_statistics(code_points)
    if distinct < _MIN_DISTINCT_SYMBOLS or max_count * 2 > len(code_points):
        errors.append(JWT_SECRET_MESSAGES["low_diversity"])
    if repeats_short_unit(code_points):
        errors.append(JWT_SECRET_MESSAGES["repeated_unit"])

    runs = find_sequence_runs(
        lower, {"alphabet": _MIN_RUN_LENGTH, "digits": _MIN_RUN_LENGTH, "keyboard": _MIN_RUN_LENGTH}
    )
    if runs:
        errors.append(JWT_SECRET_MESSAGES["sequence"])

    if estimated_bits < _MIN_ERROR_FREE_BITS:
        errors.append(JWT_SECRET_MESSAGES["low_strength"])
    elif estimated_bits < _RECOMMENDED_BITS:
        warnings.append(JWT_SECRET_MESSAGES["below_recommended"])

    return {"valid": not errors, "errors": errors, "warnings": warnings, "estimated_bits": estimated_bits}
