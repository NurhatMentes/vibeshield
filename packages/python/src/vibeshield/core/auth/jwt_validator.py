"""
VibeShield JWT Secret Key Validator (Python)

Judges whether an HMAC signing secret is usable: long enough for HS256 and not
guessable. It accepts essentially every cryptographically random secret of adequate
length (base64, base64url, base32, base58, hex, UUIDs, raw bytes, also behind a prefix
such as ``sk_test_``) and rejects published example values, defaults, placeholders,
sentences, keyboard walks, sequences and other regular patterns.

It is a heuristic: it cannot prove that a secret is random. A long passphrase made of
words this module does not know passes. Generate secrets with a CSPRNG.

The secret, or any part of it, is never placed in a message. This module performs
validation only; it does NOT encode or decode JWT tokens.

Every check is linear in the input length, which is capped at 4096 characters.
"""

import base64
import hashlib
import math
from types import MappingProxyType
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .common_passwords import COMMON_PASSWORD_WORDS
from .known_secret_digests import KNOWN_SECRET_DIGESTS, MATH_CONSTANT_DIGITS
from .published_phrase_lookup import PUBLISHED_PHRASE_LOOKUP, compact_skeleton_of
from .secret_heuristics import (
    build_word_lookup,
    collapse_uniform_repeats,
    cover_with_words,
    deinterleave,
    estimate_strength_bits,
    find_constant_step_runs,
    find_same_symbol_runs,
    find_sequence_runs,
    keyboard_walk_statistics,
    repeats_short_unit,
    symbol_statistics,
    to_code_points,
    unshift_keys,
)
from .text_folding import is_skeleton_alphanumeric, lower_code_point, skeleton_of
from .word_dictionary import DICTIONARY_WORDS

# HS256 needs a key of at least 256 bits (RFC 7518, section 3.2).
JWT_MIN_SECRET_BYTES = 32
# Longer inputs are rejected unread so every check stays cheap.
JWT_MAX_SECRET_LENGTH = 4096

_MIN_ERROR_FREE_BITS = 128
_RECOMMENDED_BITS = 256
# length x log2(distinct symbols) below this is too little variety for any encoding.
_MIN_VARIETY_BITS = 90
_MIN_PLAIN_WORD_LENGTH = 4
_MIN_LEET_WORD_LENGTH = 5
_MIN_STRUCTURE_LENGTH = 8
_MIN_DECODED_TEXT_LENGTH = 6
_MIN_WALK_SHARE_LENGTH = 16
_MIN_ADJACENT_SHARE_LENGTH = 24
_FREE_CASE_WORD_LENGTH = 8
_MIN_WORDS_FOR_SHORT_TOKENS = 2
_MIN_CONSTANT_DIGITS = 16
_MAX_UUID_CANDIDATES = 8
_UUID_LENGTH = 36

JWT_SECRET_MESSAGES = MappingProxyType({
    "undefined": "JWT secret is undefined. Provide a secret via environment variable.",
    "unsupported_type": "JWT secret must be a string or a byte array.",
    "key_object": "JWT secret is a key object. Validate the raw secret before creating the key from it.",
    "empty": "JWT secret is empty or contains only whitespace.",
    "too_long": "JWT secret exceeds the maximum supported length of 4096 characters.",
    "too_short": "JWT secret is too short. HS256 requires at least 32 bytes (256 bits) of key material.",
    "public_value": "JWT secret is a published example value, a published phrase or a digest of a common password.",
    "encoded_guessable": "JWT secret is an encoding of a guessable value.",
    "default_value": (
        "JWT secret is built from a well-known default or placeholder value. "
        "Use a cryptographically random secret."
    ),
    "common_words": "JWT secret is mostly made of dictionary words or common passwords.",
    "low_diversity": "JWT secret has too little character diversity.",
    "repeated_unit": "JWT secret repeats a short unit.",
    "sequence": "JWT secret contains a keyboard walk, a sequence or another regular pattern.",
    "low_strength": "JWT secret has an estimated strength below 128 bits.",
    "below_recommended": (
        "JWT secret has an estimated strength below 256 bits. "
        "Prefer 32 or more random bytes, e.g. openssl rand -base64 48."
    ),
})

# Defaults and placeholders that tutorials, libraries and AI code generators hardcode.
# A secret in which one of them occurs is reported as built from a default value when what
# remains outside the recognised words is worth less than 128 bits.
DEFAULT_SECRET_WORDS: Tuple[str, ...] = (
    "secret", "password", "passwd", "passphrase", "qwerty", "admin", "root",
    "jwtsecret", "jwtkey", "tokensecret", "authsecret", "mysecret", "mysecretkey", "secretkey", "supersecret",
    "topsecret", "notasecret", "changeme", "changeit", "changethis", "test", "testing", "default", "example",
    "placeholder", "yoursecrethere", "yoursecretkey", "your256bitsecret", "replaceme", "replacethis", "todo",
    "fixme", "apikey", "keyboardcat", "letmein", "welcome", "sample", "demo", "dummy", "insecure", "temp",
    "foobar", "hunter2", "iloveyou", "lorem", "ipsum", "donotuse", "shhh", "whatever", "donttell", "openssl",
    "localhost", "gizli", "anahtar", "sifre", "parola", "degistir",
)

# Glue words of hand-written secrets. They count as recognised words, like the dictionary.
FILLER_WORDS: Tuple[str, ...] = (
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
)

# ── Word lists ──────────────────────────────────────────────────────────

_HEX_DIGITS = frozenset("0123456789abcdef")
_DEFAULT_WORD_SET = frozenset(DEFAULT_SECRET_WORDS)

# Words made only of hexadecimal digits ("dead", "123456", "abc") are left out: they occur in
# random hex secrets by chance and would count against them.
_RECOGNISED_WORDS = [
    word
    for word in dict.fromkeys([*DEFAULT_SECRET_WORDS, *FILLER_WORDS, *COMMON_PASSWORD_WORDS, *DICTIONARY_WORDS])
    if not set(word) <= _HEX_DIGITS
]

_PLAIN_LOOKUP = build_word_lookup(word for word in _RECOGNISED_WORDS if len(word) >= _MIN_PLAIN_WORD_LENGTH)
_LEET_LOOKUP = build_word_lookup(word for word in _RECOGNISED_WORDS if len(word) >= _MIN_LEET_WORD_LENGTH)
# Short words only count as a whole separator-delimited token.
_TOKEN_WORDS = frozenset(word for word in _RECOGNISED_WORDS if len(word) < _MIN_PLAIN_WORD_LENGTH)


def _has_non_hex_letter(text: str) -> bool:
    """A leetspeak match must contain a letter that cannot occur in a hex string."""
    return any("g" <= ch <= "z" for ch in text)


def _is_ascii_upper(cp: int) -> bool:
    return 0x41 <= cp <= 0x5A


def _is_ascii_lower(cp: int) -> bool:
    return 0x61 <= cp <= 0x7A


def _is_ascii_digit(cp: int) -> bool:
    return 0x30 <= cp <= 0x39


def _is_ascii_alphanumeric(cp: int) -> bool:
    return 0x30 <= cp <= 0x39 or 0x61 <= cp <= 0x7A or 0x41 <= cp <= 0x5A


def _has_simple_case(code_points: Sequence[int], start: int, end: int) -> bool:
    """all lower, ALL UPPER or Capitalised: how a person writes a word; random text rarely does."""
    upper = 0
    lower = 0
    first_letter_upper = False
    for i in range(start, end):
        is_upper = _is_ascii_upper(code_points[i])
        if not is_upper and not _is_ascii_lower(code_points[i]):
            continue
        if upper + lower == 0:
            first_letter_upper = is_upper
        if is_upper:
            upper += 1
        else:
            lower += 1
    return upper == 0 or lower == 0 or (upper == 1 and first_letter_upper)


def _find_word_weakness(code_points: Sequence[int]) -> Tuple[bool, bool]:
    """
    Returns (guessable, uses_default_word): a word was recognised and what is left is worth less
    than 128 bits; one of the recognised words is a default/placeholder.
    """
    chars = skeleton_of(code_points)
    n = len(chars)
    # Katlama uzunluğu değiştirmediyse (olağan durum) özgün yazım konum konum bilinir.
    same_length = n == len(code_points)

    def allowed(start: int, end: int, original: str, leet: bool) -> bool:
        return (not leet or _has_non_hex_letter(original)) and (
            end - start >= _FREE_CASE_WORD_LENGTH or not same_length or _has_simple_case(code_points, start, end)
        )

    covered, words = cover_with_words(chars, _PLAIN_LOOKUP, _LEET_LOOKUP, allowed)
    if not words:
        return False, False

    # Kısa kelimeler ("to", "be", "the") yalnızca ayırıcılarla çevrili tam bir parça olduklarında sayılır.
    # Büyük harfle başlayan parçalar ("IsAGoodBoy") da ayrı parça sayılır; bunun için özgün yazım gerekir.
    # Rastgele metinde de kısa parçalar çıkar; bu yüzden yalnızca en az iki kelime tanındıysa bakılır.
    short_tokens = len(words) >= _MIN_WORDS_FOR_SHORT_TOKENS

    def starts_camel_word(i: int) -> bool:
        return (
            same_length
            and i > 0
            and _is_ascii_upper(code_points[i])
            and (not _is_ascii_upper(code_points[i - 1]) or (i + 1 < n and _is_ascii_lower(code_points[i + 1])))
        )

    token_start = -1
    for i in range(n + 1):
        alphanumeric = i < n and is_skeleton_alphanumeric(chars[i])
        if token_start >= 0 and (not alphanumeric or starts_camel_word(i)):
            if short_tokens and i - token_start < _MIN_PLAIN_WORD_LENGTH and "".join(chars[token_start:i]) in _TOKEN_WORDS:
                for j in range(token_start, i):
                    covered[j] = True
            token_start = -1
        if alphanumeric and token_start < 0:
            token_start = i

    # Kalan kısım özgün yazımıyla ölçülür (büyük/küçük harf ayrımı korunur).
    def symbol_at(index: int) -> int:
        return code_points[index] if same_length else ord(chars[index])

    # Tanınan bir kelimeye (veya metnin ucuna) değen ayırıcılar da tanınmış sayılır.
    residue: List[int] = []
    i = 0
    while i < n:
        if is_skeleton_alphanumeric(chars[i]):
            if not covered[i]:
                residue.append(symbol_at(i))
            i += 1
            continue
        end = i
        while end < n and not is_skeleton_alphanumeric(chars[end]):
            end += 1
        touches_word = i == 0 or end == n or covered[i - 1] or covered[end]
        if not touches_word:
            residue.extend(symbol_at(j) for j in range(i, end))
        i = end
    return (
        estimate_strength_bits(residue) < _MIN_ERROR_FREE_BITS,
        any(word in _DEFAULT_WORD_SET for word in words),
    )


# ── Regular structure ───────────────────────────────────────────────────

def _analyse_structure(view: Sequence[int], is_text: bool) -> Tuple[bool, bool]:
    """
    Looks for regularity in one view of the secret (its text, its text without separators, or
    the bytes it encodes) and returns (repeated, patterned). The run lengths that count scale with
    the number of distinct symbols, so a long all-digit or all-hex random string is not penalised
    for its small alphabet.
    """
    n = len(view)
    if n < _MIN_STRUCTURE_LENGTH:
        return False, False
    distinct, _ = symbol_statistics(view)
    long_run = 8 if distinct >= 33 else 10 if distinct >= 11 else 12
    cover_run = 4 if distinct > 16 else 5
    minimum = {"alphabet": cover_run, "digits": cover_run, "keyboard": cover_run}

    def runs_of(symbols: Sequence[int]):
        runs = find_sequence_runs(symbols, minimum) if is_text else []
        return runs + find_constant_step_runs(symbols, cover_run) + find_same_symbol_runs(symbols, cover_run)

    covered = [False] * n
    longest = 0
    for start, length in runs_of(view):
        longest = max(longest, length)
        for i in range(start, start + length):
            covered[i] = True
    # "a1b2c3d4": çift ve tek konumlar ayrı ayrı birer dizidir.
    for offset, half in enumerate(deinterleave(view)):
        for start, length in runs_of(half):
            longest = max(longest, length)
            for i in range(length):
                covered[(start + i) * 2 + offset] = True
    covered_count = sum(covered)

    patterned = longest >= long_run or covered_count * 2 >= n
    if not patterned and is_text:
        adjacent, longest_walk, same_row = keyboard_walk_statistics(view)
        # Uzun bir tuş yürüyüşü, geçişlerin üçte ikisinin komşu tuşlara gitmesi ya da tek bir harf sırasına sıkışma (klavye ezmesi).
        patterned = (
            longest_walk >= (16 if distinct <= 10 else 12)
            or (n >= _MIN_ADJACENT_SHARE_LENGTH and adjacent * 3 >= (n - 1) * 2)
            or (n >= _MIN_WALK_SHARE_LENGTH and same_row * 10 >= n * 9)
        )
    repeated = repeats_short_unit(view)
    if not patterned and not repeated:
        # "aabbccdd": her simge k kez yazılmış; tek katı incelenir.
        collapsed = collapse_uniform_repeats(view)
        if collapsed:
            repeated, patterned = _analyse_structure(collapsed, is_text)
    return repeated, patterned


# ── Encoded content ─────────────────────────────────────────────────────

def _hex_value(cp: int) -> int:
    if 0x30 <= cp <= 0x39:
        return cp - 0x30
    if 0x61 <= cp <= 0x66:
        return cp - 0x57
    if 0x41 <= cp <= 0x46:
        return cp - 0x37
    return -1


def _decode_hex(code_points: Sequence[int]) -> Optional[List[int]]:
    """Bytes of a text that is entirely hexadecimal (even length), else None."""
    if len(code_points) < 16 or len(code_points) % 2 != 0:
        return None
    out: List[int] = []
    for i in range(0, len(code_points), 2):
        high = _hex_value(code_points[i])
        low = _hex_value(code_points[i + 1])
        if high < 0 or low < 0:
            return None
        out.append(high * 16 + low)
    return out


def _base64_value(cp: int) -> int:
    if 0x41 <= cp <= 0x5A:
        return cp - 0x41
    if 0x61 <= cp <= 0x7A:
        return cp - 0x61 + 26
    if 0x30 <= cp <= 0x39:
        return cp - 0x30 + 52
    if cp == 0x2B or cp == 0x2D:
        return 62
    if cp == 0x2F or cp == 0x5F:
        return 63
    return -1


def _decode_base64(code_points: Sequence[int]) -> Optional[List[int]]:
    """Bytes of a text that is entirely base64 or base64url (padding optional), else None."""
    end = len(code_points)
    while end > 0 and code_points[end - 1] == 0x3D and len(code_points) - end < 2:
        end -= 1
    if end < 16 or end % 4 == 1:
        return None
    out: List[int] = []
    buffer = 0
    bits = 0
    for i in range(end):
        value = _base64_value(code_points[i])
        if value < 0:
            return None
        buffer = ((buffer << 6) | value) & 0xFFFF
        bits += 6
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
    return out


def _is_printable_text(data: Sequence[int]) -> bool:
    return len(data) >= _MIN_DECODED_TEXT_LENGTH and all(0x20 <= byte <= 0x7E for byte in data)


# ── Published values and digests ────────────────────────────────────────

_DIGEST_ALGORITHMS = ("md5", "sha1", "sha256", "sha512")
_DIGEST_HEX_LENGTHS = frozenset({32, 40, 64, 128})
_DIGEST_BASE64_LENGTHS = frozenset({22, 24, 27, 28, 43, 44, 86, 88})
_SINGLE_CHARACTERS = tuple("abcdefghijklmnopqrstuvwxyz0123456789")
# Fragments that only occur in well-known public material (JWT header, SSH and PEM framing).
_PUBLIC_FRAGMENTS = ("eyjhbgcioi", "aaaab3nzac1yc2e", "-----begin")

_common_digests: Optional[Set[str]] = None


def _digests_of_common_values() -> Set[str]:
    """
    Digests (hex, and base64 without padding) of the empty string, of single characters and of every
    recognised word. Computed on first use and only for secrets that have the shape of a digest.
    """
    global _common_digests
    if _common_digests is not None:
        return _common_digests
    digests: Set[str] = set()
    inputs = dict.fromkeys(["", *_SINGLE_CHARACTERS, *COMMON_PASSWORD_WORDS, *DEFAULT_SECRET_WORDS, *DICTIONARY_WORDS])
    for algorithm in _DIGEST_ALGORITHMS:
        try:
            for value in inputs:
                digest = hashlib.new(algorithm, value.encode("utf-8")).digest()
                digests.add(digest.hex())
                digests.add(base64.b64encode(digest).decode("ascii").rstrip("="))
        except ValueError:
            # Bu çalışma zamanında algoritma yok (ör. FIPS kipinde md5); diğerleri yine denetlenir.
            continue
    _common_digests = digests
    return digests


def _ascii_lower_text(code_points: Sequence[int]) -> str:
    return "".join(chr(cp + 0x20 if 0x41 <= cp <= 0x5A else cp) for cp in code_points)


def _is_known_digest(lowered: str) -> bool:
    return hashlib.sha256(lowered.encode("utf-8", "surrogatepass")).hexdigest() in KNOWN_SECRET_DIGESTS


def _is_uuid_at(code_points: Sequence[int], start: int) -> bool:
    for i in range(_UUID_LENGTH):
        cp = code_points[start + i]
        if i in (8, 13, 18, 23):
            if cp != 0x2D:
                return False
        elif _hex_value(cp) < 0:
            return False
    return True


def _contains_published_uuid(code_points: Sequence[int], lowered: str) -> bool:
    """A published example UUID is still published when something is written around it."""
    candidates = 0
    for i in range(len(code_points) - _UUID_LENGTH + 1):
        if candidates >= _MAX_UUID_CANDIDATES:
            break
        if code_points[i + 8] != 0x2D or not _is_uuid_at(code_points, i):
            continue
        candidates += 1
        if _is_known_digest(lowered[i:i + _UUID_LENGTH]):
            return True
    return False


def _is_math_constant(code_points: Sequence[int]) -> bool:
    """Digits of pi, e and other constants, with or without punctuation between them."""
    digits: List[str] = []
    for cp in code_points:
        if _is_ascii_digit(cp):
            digits.append(chr(cp))
        elif cp > 0x7F or _is_ascii_alphanumeric(cp):
            return False
    text = "".join(digits)
    return len(text) >= _MIN_CONSTANT_DIGITS and any(text in constant for constant in MATH_CONSTANT_DIGITS)


def _is_published_phrase(code_points: Sequence[int]) -> bool:
    """
    A published passphrase or sentence (matched on the folded text without separators, also in
    leetspeak) with less than 128 bits of other material around it.
    """
    chars = compact_skeleton_of(code_points)
    covered, words = cover_with_words(chars, PUBLISHED_PHRASE_LOOKUP, PUBLISHED_PHRASE_LOOKUP)
    if not words:
        return False
    residue = [ord(ch) for index, ch in enumerate(chars) if not covered[index]]
    return estimate_strength_bits(residue) < _MIN_ERROR_FREE_BITS


def _is_published_value(code_points: Sequence[int]) -> bool:
    lowered = _ascii_lower_text(code_points)
    if _is_known_digest(lowered):
        return True
    if _is_published_phrase(code_points):
        return True
    if any(fragment in lowered for fragment in _PUBLIC_FRAGMENTS):
        return True
    if all(cp <= 0xFFFF for cp in code_points) and _contains_published_uuid(code_points, lowered):
        return True
    if _is_math_constant(code_points):
        return True
    n = len(code_points)
    if n in _DIGEST_HEX_LENGTHS and _decode_hex(code_points) and lowered in _digests_of_common_values():
        return True
    if n in _DIGEST_BASE64_LENGTHS and all(cp == 0x3D or _base64_value(cp) >= 0 for cp in code_points):
        text = "".join("+" if cp == 0x2D else "/" if cp == 0x5F else chr(cp) for cp in code_points if cp != 0x3D)
        return text in _digests_of_common_values()
    return False


# ── Reading the input ───────────────────────────────────────────────────

_ASCII_WHITESPACE = frozenset({0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20})


def _failure(message: str) -> dict:
    return {"valid": False, "errors": [message], "warnings": [], "estimated_bits": 0}


def _read_secret(secret: Any) -> Any:
    """Returns (symbols, byte length, is binary), or a failure result."""
    if isinstance(secret, str):
        if len(secret) > JWT_MAX_SECRET_LENGTH:
            return _failure(JWT_SECRET_MESSAGES["too_long"])
        # surrogatepass: eşleşmemiş vekil kod noktası hata fırlatmasın (JS de 3 bayt sayar).
        return to_code_points(secret), len(secret.encode("utf-8", "surrogatepass")), False
    if isinstance(secret, (bytes, bytearray, memoryview)):
        try:
            # memoryview: uzunluk öğe sayısı değil bayt sayısıdır; serbest bırakılmış görünüm ValueError verir.
            size = secret.nbytes if isinstance(secret, memoryview) else len(secret)
            if size > JWT_MAX_SECRET_LENGTH:
                return _failure(JWT_SECRET_MESSAGES["too_long"])
            code_points = list(bytes(secret))
        except (ValueError, TypeError, BufferError):
            return _failure(JWT_SECRET_MESSAGES["unsupported_type"])
        return code_points, len(code_points), any(byte < 0x20 or byte > 0x7E for byte in code_points)
    return _failure(JWT_SECRET_MESSAGES["unsupported_type"])


# ── Analysis ────────────────────────────────────────────────────────────

_FINDING_NAMES = (
    "published", "encoded_guessable", "default_value", "common_words", "low_diversity", "repeated", "patterned",
)


def _analyse(code_points: Sequence[int], binary: bool, may_decode: bool) -> Dict[str, bool]:
    findings = dict.fromkeys(_FINDING_NAMES, False)
    n = len(code_points)

    if not binary:
        findings["published"] = _is_published_value(code_points)
        guessable, uses_default_word = _find_word_weakness(code_points)
        if guessable:
            findings["default_value" if uses_default_word else "common_words"] = True

    distinct, max_count = symbol_statistics(code_points)
    findings["low_diversity"] = n * math.log2(max(distinct, 1)) < _MIN_VARIETY_BITS or max_count * 2 > n

    views: List[Tuple[Sequence[int], bool]] = []
    if binary:
        views.append((code_points, False))
    else:
        lower = [lower_code_point(cp) for cp in code_points]
        views.append((lower, True))
        compact = [cp for cp in lower if cp > 0x7F or _is_ascii_alphanumeric(cp)]
        if len(compact) != len(lower):
            views.append((compact, True))
        # "!QAZ2wsx": üst karakterli tuşlar, bastıkları tuş olarak okunur.
        unshifted = unshift_keys(lower)
        if unshifted != lower:
            views.append((unshifted, True))
            unshifted_compact = [cp for cp in unshifted if cp > 0x7F or _is_ascii_alphanumeric(cp)]
            if len(unshifted_compact) != len(unshifted):
                views.append((unshifted_compact, True))
        if may_decode:
            # Hex/base64 ile yazılmış içerik: bayt dizileri ve okunabilir metin ayrıca incelenir.
            alphanumeric = [cp for cp in code_points if cp not in (0x2D, 0x3A, 0x20)]
            for data in (_decode_hex(alphanumeric), _decode_base64(code_points)):
                if not data:
                    continue
                if _is_printable_text(data):
                    if any(_analyse(data, False, False).values()):
                        findings["encoded_guessable"] = True
                else:
                    views.append((data, False))
    for view, is_text in views:
        repeated, patterned = _analyse_structure(view, is_text)
        if repeated:
            findings["repeated"] = True
        if patterned:
            findings["patterned"] = True
    return findings


def _estimate_text_strength_bits(code_points: Sequence[int]) -> int:
    """
    Strength estimate of a text secret. Digits with punctuation between them (dates, phone numbers,
    ``3.14159...``) are worth their digits only: the punctuation is not a second character class.
    """
    estimate = estimate_strength_bits(code_points)
    kept = [cp for cp in code_points if cp > 0x7F or _is_ascii_alphanumeric(cp)]
    if not kept or len(kept) == len(code_points) or not all(_is_ascii_digit(cp) for cp in kept):
        return estimate
    return min(estimate, estimate_strength_bits(kept))


_ERROR_ORDER = (
    ("published", "public_value"),
    ("encoded_guessable", "encoded_guessable"),
    ("default_value", "default_value"),
    ("common_words", "common_words"),
    ("low_diversity", "low_diversity"),
    ("repeated", "repeated_unit"),
    ("patterned", "sequence"),
)


def validate_jwt_secret(secret: Any) -> dict:
    """
    Validates a JWT HMAC secret.

    Rules (identical in the TypeScript implementation, pinned by ``test-vectors/jwt-secret.json``):
    - ``str`` or bytes (``bytes`` / ``bytearray`` / ``memoryview``); any other type is a validation error,
      never an exception
    - at most 4096 characters; at least 32 bytes (UTF-8) of key material
    - not a published example value, not a published passphrase or sentence, not a digest of a common password
    - recognised words (defaults, placeholders, common passwords, everyday words, also in leetspeak)
      are set aside; what remains must still be worth 128 bits on its own
    - enough variety, no symbol making up more than half, no repeated unit
    - no keyboard walk, sequence, constant-step run, interleaved or doubled pattern, in the text,
      in the text without separators or in the bytes it encodes (hex, base64)
    - estimated strength of at least 128 bits (a warning below 256)

    Returns:
        dict with keys ``valid`` (bool), ``errors`` (list[str]), ``warnings`` (list[str]) and
        ``estimated_bits`` (int: length x log2(character pool), an upper bound that does not
        measure guessability). Messages never contain the secret.
    """
    if secret is None:
        return _failure(JWT_SECRET_MESSAGES["undefined"])

    read = _read_secret(secret)
    if isinstance(read, dict):
        return read
    code_points, byte_length, binary = read

    if all(cp in _ASCII_WHITESPACE for cp in code_points):
        return _failure(JWT_SECRET_MESSAGES["empty"])

    errors: List[str] = []
    warnings: List[str] = []
    estimated_bits = byte_length * 8 if binary else _estimate_text_strength_bits(code_points)
    findings = _analyse(code_points, binary, True)

    if byte_length < JWT_MIN_SECRET_BYTES:
        errors.append(JWT_SECRET_MESSAGES["too_short"])
    for finding, message in _ERROR_ORDER:
        if findings[finding]:
            errors.append(JWT_SECRET_MESSAGES[message])

    if estimated_bits < _MIN_ERROR_FREE_BITS:
        errors.append(JWT_SECRET_MESSAGES["low_strength"])
    elif estimated_bits < _RECOMMENDED_BITS:
        warnings.append(JWT_SECRET_MESSAGES["below_recommended"])

    return {"valid": not errors, "errors": errors, "warnings": warnings, "estimated_bits": estimated_bits}
