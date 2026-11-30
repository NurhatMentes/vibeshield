"""
VibeShield Password Policy (Python)

Rejects passwords that are short, commonly used (also in decorated or leetspeak form),
dominated by repetition, sequences or keyboard walks, or built from the user's own
data. The rules are identical in the TypeScript implementation and pinned by
``test-vectors/password.json``.

Submitted passwords are never echoed in results or reports. All checks are linear in
the password length, which is bounded by ``max_length``.
"""

import unicodedata
from types import MappingProxyType
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from .common_passwords import COMMON_PASSWORDS
from .secret_heuristics import (
    covered_positions,
    estimate_strength_bits,
    find_same_symbol_runs,
    find_sequence_runs,
    longest_run,
    repeats_short_unit,
    shannon_entropy_per_symbol,
    symbol_statistics,
    to_code_points,
)

__all__ = [
    "COMMON_PASSWORDS",
    "PASSWORD_MESSAGES",
    "calculate_shannon_entropy",
    "generate_password_policy_report",
    "resolve_password_policy",
    "validate_password",
]

PASSWORD_MIN_LENGTH_FLOOR = 8
PASSWORD_MIN_LENGTH_CEILING = 128
PASSWORD_MAX_LENGTH_CEILING = 1024

_MIN_CONTEXT_TOKEN_LENGTH = 4
_MIN_DISTINCT_CHARACTERS = 5
_MAX_STRAY_LETTERS = 2
_LONG_RUN_LENGTH = 6
_REJECTED_SCORE_CAP = 35
_COMMON_SCORE_CAP = 10
_LENGTH_SCORE_CAP = 5
_WARNING_PENALTY = 15
_FULL_SCORE_BITS = 128

PASSWORD_MESSAGES = MappingProxyType({
    "not_string": "Password must be a string",
    "empty": "Password cannot be empty",
    "common": "Password is a commonly used password or a simple variation of one",
    "complexity": (
        "Password must contain characters from at least 3 complexity groups "
        "(uppercase, lowercase, digits, special characters)"
    ),
    "few_distinct": "Password has too few distinct characters",
    "dominant": "Password is dominated by a single repeated character",
    "repeated_unit": "Password repeats a short unit",
    "patterns": "Password relies on sequences, keyboard walks or repeated characters",
    "repetitive_warning": "Password contains repetitive characters",
    "sequential_warning": "Password contains sequential characters",
})


def _too_long_message(max_length: int) -> str:
    return f"Password length exceeds maximum limit of {max_length} characters"


def _too_short_message(min_length: int) -> str:
    return f"Password is too short (minimum {min_length} characters required)"


def _context_message(field: str) -> str:
    return f"Password contains predictable user context information: {field}"


# ── Policy options ──────────────────────────────────────────────────────

def resolve_password_policy(
    min_length: Any = 12, max_length: Any = 128, require_complexity: Any = True
) -> Tuple[int, int, bool]:
    """
    Validates policy options. Invalid configuration raises instead of silently
    weakening the policy.
    """
    if type(min_length) is not int:
        raise TypeError("[VibeShield] password policy: min_length must be an integer")
    if min_length < PASSWORD_MIN_LENGTH_FLOOR or min_length > PASSWORD_MIN_LENGTH_CEILING:
        raise ValueError("[VibeShield] password policy: min_length must be between 8 and 128")
    if type(max_length) is not int:
        raise TypeError("[VibeShield] password policy: max_length must be an integer")
    if max_length < min_length or max_length > PASSWORD_MAX_LENGTH_CEILING:
        raise ValueError("[VibeShield] password policy: max_length must be between min_length and 1024")
    if not isinstance(require_complexity, bool):
        raise TypeError("[VibeShield] password policy: require_complexity must be a bool")
    return min_length, max_length, require_complexity


# ── Character classes (Unicode general categories, same definition as TypeScript) ──

def _is_letter(ch: str) -> bool:
    return unicodedata.category(ch).startswith("L")


def _is_alphanumeric(ch: str) -> bool:
    category = unicodedata.category(ch)
    return category.startswith("L") or category == "Nd"


def _count_complexity_groups(chars: Sequence[str]) -> int:
    upper = lower = digit = other = False
    for ch in chars:
        category = unicodedata.category(ch)
        if category in ("Lu", "Lt"):
            upper = True
        elif category == "Ll":
            lower = True
        elif category == "Nd":
            digit = True
        else:
            other = True
    return int(upper) + int(lower) + int(digit) + int(other)


# ── Leetspeak folding ───────────────────────────────────────────────────

_LEET_COMMON = {"@": "a", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "!": "i"}
# "1" hem "l" hem "i" yerine yazılır; iki olasılık ayrı ayrı denenir.
_LEET_MAPS: Tuple[Dict[str, str], ...] = ({**_LEET_COMMON, "1": "i"}, {**_LEET_COMMON, "1": "l"})


def _fold_leet(chars: Sequence[str], mapping: Mapping[str, str]) -> List[str]:
    return [mapping.get(ch, ch) for ch in chars]


# ── Common passwords ────────────────────────────────────────────────────

def _build_common_lookup() -> Tuple[FrozenSet[str], Tuple[int, ...]]:
    words = set()
    lengths = set()
    for entry in COMMON_PASSWORDS:
        chars = list(entry)
        # Listedeki rakamlı girdiler ("trustno1") katlanmış biçimleriyle de bulunabilsin.
        words.add(entry)
        for mapping in _LEET_MAPS:
            words.add("".join(_fold_leet(chars, mapping)))
        lengths.add(len(chars))
    return frozenset(words), tuple(sorted(lengths))


_COMMON_WORDS, _COMMON_LENGTHS = _build_common_lookup()


def _is_common_password(lower_chars: Sequence[str]) -> bool:
    """
    True when the password is made of common passwords / base words (as written or in
    leetspeak) plus decoration: digits and symbols anywhere, at most two stray letters,
    and the words make up at least half of it.
    Covers ``Password123!``, ``P@ssw0rd1234``, ``Welcome2025!``, ``passwordpassword``, ``iloveyou2024!A``.
    """
    n = len(lower_chars)
    variants = ["".join(lower_chars)] + ["".join(_fold_leet(lower_chars, mapping)) for mapping in _LEET_MAPS]
    states = _MAX_STRAY_LETTERS + 1
    # best[i * states + k]: ilk i karakter, k başıboş harfle kaplandığında kelimelere düşen en çok karakter (-1: yok).
    best = [-1] * ((n + 1) * states)
    best[0] = 0
    for i in range(n):
        letter = _is_letter(lower_chars[i])
        matched_lengths: Optional[List[int]] = None
        for k in range(states):
            current = best[i * states + k]
            if current < 0:
                continue
            skip_to = (i + 1) * states + (k + 1 if letter else k)
            if (not letter or k < _MAX_STRAY_LETTERS) and current > best[skip_to]:
                best[skip_to] = current
            if matched_lengths is None:
                matched_lengths = [
                    length
                    for length in _COMMON_LENGTHS
                    if i + length <= n and any(variant[i:i + length] in _COMMON_WORDS for variant in variants)
                ]
            for length in matched_lengths:
                target = (i + length) * states + k
                if current + length > best[target]:
                    best[target] = current + length
    covered = max(best[n * states + k] for k in range(states))
    return covered > 0 and covered * 2 >= n


# ── Context ─────────────────────────────────────────────────────────────

_MAX_SAFE_INTEGER = 2 ** 53 - 1


def _context_value_to_string(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value
    if type(value) is int and -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER:
        return str(value)
    return None


def _context_tokens(value: str) -> List[str]:
    """Tokens of a context value worth comparing: the whole value, its alphanumeric tokens and their concatenation."""
    lowered = value.lower()
    # E-postanın yalnızca yerel kısmı kullanıcıya özgüdür; alan adı ve TLD ("com") değildir.
    at = lowered.rfind("@")
    if at >= 0:
        lowered = lowered[:at]
    tokens: List[str] = []
    current = ""
    for ch in lowered:
        if _is_alphanumeric(ch):
            current += ch
        elif current:
            tokens.append(current)
            current = ""
    if current:
        tokens.append(current)
    out: List[str] = []
    for candidate in [lowered, "".join(tokens), *tokens]:
        chars = list(candidate)
        if len(chars) < _MIN_CONTEXT_TOKEN_LENGTH:
            continue
        for form in [candidate, *("".join(_fold_leet(chars, mapping)) for mapping in _LEET_MAPS)]:
            if form not in out:
                out.append(form)
    return out


def _password_haystacks(lower_chars: Sequence[str]) -> List[str]:
    out: List[str] = []
    for variant in [list(lower_chars), *(_fold_leet(lower_chars, mapping) for mapping in _LEET_MAPS)]:
        compact = [ch for ch in variant if _is_alphanumeric(ch)]
        out.extend(["".join(variant), "".join(compact), "".join(reversed(variant)), "".join(reversed(compact))])
    return out


def _find_context_leaks(lower_chars: Sequence[str], context: Mapping[Any, Any]) -> List[str]:
    haystacks = _password_haystacks(lower_chars)
    fields: List[str] = []
    for field, raw in context.items():
        value = _context_value_to_string(raw)
        if value is None:
            continue
        tokens = _context_tokens(value)
        if any(token in haystack for token in tokens for haystack in haystacks):
            fields.append(str(field))
    return fields


# ── Scoring ─────────────────────────────────────────────────────────────

def _classify_strength(score: int) -> str:
    if score < 20:
        return "very_weak"
    if score < 40:
        return "weak"
    if score < 60:
        return "medium"
    if score < 80:
        return "strong"
    return "very_strong"


def _rejected(message: str) -> Dict[str, Any]:
    return {
        "valid": False,
        "score": 0,
        "entropy": 0.0,
        "estimated_bits": 0,
        "errors": [message],
        "warnings": [],
        "strength": "very_weak",
    }


def calculate_shannon_entropy(password: Any) -> float:
    """Shannon entropy in bits per character, counted in code points."""
    if not isinstance(password, str):
        return 0.0
    return shannon_entropy_per_symbol(to_code_points(password))


def validate_password(
    password: Any,
    context: Optional[Mapping[str, Any]] = None,
    min_length: int = 12,
    max_length: int = 128,
    require_complexity: bool = True,
) -> Dict[str, Any]:
    """
    Validates a password against the policy.

    Args:
        password: The submitted password. A non-string is rejected, never raised on.
        context: Data the password must not contain (username, email, name, ...). Every entry is
            compared; values are strings or integers, other values are ignored.
        min_length: Minimum length in characters (code points). Integer 8-128.
        max_length: Maximum length in characters. Integer from ``min_length`` to 1024.
        require_complexity: Require 3 of the 4 groups upper case, lower case, digits, other.

    Returns:
        dict with ``valid``, ``score`` (0-100, capped when rejected), ``entropy`` (Shannon bits per
        character), ``estimated_bits`` (length x log2(character pool)), ``errors``, ``warnings``, ``strength``.

    Raises:
        TypeError / ValueError: for invalid policy options or a context that is not a mapping.
    """
    min_length, max_length, require_complexity = resolve_password_policy(min_length, max_length, require_complexity)
    if context is not None and not isinstance(context, Mapping):
        raise TypeError("[VibeShield] password context must be a mapping")

    if not isinstance(password, str):
        return _rejected(PASSWORD_MESSAGES["not_string"])
    if len(password) == 0:
        return _rejected(PASSWORD_MESSAGES["empty"])
    # Çok uzun girdi hiç incelenmez: iş miktarı max_length ile sınırlı kalır.
    if len(password) > max_length:
        return _rejected(_too_long_message(max_length))

    errors: List[str] = []
    warnings: List[str] = []
    code_points = to_code_points(password)
    chars = list(password)
    lower_chars = list(password.lower())
    lower_code_points = [ord(ch) for ch in lower_chars]
    lower_length = len(lower_code_points)

    too_short = len(code_points) < min_length
    if too_short:
        errors.append(_too_short_message(min_length))

    common = _is_common_password(lower_chars)
    if common:
        errors.append(PASSWORD_MESSAGES["common"])

    if require_complexity and _count_complexity_groups(chars) < 3:
        errors.append(PASSWORD_MESSAGES["complexity"])

    if context:
        for field in _find_context_leaks(lower_chars, context):
            errors.append(_context_message(field))

    distinct, max_count = symbol_statistics(lower_code_points)
    if distinct < _MIN_DISTINCT_CHARACTERS:
        errors.append(PASSWORD_MESSAGES["few_distinct"])
    if max_count * 2 > lower_length:
        errors.append(PASSWORD_MESSAGES["dominant"])
    if repeats_short_unit(lower_code_points):
        errors.append(PASSWORD_MESSAGES["repeated_unit"])

    same_runs = find_same_symbol_runs(lower_code_points, 3)
    sequence_runs = find_sequence_runs(lower_code_points, {"alphabet": 3, "digits": 3, "keyboard": 5})
    all_runs = same_runs + sequence_runs
    if longest_run(all_runs) >= _LONG_RUN_LENGTH or covered_positions(all_runs, lower_length) * 2 >= lower_length:
        errors.append(PASSWORD_MESSAGES["patterns"])
    if same_runs:
        warnings.append(PASSWORD_MESSAGES["repetitive_warning"])
    if sequence_runs:
        warnings.append(PASSWORD_MESSAGES["sequential_warning"])

    entropy = shannon_entropy_per_symbol(code_points)
    estimated_bits = estimate_strength_bits(code_points)

    score = min(100, (estimated_bits * 100) // _FULL_SCORE_BITS)
    score = max(0, score - _WARNING_PENALTY * len(warnings))
    # Reddedilen bir parola asla "strong" görünmemeli.
    if errors:
        score = min(score, _REJECTED_SCORE_CAP)
    if common:
        score = min(score, _COMMON_SCORE_CAP)
    if too_short:
        score = min(score, _LENGTH_SCORE_CAP)

    return {
        "valid": not errors,
        "score": score,
        "entropy": entropy,
        "estimated_bits": estimated_bits,
        "errors": errors,
        "warnings": warnings,
        "strength": _classify_strength(score),
    }


def _report_list(title: str, items: Sequence[str]) -> str:
    if not items:
        return f"{title}: None"
    return f"{title}:\n" + "\n".join(f"  - {item}" for item in items)


def generate_password_policy_report(
    password: Any,
    context: Optional[Mapping[str, Any]] = None,
    min_length: int = 12,
    max_length: int = 128,
    require_complexity: bool = True,
) -> str:
    """Human-readable assessment. The password itself is not part of the report."""
    result = validate_password(password, context, min_length, max_length, require_complexity)
    return "\n".join([
        f"Password Assessment Report: {'✅ ACCEPTED' if result['valid'] else '❌ REJECTED'}",
        "----------------------------------------",
        f"Strength Score: {result['score']}/100 ({result['strength'].upper().replace('_', ' ')})",
        f"Estimated Strength: {result['estimated_bits']} bits (upper bound for a random password of this shape)",
        f"Shannon Entropy: {result['entropy']:.4f} bits per character",
        "Validation Status: " + ("Pass" if result["valid"] else "Fail"),
        _report_list("Errors", result["errors"]),
        _report_list("Warnings", result["warnings"]),
        "----------------------------------------",
    ])
