"""
VibeShield Password Policy (Python)

Rejects passwords that are short, built on a commonly used password (however it is
decorated, padded or disguised), a single word or a date with digits and symbols around
it, dominated by repetition, sequences or keyboard walks, or built from the user's own
data. Long passphrases are welcome: from ``passphrase_min_length`` characters on, the
character-class rule no longer applies.

The rules are identical in the TypeScript implementation and pinned by
``test-vectors/password.json``. Characters are classified and folded with frozen tables
(``text_folding``), not with the Unicode database of the runtime.

Submitted passwords are never echoed in results or reports. All checks are linear in
the password length, which is bounded by ``max_length``; context values are cut to 256
characters.
"""

from types import MappingProxyType
from typing import Any, Dict, List, Mapping, NamedTuple, Optional, Sequence, Set, Tuple

from .common_passwords import COMMON_PASSWORD_WORDS, COMMON_PASSWORDS
from .published_phrase_lookup import PUBLISHED_PHRASE_LOOKUP
from .secret_heuristics import (
    LEET_MAPS,
    SymbolRun,
    WordLookup,
    build_word_lookup,
    collapse_uniform_repeats,
    cover_with_words,
    deinterleave,
    estimate_strength_bits,
    find_constant_step_runs,
    find_same_symbol_runs,
    find_sequence_runs,
    fold_leet,
    key_position,
    keyboard_walk_statistics,
    keys_are_adjacent,
    repeats_short_unit,
    shannon_entropy_per_symbol,
    symbol_statistics,
    to_code_points,
    unshift_keys,
)
from .text_folding import (
    classify_code_point,
    is_ignorable,
    is_skeleton_alphanumeric,
    is_skeleton_digit,
    is_skeleton_letter,
    join_spelled_out,
    lower_code_point,
    skeleton_of,
)

__all__ = [
    "COMMON_PASSWORDS",
    "PASSWORD_MESSAGES",
    "calculate_shannon_entropy",
    "generate_password_policy_report",
    "is_supported_context_value",
    "resolve_password_policy",
    "validate_password",
]

PASSWORD_MIN_LENGTH_FLOOR = 8
PASSWORD_MIN_LENGTH_CEILING = 128
PASSWORD_MAX_LENGTH_CEILING = 1024
# Longer context values are cut to this many characters before they are compared.
PASSWORD_CONTEXT_VALUE_LIMIT = 256

_DEFAULT_PASSPHRASE_MIN_LENGTH = 20
_MIN_CONTEXT_TOKEN_LENGTH = 4
_MAX_CONTEXT_TOKENS = 16
_MIN_DISTINCT_CHARACTERS = 5
_LONG_RUN_LENGTH = 6
_LONG_WALK_LENGTH = 10
_MIN_WALK_SHARE_LENGTH = 8
_WORD_RULE_MAX_LENGTH = 16
_MAX_COMMON_WORDS = 3
_MAX_OTHER_LETTERS = 6
_MIN_DIGIT_WORD_LENGTH = 6
_MAX_LETTERS_BESIDE_DIGIT_WORD = 5
_MIN_EMBEDDED_WORD_LETTERS = 5
_MAX_PADDING = 3
_MIN_PATTERN_CORE = 10
_MIN_REPEAT_CORE = 9
_DATE_RULE_MAX_REMAINDER = 8
_REJECTED_SCORE_CAP = 35
_COMMON_SCORE_CAP = 10
_LENGTH_SCORE_CAP = 5
_ACCEPTED_SCORE_FLOOR = 40
_WARNING_PENALTY = 15
_FULL_SCORE_BITS = 128
_MAX_SAFE_INTEGER = 9007199254740991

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
    "word_with_decoration": "Password is a single word or name with digits and symbols around it",
    "date_based": "Password is built around a date",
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

class PasswordPolicy(NamedTuple):
    min_length: int
    max_length: int
    require_complexity: bool
    passphrase_min_length: int


def _integer_option(name: str, value: Any) -> int:
    if type(value) is not int:
        raise TypeError(f"[VibeShield] password policy: {name} must be an integer")
    return value


def resolve_password_policy(
    min_length: Any = 12,
    max_length: Any = 128,
    require_complexity: Any = True,
    passphrase_min_length: Any = None,
) -> PasswordPolicy:
    """
    Validates policy options. Invalid configuration raises instead of silently
    weakening the policy. ``passphrase_min_length=None`` means 20, or ``min_length`` when that is larger.
    """
    min_length = _integer_option("min_length", min_length)
    if min_length < PASSWORD_MIN_LENGTH_FLOOR or min_length > PASSWORD_MIN_LENGTH_CEILING:
        raise ValueError("[VibeShield] password policy: min_length must be between 8 and 128")
    max_length = _integer_option("max_length", max_length)
    if max_length < min_length or max_length > PASSWORD_MAX_LENGTH_CEILING:
        raise ValueError("[VibeShield] password policy: max_length must be between min_length and 1024")
    if not isinstance(require_complexity, bool):
        raise TypeError("[VibeShield] password policy: require_complexity must be a bool")
    if passphrase_min_length is None:
        passphrase_min_length = max(_DEFAULT_PASSPHRASE_MIN_LENGTH, min_length)
    passphrase_min_length = _integer_option("passphrase_min_length", passphrase_min_length)
    if passphrase_min_length < min_length or passphrase_min_length > PASSWORD_MAX_LENGTH_CEILING:
        raise ValueError("[VibeShield] password policy: passphrase_min_length must be between min_length and 1024")
    return PasswordPolicy(min_length, max_length, require_complexity, passphrase_min_length)


# ── Character groups ────────────────────────────────────────────────────

def _count_complexity_groups(code_points: Sequence[int]) -> int:
    kinds = {classify_code_point(cp) for cp in code_points}
    return sum(1 for kind in ("upper", "lower", "digit", "other") if kind in kinds)


# ── Common passwords ────────────────────────────────────────────────────

def _has_letter(word: str) -> bool:
    return any("a" <= ch <= "z" for ch in word)


# Words recognised anywhere in the password; a single four-letter word is not enough (see below).
_EMBEDDED_WORDS = build_word_lookup(word for word in COMMON_PASSWORD_WORDS if len(word) >= 4)
# Leetspeak is only undone for longer words that contain a letter ("!!!" is not "111").
_EMBEDDED_LEET_WORDS = build_word_lookup(
    word for word in COMMON_PASSWORD_WORDS if len(word) >= 6 and _has_letter(word)
)
# Short words only count when they are all the letters the password has.
_ALL_WORDS = build_word_lookup(COMMON_PASSWORD_WORDS)

# Letters around a common word that add nothing ("ThePassword", "Password4ever", "MyAdmin").
_FILLER_WORDS = frozenset({
    "the", "my", "big", "not", "new", "old", "is", "a", "i", "for", "ever", "and", "you", "me", "its", "this", "your",
    "our", "mr", "mrs", "dr", "bir", "ben", "benim", "cok", "en", "hey", "hi", "yes", "no", "so", "to", "of", "in", "on",
    "at", "it", "we", "us", "am", "be", "do", "go", "up", "or", "if", "as", "an", "by", "he", "she",
})


def _count_letters(text: str) -> int:
    return sum(1 for ch in text if is_skeleton_letter(ch))


class _WordMaterial(NamedTuple):
    # Distinct recognised words that contain a letter.
    distinct_words: int
    # Letters that belong to recognised words.
    word_letters: int
    # Letters outside recognised words, filler words not counted.
    other_letters: int
    # Stretches of three or more such letters: each is one more word of a passphrase.
    other_words: int
    # Characters covered by recognised words made of digits only.
    digit_word_characters: int


def _measure_word_material(chars: Sequence[str], plain: WordLookup, leet: Optional[WordLookup] = None) -> _WordMaterial:
    covered, words = cover_with_words(chars, plain, leet)
    letter_words = [word for word in words if _has_letter(word)]
    word_letters = sum(_count_letters(word) for word in letter_words)
    digit_word_characters = sum(len(word) for word in words if not _has_letter(word))
    other_letters = 0
    other_words = 0
    run = ""
    for i in range(len(chars) + 1):
        if i < len(chars) and not covered[i] and is_skeleton_letter(chars[i]):
            run += chars[i]
            continue
        if run and run not in _FILLER_WORDS:
            letters = _count_letters(run)
            other_letters += letters
            if letters >= 3:
                other_words += 1
        run = ""
    return _WordMaterial(len(set(letter_words)), word_letters, other_letters, other_words, digit_word_characters)


def _is_common_password(chars: Sequence[str]) -> bool:
    """
    True when the password is a common password or base word (as written, in leetspeak or
    reversed) with decoration: digits and symbols in any amount, filler words, and only a few
    other letters. Padding a common word never rescues it: ``Summer2025!!x``, ``ThePassword123!``
    and ``Password4ever!!`` are as common as ``Summer2025!!``.
    Four or more different words are a passphrase, not a common password, unless the passphrase
    is a published one (``correct horse battery staple``): that is matched without its separators
    and counts as one word, with the same tolerance for decoration.
    """
    compact = [ch for ch in chars if is_skeleton_alphanumeric(ch)]
    published = _measure_word_material(compact, PUBLISHED_PHRASE_LOOKUP, PUBLISHED_PHRASE_LOOKUP)
    if published.distinct_words >= 1 and published.other_letters <= min(published.word_letters - 1, _MAX_OTHER_LETTERS):
        return True
    for candidate in (list(chars), list(reversed(chars))):
        embedded = _measure_word_material(candidate, _EMBEDDED_WORDS, _EMBEDDED_LEET_WORDS)
        if (
            embedded.word_letters >= _MIN_EMBEDDED_WORD_LETTERS
            and embedded.distinct_words + embedded.other_words <= _MAX_COMMON_WORDS
            and embedded.other_letters <= min(embedded.word_letters - 1, _MAX_OTHER_LETTERS)
        ):
            return True
    whole = _measure_word_material(chars, _ALL_WORDS)
    if whole.distinct_words >= 1:
        return whole.distinct_words <= _MAX_COMMON_WORDS and whole.other_letters == 0
    # "147258369Aa!": listedeki bir rakam dizisi ve yanında bir iki harf.
    return (
        whole.digit_word_characters >= _MIN_DIGIT_WORD_LENGTH
        and whole.other_letters <= _MAX_LETTERS_BESIDE_DIGIT_WORD
    )


# ── Word or date with decoration ────────────────────────────────────────

_VOWELS = frozenset("aeiou")
_MAX_CONSONANT_RUN = 4
_MIN_WORD_LETTERS = 3
_MAX_JOINED_WORDS = 3


def _is_letter_class(cp: int) -> bool:
    kind = classify_code_point(cp)
    return kind == "upper" or kind == "lower" or (kind == "other" and cp > 0x7F)


def _has_word_casing(letters: Sequence[int]) -> bool:
    """all lower, ALL UPPER, Capitalised or CamelCased words of at least three letters each."""
    kinds = ["U" if classify_code_point(cp) == "upper" else "l" for cp in letters]
    if all(kind == "U" for kind in kinds):
        return True
    lower_run = 0
    for i, kind in enumerate(kinds):
        if kind == "l":
            lower_run += 1
            continue
        # Büyük harf: bir kelime başlatır; önceki kelime (varsa) en az üç harf olmalıdır.
        if i > 0 and lower_run < _MIN_WORD_LETTERS - 1:
            return False
        if i > 0 and kinds[i - 1] == "U":
            return False
        lower_run = 0
    return lower_run >= _MIN_WORD_LETTERS - 1 or all(kind == "l" for kind in kinds)


def _is_pronounceable(letters: Sequence[int]) -> bool:
    """At least a quarter vowels and no long consonant cluster; letters without an ASCII fold count as vowels."""
    vowels = 0
    consonant_run = 0
    folded = skeleton_of(letters)
    for ch in folded:
        if ch in _VOWELS or ord(ch) > 0x7F:
            vowels += 1
            consonant_run = 0
        else:
            consonant_run += 1
            if consonant_run > _MAX_CONSONANT_RUN:
                return False
    return vowels * 4 >= len(folded)


def _is_word_with_decoration(visible: Sequence[int]) -> bool:
    """
    A short password that is one word or name (or up to three, joined by single separators)
    with only digits and symbols before and after it: ``Elizabeth123!``, ``John.Smith1!``,
    ``HelloWorld123!``. Whether the word is in any list does not matter.
    """
    n = len(visible)
    if n >= _WORD_RULE_MAX_LENGTH:
        return False
    runs: List[Tuple[int, int]] = []
    start = -1
    for i in range(n + 1):
        letter = i < n and _is_letter_class(visible[i])
        if letter and start < 0:
            start = i
        if not letter and start >= 0:
            runs.append((start, i))
            start = -1
    if not runs or len(runs) > _MAX_JOINED_WORDS:
        return False
    for index, (begin, end) in enumerate(runs):
        if index > 0 and begin - runs[index - 1][1] != 1:
            return False
        letters = visible[begin:end]
        if len(letters) < _MIN_WORD_LETTERS or not _has_word_casing(letters) or not _is_pronounceable(letters):
            return False
    # Tek başına üç harf çok kısa bir işarettir; listede olan kısa kelimeleri ortak parola kuralı yakalar.
    return len(runs) > 1 or runs[0][1] - runs[0][0] > _MIN_WORD_LETTERS


def _digits_at(chars: Sequence[str], start: int, count: int) -> int:
    if start + count > len(chars):
        return -1
    value = 0
    for i in range(start, start + count):
        if not is_skeleton_digit(chars[i]):
            return -1
        value = value * 10 + (ord(chars[i]) - 0x30)
    return value


def _is_year(value: int) -> bool:
    return 1900 <= value <= 2099


def _is_day_month(day: int, month: int) -> bool:
    return 1 <= day <= 31 and 1 <= month <= 12


def _is_date_separator(chars: Sequence[str], index: int) -> bool:
    return index < len(chars) and chars[index] in "./-"


def _date_length_at(chars: Sequence[str], start: int) -> int:
    """Length of the date written at ``start`` (ddmmyyyy, mmddyyyy, yyyymmdd, with or without . / -, or a year), else 0."""
    a2 = _digits_at(chars, start, 2)
    a4 = _digits_at(chars, start, 4)
    if a2 >= 0:
        # dd mm yyyy / mm dd yyyy
        b2 = _digits_at(chars, start + 2, 2)
        if b2 >= 0 and (_is_day_month(a2, b2) or _is_day_month(b2, a2)) and _is_year(_digits_at(chars, start + 4, 4)):
            return 8
        if _is_date_separator(chars, start + 2) and _is_date_separator(chars, start + 5):
            c2 = _digits_at(chars, start + 3, 2)
            if c2 >= 0 and (_is_day_month(a2, c2) or _is_day_month(c2, a2)) and _is_year(_digits_at(chars, start + 6, 4)):
                return 10
    if a4 >= 0 and _is_year(a4):
        # yyyy mm dd
        month = _digits_at(chars, start + 4, 2)
        if month >= 0 and _is_day_month(_digits_at(chars, start + 6, 2), month):
            return 8
        if _is_date_separator(chars, start + 4) and _is_date_separator(chars, start + 7):
            separated = _digits_at(chars, start + 5, 2)
            if separated >= 0 and _is_day_month(_digits_at(chars, start + 8, 2), separated):
                return 10
        return 4
    return 0


def _is_date_based(chars: Sequence[str]) -> bool:
    """A full date or two years, with at most eight other characters: ``01011990Aa!!``, ``June19901990!``."""
    date_characters = 0
    i = 0
    while i < len(chars):
        length = _date_length_at(chars, i) if is_skeleton_digit(chars[i]) else 0
        date_characters += length
        i += length if length > 0 else 1
    return date_characters >= 8 and len(chars) - date_characters <= _DATE_RULE_MAX_REMAINDER


# ── Repetition, sequences, keyboard walks ───────────────────────────────

def _mark(covered: List[bool], runs: Sequence[SymbolRun], stride: int, offset: int) -> None:
    for start, length in runs:
        for i in range(length):
            covered[(start + i) * stride + offset] = True


def _longest(runs: Sequence[SymbolRun]) -> int:
    return max((length for _, length in runs), default=0)


def _is_stepped_digit_group(group: Sequence[int]) -> bool:
    """True when the digits split into runs of at least four with a constant step modulo ten (``24680``, ``13579``)."""
    run_length = 1
    step = -1
    for i in range(1, len(group) + 1):
        current = (group[i] - group[i - 1] + 10) % 10 if i < len(group) else -1
        if i < len(group) and current != 0 and (current == step or run_length == 1):
            step = current
            run_length += 1
            continue
        if run_length < 4:
            return False
        run_length = 1
        step = -1
    return True


def _find_patterned_digit_groups(lower: Sequence[int]) -> List[SymbolRun]:
    """
    Digit groups that are a pattern as a whole: every digit doubled or tripled (``112233``,
    ``000111222``) or, from eight digits on, stepped runs (``2468013579``).
    """
    runs: List[SymbolRun] = []
    start = -1
    for i in range(len(lower) + 1):
        digit = i < len(lower) and 0x30 <= lower[i] <= 0x39
        if digit and start < 0:
            start = i
        if not digit and start >= 0:
            group = lower[start:i]
            collapsed = collapse_uniform_repeats(group) if len(group) >= 6 else None
            if (
                collapsed and (len(collapsed) < 3 or _longest(find_constant_step_runs(collapsed, 3)) == len(collapsed))
            ) or (len(group) >= 8 and _is_stepped_digit_group(group)):
                runs.append((start, len(group)))
            start = -1
    return runs


def _find_keyboard_walks(lower: Sequence[int], min_length: int) -> List[SymbolRun]:
    """Stretches of at least ``min_length`` symbols in which every step goes to a touching key."""
    runs: List[SymbolRun] = []
    start = 0
    for i in range(1, len(lower) + 1):
        if i < len(lower) and keys_are_adjacent(key_position(lower[i - 1]), key_position(lower[i])):
            continue
        if i - start >= min_length:
            runs.append((start, i - start))
        start = i
    return runs


def _analyse_patterns(lower: Sequence[int]) -> Tuple[bool, bool, bool, bool]:
    """
    Returns (rejected, repeated_core, repetitive, sequential). ``repeated_core``: the password
    without up to three characters at either end repeats a short unit.
    """
    n = len(lower)
    unshifted = unshift_keys(lower)
    same_runs = find_same_symbol_runs(lower, 3)
    sequence_minimum = {"alphabet": 3, "digits": 3, "keyboard": 5}
    sequence_runs = find_sequence_runs(lower, sequence_minimum) + find_sequence_runs(unshifted, sequence_minimum)
    step_runs = find_constant_step_runs(lower, 4) + _find_patterned_digit_groups(lower)

    covered = [False] * n
    _mark(covered, same_runs, 1, 0)
    _mark(covered, sequence_runs, 1, 0)
    _mark(covered, step_runs, 1, 0)
    # "A1s2d3f4": çift ve tek konumlar ayrı ayrı birer dizidir.
    half_minimum = {"alphabet": 4, "digits": 4, "keyboard": 4}
    longest_interleaved = 0
    for offset, half in enumerate(deinterleave(unshifted)):
        half_runs = find_sequence_runs(half, half_minimum) + find_constant_step_runs(half, 4)
        longest_interleaved = max(longest_interleaved, _longest(half_runs))
        _mark(covered, half_runs, 2, offset)
    covered_count = sum(covered)

    adjacent, longest_walk, _ = keyboard_walk_statistics(lower)
    rejected = (
        max(_longest(same_runs), _longest(sequence_runs), _longest(step_runs), longest_interleaved) >= _LONG_RUN_LENGTH
        or covered_count * 5 >= n * 3
        or longest_walk >= _LONG_WALK_LENGTH
        or (n >= _MIN_WALK_SHARE_LENGTH and adjacent * 10 >= (n - 1) * 7)
    )

    # Dolgu dayanıklılığı: iki uçtan en çok üçer karakter atıldığında kalan çekirdek baştan sona
    # desenlerden oluşuyorsa ya da kısa bir birimi yineliyorsa, eklenen karakterler parolayı kurtarmaz.
    core = list(covered)
    _mark(core, _find_keyboard_walks(lower, 4), 1, 0)
    for offset, half in enumerate(deinterleave(lower)):
        _mark(core, find_same_symbol_runs(half, 3), 2, offset)
    prefix = [0] * (n + 1)
    for i in range(n):
        prefix[i + 1] = prefix[i] + (1 if core[i] else 0)
    repeated_core = False
    for left in range(_MAX_PADDING + 1):
        for right in range(_MAX_PADDING + 1):
            size = n - left - right
            if size >= _MIN_PATTERN_CORE and (prefix[n - right] - prefix[left]) * 10 >= size * 9:
                rejected = True
            if size >= _MIN_REPEAT_CORE and not repeated_core and repeats_short_unit(lower[left:n - right]):
                repeated_core = True
    return rejected, repeated_core, bool(same_runs), bool(sequence_runs)


# ── Context ─────────────────────────────────────────────────────────────

def _integral(value: Any) -> Optional[int]:
    if type(value) is int:
        return value if abs(value) <= _MAX_SAFE_INTEGER else None
    if type(value) is float and value.is_integer() and abs(value) <= _MAX_SAFE_INTEGER:
        return int(value)
    return None


def is_supported_context_value(value: Any) -> bool:
    """True for the values a context entry may have: string, integer, ``None``."""
    return value is None or isinstance(value, str) or _integral(value) is not None


def _read_context(context: Any) -> List[Tuple[str, str]]:
    """Context entries with a value, as text, in a fixed order (by field name)."""
    if context is None:
        return []
    if not isinstance(context, Mapping):
        raise TypeError("[VibeShield] password context must be a mapping")
    entries: List[Tuple[str, str]] = []
    for field, value in context.items():
        if not is_supported_context_value(value):
            raise TypeError("[VibeShield] password context values must be strings or integers")
        if value is None:
            continue
        entries.append((str(field), value if isinstance(value, str) else str(_integral(value))))
    return sorted(entries, key=lambda entry: entry[0])


def _add_forms(target: Set[str], chars: Sequence[str]) -> None:
    if len(chars) < _MIN_CONTEXT_TOKEN_LENGTH:
        return
    target.add("".join(chars))
    for mapping in LEET_MAPS:
        target.add("".join(fold_leet(chars, mapping)))


def _context_tokens(value: str) -> Set[str]:
    """What is worth comparing of a context value: the whole value, its tokens and their concatenation."""
    # Değer en çok 256 karaktere kesilir: iş miktarı istemcinin gönderdiği uzunluğa bağlı kalmaz.
    chars = skeleton_of(to_code_points(value[:PASSWORD_CONTEXT_VALUE_LIMIT]))
    first = 0
    while first < len(chars) and chars[first] == "@":
        first += 1
    chars = chars[first:]
    # E-postanın yalnızca yerel kısmı kullanıcıya özgüdür; alan adı ve TLD ("com") değildir.
    if "@" in chars:
        chars = chars[:len(chars) - 1 - chars[::-1].index("@")]

    tokens: List[List[str]] = []
    current: List[str] = []
    for ch in chars:
        if is_skeleton_alphanumeric(ch):
            current.append(ch)
        elif current:
            tokens.append(current)
            current = []
    if current:
        tokens.append(current)

    forms: Set[str] = set()
    _add_forms(forms, chars)
    _add_forms(forms, [ch for token in tokens for ch in token])
    for token in tokens[:_MAX_CONTEXT_TOKENS]:
        _add_forms(forms, token)
    return forms


def _password_haystacks(chars: Sequence[str]) -> List[str]:
    out: Dict[str, None] = {}
    for variant in [list(chars), *(fold_leet(chars, mapping) for mapping in LEET_MAPS)]:
        compact = [ch for ch in variant if is_skeleton_alphanumeric(ch)]
        for form in (variant, compact, variant[::-1], compact[::-1]):
            out["".join(form)] = None
    return list(out)


def _find_context_leaks(chars: Sequence[str], entries: Sequence[Tuple[str, str]]) -> List[str]:
    if not entries:
        return []
    haystacks = _password_haystacks(chars)
    fields: List[str] = []
    for field, value in entries:
        tokens = _context_tokens(value)
        if any(token in haystack for token in tokens for haystack in haystacks):
            fields.append(field)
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
    passphrase_min_length: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Validates a password against the policy.

    Args:
        password: The submitted password. A non-string is rejected, never raised on.
        context: Data the password must not contain (username, email, name, ...). Every entry is
            compared; values are strings or integers, ``None`` entries are skipped, any other value
            is a ``TypeError``.
        min_length: Minimum length in characters (code points; invisible characters do not count). Integer 8-128.
        max_length: Maximum length in characters. Integer from ``min_length`` to 1024.
        require_complexity: Require 3 of the 4 groups upper case, lower case, digits, other.
        passphrase_min_length: From this length on the character-group rule is waived (length beats
            composition). Integer from ``min_length`` to 1024; default 20, or ``min_length`` when larger.

    Returns:
        dict with ``valid``, ``score`` (0-100; at most 35 when rejected, at least 40 when accepted),
        ``entropy`` (Shannon bits per character), ``estimated_bits`` (length x log2(character pool)),
        ``errors``, ``warnings``, ``strength``.

    Raises:
        TypeError / ValueError: for invalid policy options or an unusable context.
    """
    policy = resolve_password_policy(min_length, max_length, require_complexity, passphrase_min_length)
    context_entries = _read_context(context)

    if not isinstance(password, str):
        return _rejected(PASSWORD_MESSAGES["not_string"])
    if len(password) == 0:
        return _rejected(PASSWORD_MESSAGES["empty"])
    # Çok uzun girdi hiç incelenmez: iş miktarı max_length ile sınırlı kalır.
    if len(password) > policy.max_length:
        return _rejected(_too_long_message(policy.max_length))

    errors: List[str] = []
    warnings: List[str] = []
    code_points = to_code_points(password)
    # Görünmez karakterler (sıfır genişlikli boşluk, birleşen işaretler) uzunluğa sayılmaz.
    visible = [cp for cp in code_points if not is_ignorable(cp)]
    length = len(visible)
    lower = [lower_code_point(cp) for cp in visible]
    skeleton = join_spelled_out(skeleton_of(code_points))

    too_short = length < policy.min_length
    if too_short:
        errors.append(_too_short_message(policy.min_length))

    common = _is_common_password(skeleton)
    if common:
        errors.append(PASSWORD_MESSAGES["common"])

    # Uzunluk bileşimden önemlidir: parola cümleleri için karakter grubu şartı aranmaz.
    if policy.require_complexity and length < policy.passphrase_min_length and _count_complexity_groups(visible) < 3:
        errors.append(PASSWORD_MESSAGES["complexity"])

    for field in _find_context_leaks(skeleton, context_entries):
        errors.append(_context_message(field))

    distinct, max_count = symbol_statistics(lower)
    if distinct < _MIN_DISTINCT_CHARACTERS:
        errors.append(PASSWORD_MESSAGES["few_distinct"])
    if max_count * 2 > length:
        errors.append(PASSWORD_MESSAGES["dominant"])
    patterns_rejected, repeated_core, repetitive, sequential = _analyse_patterns(lower)
    if repeated_core:
        errors.append(PASSWORD_MESSAGES["repeated_unit"])
    if patterns_rejected:
        errors.append(PASSWORD_MESSAGES["patterns"])
    if not common and _is_word_with_decoration(visible):
        errors.append(PASSWORD_MESSAGES["word_with_decoration"])
    if _is_date_based(skeleton):
        errors.append(PASSWORD_MESSAGES["date_based"])
    if repetitive:
        warnings.append(PASSWORD_MESSAGES["repetitive_warning"])
    if sequential:
        warnings.append(PASSWORD_MESSAGES["sequential_warning"])

    entropy = shannon_entropy_per_symbol(code_points)
    estimated_bits = estimate_strength_bits(visible)

    score = min(100, (estimated_bits * 100) // _FULL_SCORE_BITS)
    score = max(0, score - _WARNING_PENALTY * len(warnings))
    if errors:
        # Reddedilen bir parola asla "medium" veya üstü görünmemeli.
        score = min(score, _REJECTED_SCORE_CAP)
        if common:
            score = min(score, _COMMON_SCORE_CAP)
        if too_short:
            score = min(score, _LENGTH_SCORE_CAP)
    else:
        # Kabul edilen bir parola "weak" olarak etiketlenmez; uyarılar ayrıca bildirilir.
        score = max(score, _ACCEPTED_SCORE_FLOOR)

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
    passphrase_min_length: Optional[int] = None,
) -> str:
    """Human-readable assessment. The password itself is not part of the report."""
    result = validate_password(password, context, min_length, max_length, require_complexity, passphrase_min_length)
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
