"""
Shared, linear-time heuristics for judging secrets and passwords.

Everything here works on lists of Unicode code points and on explicit code point
ranges, never on engine-specific regular expression classes, so the TypeScript and
Python implementations classify every input identically.
"""

import math
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, NamedTuple, Optional, Sequence, Tuple

# Each character appears at most once per sequence, so a position lookup is unambiguous.
_SEQUENCE_SOURCES: Tuple[Tuple[str, str], ...] = (
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("alphabet", "abcçdefgğhıijklmnoöprsştuüvyz"),
    ("digits", "0123456789"),
    ("keyboard", "qwertyuiop"),
    ("keyboard", "asdfghjkl"),
    ("keyboard", "zxcvbnm"),
    ("keyboard", "qwertyuıopğü"),
    ("keyboard", "asdfghjklşi"),
    ("keyboard", "zxcvbnmöç"),
    ("keyboard", "1234567890"),
    ("keyboard", "1q2w3e4r5t6y7u8i9o0p"),
    ("keyboard", "1qaz2wsx3edc4rfv5tgb6yhn7ujm8ik9ol0p"),
    ("keyboard", "qazwsxedcrfvtgbyhnujmikolp"),
)

_SEQUENCES: Tuple[Tuple[str, Dict[int, int]], ...] = tuple(
    (kind, {ord(ch): index for index, ch in enumerate(text)}) for kind, text in _SEQUENCE_SOURCES
)

# A run is (start, length).
SymbolRun = Tuple[int, int]


def to_code_points(text: str) -> List[int]:
    return [ord(ch) for ch in text]


def from_code_points(code_points: Sequence[int]) -> str:
    return "".join(chr(cp) for cp in code_points)


def ascii_lower(code_points: Sequence[int]) -> List[int]:
    """Lower-cases A-Z only; every other code point is returned unchanged."""
    return [cp + 0x20 if 0x41 <= cp <= 0x5A else cp for cp in code_points]


def estimate_strength_bits(code_points: Sequence[int]) -> int:
    """
    Upper bound of the brute-force strength in bits: length x log2(pool), where the pool
    is the sum of the character classes that occur (a-z 26, A-Z 26, 0-9 10, other printable
    ASCII 33, ASCII control 33, anything above 0x7F 128; 256 in total, i.e. 8 bits per byte).
    It measures the search space of a random secret of this shape, not guessability.
    """
    lower = upper = digit = symbol = control = high = False
    for cp in code_points:
        if 0x61 <= cp <= 0x7A:
            lower = True
        elif 0x41 <= cp <= 0x5A:
            upper = True
        elif 0x30 <= cp <= 0x39:
            digit = True
        elif cp > 0x7F:
            high = True
        elif cp < 0x20 or cp == 0x7F:
            control = True
        else:
            symbol = True
    pool = (
        (26 if lower else 0)
        + (26 if upper else 0)
        + (10 if digit else 0)
        + (33 if symbol else 0)
        + (33 if control else 0)
        + (128 if high else 0)
    )
    if pool == 0:
        return 0
    # 1e-9: log2'nin son bit farkı iki dilde farklı tabana yuvarlanmasın.
    return math.floor(len(code_points) * math.log2(pool) + 1e-9)


def shannon_entropy_per_symbol(code_points: Sequence[int]) -> float:
    """Shannon entropy in bits per symbol (alphabet spread, not strength), rounded to 4 decimals."""
    total = len(code_points)
    if total == 0:
        return 0.0
    counts: Dict[int, int] = {}
    for cp in code_points:
        counts[cp] = counts.get(cp, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    # Yarım değerler iki dilde aynı yöne yuvarlansın diye round yerine açık formül.
    return math.floor(entropy * 10000 + 0.5) / 10000


def symbol_statistics(code_points: Sequence[int]) -> Tuple[int, int]:
    """Returns (distinct symbols, count of the most frequent symbol)."""
    counts: Dict[int, int] = {}
    max_count = 0
    for cp in code_points:
        nxt = counts.get(cp, 0) + 1
        counts[cp] = nxt
        if nxt > max_count:
            max_count = nxt
    return len(counts), max_count


def smallest_period(code_points: Sequence[int]) -> int:
    """
    Smallest period of the sequence (Knuth-Morris-Pratt prefix function, linear time).
    ``abcabcab`` has period 3; a sequence without repetition has period = its length.
    """
    n = len(code_points)
    if n == 0:
        return 0
    prefix = [0] * n
    for i in range(1, n):
        k = prefix[i - 1]
        while k > 0 and code_points[i] != code_points[k]:
            k = prefix[k - 1]
        if code_points[i] == code_points[k]:
            k += 1
        prefix[i] = k
    return n - prefix[n - 1]


def repeats_short_unit(code_points: Sequence[int]) -> bool:
    """True when the sequence is a unit repeated at least twice (a trailing partial unit is allowed)."""
    n = len(code_points)
    return n >= 2 and smallest_period(code_points) * 2 <= n


def find_same_symbol_runs(code_points: Sequence[int], min_length: int) -> List[SymbolRun]:
    """Maximal runs of one identical symbol with at least ``min_length`` symbols."""
    runs: List[SymbolRun] = []
    start = 0
    n = len(code_points)
    for i in range(1, n + 1):
        if i == n or code_points[i] != code_points[start]:
            if i - start >= min_length:
                runs.append((start, i - start))
            start = i
    return runs


def find_sequence_runs(lower_code_points: Sequence[int], min_length: Mapping[str, int]) -> List[SymbolRun]:
    """
    Maximal ascending/descending runs along the alphabet, the digits and keyboard walks.
    Expects lower-cased input. ``min_length`` is given per kind. Linear in the input length.
    """
    runs: List[SymbolRun] = []
    n = len(lower_code_points)
    for kind, index in _SEQUENCES:
        needed = min_length[kind]
        run_start = 0
        direction = 0
        for i in range(1, n + 1):
            step = 0
            if i < n:
                a = index.get(lower_code_points[i - 1])
                b = index.get(lower_code_points[i])
                if a is not None and b is not None and (b - a == 1 or b - a == -1):
                    step = b - a
            if step != 0 and step == direction:
                continue
            if direction != 0 and i - run_start >= needed:
                runs.append((run_start, i - run_start))
            run_start = i - 1
            direction = step
    return runs


def longest_run(runs: Sequence[SymbolRun]) -> int:
    return max((length for _, length in runs), default=0)


def covered_positions(runs: Sequence[SymbolRun], total: int) -> int:
    """Number of positions covered by at least one run."""
    covered = [False] * total
    for start, length in runs:
        for i in range(start, start + length):
            covered[i] = True
    return sum(covered)


# ── Leetspeak and word coverage ────────────────────────────────────────

_LEET_COMMON = {"@": "a", "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "!": "i"}
# "1" is written for both "i" and "l"; each reading is tried on its own.
LEET_MAPS: Tuple[Dict[str, str], ...] = ({**_LEET_COMMON, "1": "i"}, {**_LEET_COMMON, "1": "l"})

_WORD_PREFIX_LENGTH = 3


def fold_leet(chars: Sequence[str], mapping: Mapping[str, str]) -> List[str]:
    return [mapping.get(ch, ch) for ch in chars]


class WordLookup(NamedTuple):
    words: FrozenSet[str]
    # Distinct word lengths, ascending.
    lengths: Tuple[int, ...]
    # The first three characters of every word: a cheap test before any lookup.
    prefixes: FrozenSet[str]


def build_word_lookup(words: Iterable[str]) -> WordLookup:
    """Words must be at least three characters long."""
    word_set = frozenset(words)
    return WordLookup(
        word_set,
        tuple(sorted({len(word) for word in word_set})),
        frozenset(word[:_WORD_PREFIX_LENGTH] for word in word_set),
    )


_COVER_WEIGHT = 1024


class WordCover(NamedTuple):
    # One flag per input character: part of a matched word.
    covered: List[bool]
    # The matched words, in order of appearance (in their list spelling).
    words: List[str]


def cover_with_words(
    chars: Sequence[str],
    plain: WordLookup,
    leet: Optional[WordLookup] = None,
    allowed: Optional[Callable[[int, int, str, bool], bool]] = None,
) -> WordCover:
    """
    Chooses non-overlapping words that cover as many characters as possible; among equal
    covers the one with more letters wins (``sysadmin`` + ``1234`` rather than ``sys`` + ``admin123``).
    ``plain`` words are matched as written, ``leet`` words also in leetspeak. ``allowed`` is an extra
    condition on a match: its position, its original spelling and whether leetspeak was undone. Linear in the input for fixed word lists.
    """
    n = len(chars)
    original = "".join(chars)
    variants = ["".join(fold_leet(chars, mapping)) for mapping in LEET_MAPS] if leet else []
    lengths = tuple(sorted(set(plain.lengths) | set(leet.lengths))) if leet else plain.lengths
    best = [0] * (n + 1)
    taken: List[Optional[str]] = [None] * (n + 1)
    origin = [0] * (n + 1)
    for i in range(n):
        # Atlama yalnızca kesin olarak daha iyiyse yazılır; eşitlikte kelime tercih edilir.
        if best[i] > best[i + 1]:
            best[i + 1] = best[i]
            taken[i + 1] = None
            origin[i + 1] = i
        prefix_end = i + _WORD_PREFIX_LENGTH
        if prefix_end > n:
            continue
        plain_possible = original[i:prefix_end] in plain.prefixes
        leet_variants = [variant for variant in variants if variant[i:prefix_end] in leet.prefixes] if leet else []
        if not plain_possible and not leet_variants:
            continue
        for length in lengths:
            end = i + length
            if end > n:
                break
            piece = original[i:end]
            word: Optional[str] = None
            if plain_possible and piece in plain.words:
                if allowed is None or allowed(i, end, piece, False):
                    word = piece
            elif leet:
                for variant in leet_variants:
                    folded = variant[i:end]
                    if folded != piece and folded in leet.words and (allowed is None or allowed(i, end, piece, True)):
                        word = folded
                        break
            if word is not None:
                weight = best[i] + length * _COVER_WEIGHT + sum(1 for ch in word if "a" <= ch <= "z")
                if weight > best[end]:
                    best[end] = weight
                    taken[end] = word
                    origin[end] = i
    covered = [False] * n
    words: List[str] = []
    position = n
    while position > 0:
        word = taken[position]
        start = position - 1 if word is None else origin[position]
        if word is not None:
            for i in range(start, position):
                covered[i] = True
            words.append(word)
        position = start
    words.reverse()
    return WordCover(covered, words)


# ── Constant-step runs, interleaving, repetition factor ────────────────

def find_constant_step_runs(code_points: Sequence[int], min_length: int) -> List[SymbolRun]:
    """
    Maximal runs in which consecutive symbols differ by one constant non-zero step
    (``aceg``, ``9630``, bytes 0,1,2,...). Linear in the input length.
    """
    runs: List[SymbolRun] = []
    n = len(code_points)
    run_start = 0
    step = 0
    for i in range(1, n + 1):
        current = code_points[i] - code_points[i - 1] if i < n else 0
        if i < n and current != 0 and current == step:
            continue
        if step != 0 and i - run_start >= min_length:
            runs.append((run_start, i - run_start))
        run_start = i - 1
        step = current
    return runs


def deinterleave(code_points: Sequence[int]) -> Tuple[List[int], List[int]]:
    """The symbols at even positions and the symbols at odd positions."""
    return list(code_points[0::2]), list(code_points[1::2])


def collapse_uniform_repeats(code_points: Sequence[int]) -> Optional[List[int]]:
    """
    When every symbol is written k >= 2 times in a row (``aabbcc``, ``000111222``), returns the
    text with each group reduced to one symbol; otherwise ``None``.
    """
    n = len(code_points)
    if n < 4:
        return None
    k = 1
    while k < n and code_points[k] == code_points[0]:
        k += 1
    if k < 2 or n % k != 0:
        return None
    out: List[int] = []
    for i in range(0, n, k):
        for j in range(1, k):
            if code_points[i + j] != code_points[i]:
                return None
        out.append(code_points[i])
    return out


# ── Keyboard geometry (QWERTY and Turkish Q) ───────────────────────────

_KEYBOARD_ROWS = ("1234567890-=", "qwertyuiop[]", "asdfghjkl;'", "zxcvbnm,./")
# Shifted characters and Turkish-Q letters, written as the key that produces them.
_KEY_ALIASES = (
    ("!", "1"), ("@", "2"), ("#", "3"), ("$", "4"), ("%", "5"), ("^", "6"), ("&", "7"), ("*", "8"), ("(", "9"),
    (")", "0"), ("_", "-"), ("+", "="), ("{", "["), ("}", "]"), (":", ";"), ('"', "'"), ("<", ","), (">", "."),
    ("?", "/"), ("ı", "i"), ("ğ", "["), ("ü", "]"), ("ş", ";"), ("ö", ","), ("ç", "."),
)
_KEY_COLUMNS = 16

_KEY_POSITIONS: Dict[int, int] = {}
for _row_index, _row in enumerate(_KEYBOARD_ROWS):
    for _column, _key in enumerate(_row):
        _KEY_POSITIONS[ord(_key)] = _row_index * _KEY_COLUMNS + _column
for _alias, _key in _KEY_ALIASES:
    _KEY_POSITIONS[ord(_alias)] = _KEY_POSITIONS[ord(_key)]


def key_position(lower_code_point: int) -> int:
    """Key position of a lower-cased symbol, or -1 when it is not on the modelled keyboard."""
    return _KEY_POSITIONS.get(lower_code_point, -1)


def unshift_keys(lower_code_points: Sequence[int]) -> List[int]:
    """Shifted symbols as their unshifted key (``!`` -> ``1``, ``@`` -> ``2``); other symbols unchanged."""
    out: List[int] = []
    for cp in lower_code_points:
        position = _KEY_POSITIONS.get(cp)
        out.append(cp if position is None else ord(_KEYBOARD_ROWS[position // _KEY_COLUMNS][position % _KEY_COLUMNS]))
    return out


def keys_are_adjacent(a: int, b: int) -> bool:
    """True for two different keys that touch: neighbours in a row, or on adjacent rows (staggered)."""
    if a < 0 or b < 0 or a == b:
        return False
    row_a, column_a = divmod(a, _KEY_COLUMNS)
    row_b, column_b = divmod(b, _KEY_COLUMNS)
    if row_a == row_b:
        return abs(column_a - column_b) == 1
    # Alt sıradaki tuş yarım tuş sağa kayıktır: (r, c) ile (r + 1, c - 1) ve (r + 1, c) komşudur.
    if row_b == row_a + 1:
        return column_b == column_a or column_b == column_a - 1
    if row_a == row_b + 1:
        return column_a == column_b or column_a == column_b - 1
    return False


def keyboard_walk_statistics(lower_code_points: Sequence[int]) -> Tuple[int, int, int]:
    """
    Returns (transitions between touching keys, longest stretch of symbols in which every step
    goes to a touching key, largest number of symbols that lie on one letter row; the digit row
    does not count).
    """
    adjacent_transitions = 0
    longest_walk = 1 if lower_code_points else 0
    current = 1
    previous = -1
    per_row = [0] * len(_KEYBOARD_ROWS)
    for index, cp in enumerate(lower_code_points):
        position = _KEY_POSITIONS.get(cp, -1)
        if position >= _KEY_COLUMNS:
            per_row[position // _KEY_COLUMNS] += 1
        if index > 0 and keys_are_adjacent(previous, position):
            adjacent_transitions += 1
            current += 1
            if current > longest_walk:
                longest_walk = current
        else:
            current = 1
        previous = position
    return adjacent_transitions, longest_walk, max(per_row)
