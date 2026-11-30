"""
Shared, linear-time heuristics for judging secrets and passwords.

Everything here works on lists of Unicode code points and on explicit code point
ranges, never on engine-specific regular expression classes, so the TypeScript and
Python implementations classify every input identically.
"""

import math
from typing import Dict, FrozenSet, Iterable, List, Mapping, Sequence, Tuple

# Each character appears at most once per sequence, so a position lookup is unambiguous.
_SEQUENCE_SOURCES: Tuple[Tuple[str, str], ...] = (
    ("alphabet", "abcdefghijklmnopqrstuvwxyz"),
    ("digits", "0123456789"),
    ("keyboard", "qwertyuiop"),
    ("keyboard", "asdfghjkl"),
    ("keyboard", "zxcvbnm"),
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
    return round(entropy, 4)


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


# A word lookup is (words, distinct word lengths in ascending order).
WordLookup = Tuple[FrozenSet[str], Tuple[int, ...]]


def build_word_lookup(words: Iterable[str]) -> WordLookup:
    word_set = frozenset(words)
    return word_set, tuple(sorted({len(word) for word in word_set}))


def word_coverage(text: str, lookup: WordLookup) -> int:
    """
    Largest number of positions that non-overlapping words of the lookup can cover.
    Linear in the input for a fixed word list.
    """
    words, lengths = lookup
    n = len(text)
    best = [0] * (n + 1)
    for i in range(n):
        if best[i] > best[i + 1]:
            best[i + 1] = best[i]
        for length in lengths:
            if i + length > n:
                break
            if best[i] + length > best[i + length] and text[i:i + length] in words:
                best[i + length] = best[i] + length
    return best[n]
