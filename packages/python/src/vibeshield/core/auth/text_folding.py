"""
Character classification and folding from frozen Unicode tables.

Nothing here asks the Python runtime what a character is: the tables in
``unicode_tables.py`` are identical to the ones the TypeScript package ships, so both
implementations agree on every code point whatever Unicode version their runtime has.
A character outside the tables is an "other" character in both.
"""

from bisect import bisect_right
from typing import Dict, List, Sequence, Tuple

from .unicode_tables import DIGIT_ZEROS, FOLD_PAIRS, LOWER_PAIRS, LOWER_RANGES, STRIP_RANGES, UPPER_RANGES


def _parse_ranges(table: str) -> Tuple[List[int], List[int]]:
    starts: List[int] = []
    ends: List[int] = []
    for token in table.split():
        start, _, end = token.partition("-")
        starts.append(int(start, 16))
        ends.append(int(end or start, 16))
    return starts, ends


def _in_ranges(ranges: Tuple[List[int], List[int]], cp: int) -> bool:
    starts, ends = ranges
    index = bisect_right(starts, cp) - 1
    return index >= 0 and cp <= ends[index]


_STRIP = _parse_ranges(STRIP_RANGES)
_UPPER = _parse_ranges(UPPER_RANGES)
_LOWER = _parse_ranges(LOWER_RANGES)
_DIGIT_ZERO_LIST = [int(token, 16) for token in DIGIT_ZEROS.split()]
# Her onluk rakam bloğu [sıfır, sıfır + 9] aralığıdır.
_DIGITS = (_DIGIT_ZERO_LIST, [zero + 9 for zero in _DIGIT_ZERO_LIST])

_FOLDS: Dict[int, str] = {}
for _token in FOLD_PAIRS.split():
    _cp, _, _replacement = _token.partition(":")
    _FOLDS[int(_cp, 16)] = _replacement
_LOWER_MAP: Dict[int, int] = {}
for _token in LOWER_PAIRS.split():
    _cp, _, _lower = _token.partition(":")
    _LOWER_MAP[int(_cp, 16)] = int(_lower, 16)

_ASCII_LOWER = {code: code + 0x20 for code in range(0x41, 0x5B)}


def decimal_digit_value(cp: int) -> int:
    """Value 0..9 of a decimal digit of any script, or -1."""
    if 0x30 <= cp <= 0x39:
        return cp - 0x30
    if cp < 0x80:
        return -1
    index = bisect_right(_DIGIT_ZERO_LIST, cp) - 1
    if index >= 0 and cp <= _DIGIT_ZERO_LIST[index] + 9:
        return cp - _DIGIT_ZERO_LIST[index]
    return -1


def classify_code_point(cp: int) -> str:
    """One of ``upper``, ``lower``, ``digit``, ``mark``, ``other``."""
    if cp < 0x80:
        if 0x61 <= cp <= 0x7A:
            return "lower"
        if 0x41 <= cp <= 0x5A:
            return "upper"
        if 0x30 <= cp <= 0x39:
            return "digit"
        return "other"
    if _in_ranges(_STRIP, cp):
        return "mark"
    if _in_ranges(_DIGITS, cp):
        return "digit"
    if _in_ranges(_UPPER, cp):
        return "upper"
    if _in_ranges(_LOWER, cp):
        return "lower"
    return "other"


def is_ignorable(cp: int) -> bool:
    """True for combining marks and invisible format characters (zero-width space, joiners, ...)."""
    return cp >= 0x80 and _in_ranges(_STRIP, cp)


def lower_code_point(cp: int) -> int:
    """Lower case of one code point: ASCII and the frozen table; everything else unchanged."""
    if 0x41 <= cp <= 0x5A:
        return cp + 0x20
    if cp < 0x80:
        return cp
    return _LOWER_MAP.get(cp, cp)


def skeleton_of(code_points: Sequence[int]) -> List[str]:
    """
    The comparison form of a text, one character per element:
    marks and format characters removed, digits of every script as 0-9, accented, wide and
    compatibility letters as their ASCII letters, everything lower-cased (Turkish I/İ/ı all
    become "i"). ``Pássword``, ``Ｐａｓｓｗｏｒｄ`` and ``pa<zero width space>ssword`` all give ``password``.
    """
    out: List[str] = []
    for cp in code_points:
        if cp < 0x80:
            out.append(chr(cp + 0x20 if 0x41 <= cp <= 0x5A else cp))
            continue
        if _in_ranges(_STRIP, cp):
            continue
        if 0xD800 <= cp <= 0xDFFF:
            # Eşleşmemiş vekil: JS alt dizgi araması kod birimiyle, Python kod noktasıyla çalışır; ikisi de U+FFFD görür.
            out.append("\ufffd")
            continue
        digit = decimal_digit_value(cp)
        if digit >= 0:
            out.append(chr(0x30 + digit))
            continue
        folded = _FOLDS.get(cp)
        if folded is not None:
            out.extend(folded.translate(_ASCII_LOWER))
            continue
        out.append(chr(_LOWER_MAP.get(cp, cp)))
    return out


def is_skeleton_letter(ch: str) -> bool:
    return "a" <= ch <= "z" or ord(ch) > 0x7F


def is_skeleton_digit(ch: str) -> bool:
    return "0" <= ch <= "9"


def is_skeleton_alphanumeric(ch: str) -> bool:
    return "a" <= ch <= "z" or "0" <= ch <= "9" or ord(ch) > 0x7F


def join_spelled_out(chars: Sequence[str]) -> List[str]:
    """
    Joins spelled-out text: ``p.a.s.s.w.o.r.d.1`` becomes ``password1``. A separator is dropped when
    it stands alone between two letters or digits and the same separator follows two
    positions later; at least two separators in a row are needed (``a-b`` stays as it is).
    """
    n = len(chars)
    drop = [False] * n

    def joinable(i: int) -> bool:
        return (
            0 < i < n - 1
            and not is_skeleton_alphanumeric(chars[i])
            and is_skeleton_alphanumeric(chars[i - 1])
            and is_skeleton_alphanumeric(chars[i + 1])
        )

    i = 1
    while i < n:
        if not joinable(i):
            i += 1
            continue
        last = i
        # Aynı ayırıcı yinelenmelidir; "p@s$w" gibi leet yazımı harf harf yazım değildir.
        while joinable(last + 2) and chars[last + 2] == chars[i]:
            last += 2
        if last > i:
            for j in range(i, last + 1, 2):
                drop[j] = True
        i = last + 1
    return [ch for index, ch in enumerate(chars) if not drop[index]]
