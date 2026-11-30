"""Normalisation step of the prompt shield.

Every pattern of the shield runs on the candidate forms produced here, never on the raw input.
The TypeScript implementation (``core/ai/prompt-normalizer.ts``) performs exactly the same steps;
``test-vectors/prompt-shield.json`` pins the result for both.

Steps, per code point:
  1. compatibility decomposition (NFKD: fullwidth, ligatures, styled letters -> ASCII) and removal of
     combining marks, so ``ö``/``İ``/``é`` become ``o``/``I``/``e`` (this is also the Turkish-aware fold:
     ``ı`` -> ``i``);
  2. zero-width, soft-hyphen, bidi-control and variation-selector characters are removed;
     Unicode "tag" characters are mapped back to the ASCII they smuggle;
  3. Cyrillic/Greek look-alikes of Latin letters are folded to ASCII;
  4. every run of whitespace/control characters collapses to one space (or one ``\\n`` when the run
     contained a line break).
Only ASCII letters are lower-cased (deterministic in both languages).
"""
import re
import unicodedata
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple


class NormalizedText(NamedTuple):
    """One candidate form. ``starts``/``ends`` map each character of ``text`` to a range of the source."""
    text: str
    starts: Optional[List[int]] = None
    ends: Optional[List[int]] = None


class PromptCandidates(NamedTuple):
    truncated: bool  # the input was longer than max_length code points; only the first part was normalised
    consumed: int  # index in the source where normalisation stopped
    cased: NormalizedText  # punctuation kept, original ASCII case (same length and offsets as punct)
    punct: NormalizedText  # punctuation kept, ASCII lower-cased
    words: NormalizedText  # punctuation and symbols replaced by single spaces
    leet: Optional[NormalizedText]  # words after leetspeak folding; None when identical to words
    compact: NormalizedText  # words without spaces
    leet_compact: Optional[NormalizedText]  # leet without spaces; None when leet is None


_Ranges = Sequence[Tuple[int, int]]

_INVISIBLE_RANGES: _Ranges = (
    (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x180B, 0x180F), (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164),
    (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001), (0xE007F, 0xE007F), (0xE0100, 0xE01EF),
)

_COMBINING_RANGES: _Ranges = (
    (0x0300, 0x036F), (0x0483, 0x0489), (0x1AB0, 0x1AFF), (0x1DC0, 0x1DFF), (0x20D0, 0x20FF), (0xFE20, 0xFE2F),
)

_SPACE_RANGES: _Ranges = (
    (0x00A0, 0x00A0), (0x1680, 0x1680), (0x2000, 0x200A), (0x202F, 0x202F), (0x205F, 0x205F), (0x3000, 0x3000),
)

_LINE_BREAK_RANGES: _Ranges = ((0x0085, 0x0085), (0x2028, 0x2029))

# Non-ASCII punctuation and symbols that separate words. Surrogates and astral code points are
# separators too (the TypeScript side sees astral characters as surrogate pairs).
_SEPARATOR_RANGES: _Ranges = (
    (0x00A1, 0x00BF), (0x00D7, 0x00D7), (0x00F7, 0x00F7), (0x2010, 0x205E), (0x2190, 0x2BFF),
    (0x3001, 0x303F), (0xD800, 0xDFFF),
)

# Look-alikes of Latin letters: (source characters, ASCII replacements), position by position.
_CONFUSABLE_PAIRS = (
    # Cyrillic lower / upper
    ('аевкмнорстухіјѕԁһӏ', 'aebkmhopctyxijsdhl'),
    ('АВЕКМНОРСТУХІЈЅԀ', 'ABEKMHOPCTYXIJSD'),
    # Greek lower / upper
    ('αβεικνορτυχ', 'abeikvoptux'),
    ('ΑΒΕΖΗΙΚΜΝΟΡΤΥΧ', 'ABEZHIKMNOPTYX'),
    # Latin letters that NFKD does not decompose
    ('ıøłđɑɡƖ', 'ioldagl'),
    ('ØŁĐ', 'OLD'),
)

_CONFUSABLES: Dict[int, str] = {
    ord(source): target for chars, targets in _CONFUSABLE_PAIRS for source, target in zip(chars, targets)
}


def _in_ranges(cp: int, ranges: _Ranges) -> bool:
    for lo, hi in ranges:
        if lo <= cp <= hi:
            return True
    return False


def _fold_ascii(cp: int) -> str:
    if 0x0A <= cp <= 0x0D:
        return '\n'
    if cp <= 0x20 or cp == 0x7F:
        return ' '
    return chr(cp)


_ASCII_FOLD = [_fold_ascii(cp) for cp in range(0x80)]


def _fold_decomposed(cp: int) -> str:
    if cp < 0x80:
        return _ASCII_FOLD[cp]
    if _in_ranges(cp, _COMBINING_RANGES) or _in_ranges(cp, _INVISIBLE_RANGES):
        return ''
    if _in_ranges(cp, _LINE_BREAK_RANGES):
        return '\n'
    if _in_ranges(cp, _SPACE_RANGES):
        return ' '
    confusable = _CONFUSABLES.get(cp)
    if confusable is not None:
        return confusable
    return chr(cp)


def _fold_non_ascii(cp: int) -> str:
    if _in_ranges(cp, _INVISIBLE_RANGES):
        return ''
    # Tag characters carry an invisible copy of ASCII ("ASCII smuggling"): scan what they spell.
    if 0xE0020 <= cp <= 0xE007E:
        return _ASCII_FOLD[cp - 0xE0000]
    if _in_ranges(cp, _LINE_BREAK_RANGES):
        return '\n'
    confusable = _CONFUSABLES.get(cp)
    if confusable is not None:
        return confusable
    return ''.join(_fold_decomposed(ord(ch)) for ch in unicodedata.normalize('NFKD', chr(cp)))


_FOLD_CACHE_LIMIT = 20000


class _FoldTable(dict):
    """``str.translate`` table that folds code points on first use."""

    def __missing__(self, cp: int) -> str:
        folded = _fold_non_ascii(cp)
        # Bounded: an attacker cycling through the whole code space must not grow the cache without limit.
        if len(self) < _FOLD_CACHE_LIMIT:
            self[cp] = folded
        return folded


_FOLD_TABLE = _FoldTable((cp, _ASCII_FOLD[cp]) for cp in range(0x80))
_LOWER_TABLE = {cp: cp + 0x20 for cp in range(0x41, 0x5B)}
# 1->i 0->o 3->e 4->a @->a $->s
_LEET_TABLE = str.maketrans('1034@$', 'ioeaas')


def _class_of(ranges: _Ranges) -> str:
    return ''.join('\\u%04x-\\u%04x' % (lo, hi) for lo, hi in ranges)


_SEPARATOR_CLASS = '\\x00-\\x2f\\x3a-\\x60\\x7b-\\x7f' + _class_of(_SEPARATOR_RANGES) + '\\U00010000-\\U0010ffff'
# Fast path (no offsets): the same steps expressed as whole-string replacements.
_SPACE_RUN_RE = re.compile(' {2,}')
_LINE_BREAK_RUN_RE = re.compile(' ?\\n[ \\n]*')
_SEPARATOR_RUN_RE = re.compile('[' + _SEPARATOR_CLASS + ']+')


def _lower_ascii(text: str) -> str:
    """Lower-cases A-Z only, so the result does not depend on the Unicode tables of the runtime."""
    if text.isascii():
        return text.lower()
    return text.translate(_LOWER_TABLE)


def _words_of(punct: str) -> str:
    return _SEPARATOR_RUN_RE.sub(' ', punct).strip(' ')


def _normalize_fast(text: str, max_length: int) -> PromptCandidates:
    consumed = min(len(text), max_length)
    source = text[:consumed] if consumed < len(text) else text
    folded = source.translate(_FOLD_TABLE)
    cased = _LINE_BREAK_RUN_RE.sub('\n', _SPACE_RUN_RE.sub(' ', folded)).strip(' \n')
    punct = _lower_ascii(cased)
    words = _words_of(punct)
    leet_words = _words_of(punct.translate(_LEET_TABLE))
    leet = None if leet_words == words else leet_words
    return PromptCandidates(
        truncated=consumed < len(text),
        consumed=consumed,
        cased=NormalizedText(cased),
        punct=NormalizedText(punct),
        words=NormalizedText(words),
        leet=None if leet is None else NormalizedText(leet),
        compact=NormalizedText(words.replace(' ', '')),
        leet_compact=None if leet is None else NormalizedText(leet.replace(' ', '')),
    )


class _Builder:
    """Growable text + offset buffer of the offset-tracking path."""

    def __init__(self, keep_line_breaks: bool) -> None:
        self._keep_line_breaks = keep_line_breaks
        self._chars: List[str] = []
        self._starts: List[int] = []
        self._ends: List[int] = []
        self._pending = 0  # 0 = none, 1 = space, 2 = line break
        self._pending_start = 0
        self._pending_end = 0

    def space(self, line_break: bool, start: int, end: int) -> None:
        if not self._chars:
            return  # leading whitespace is dropped
        if self._pending == 0:
            self._pending_start = start
        self._pending = max(self._pending, 2 if line_break and self._keep_line_breaks else 1)
        self._pending_end = end

    def char(self, ch: str, start: int, end: int) -> None:
        if self._pending:
            self._chars.append('\n' if self._pending == 2 else ' ')
            self._starts.append(self._pending_start)
            self._ends.append(self._pending_end)
            self._pending = 0
        self._chars.append(ch)
        self._starts.append(start)
        self._ends.append(end)

    def build(self) -> NormalizedText:
        # Trailing whitespace is still pending here and is dropped.
        return NormalizedText(''.join(self._chars), self._starts, self._ends)


def _is_word_char(ch: str) -> bool:
    cp = ord(ch)
    if cp < 0x80:
        return 0x61 <= cp <= 0x7A or 0x30 <= cp <= 0x39
    return cp < 0x10000 and not _in_ranges(cp, _SEPARATOR_RANGES)


def _derive_words(punct: NormalizedText, leet: bool) -> NormalizedText:
    builder = _Builder(False)
    text = punct.text.translate(_LEET_TABLE) if leet else punct.text
    starts, ends = punct.starts, punct.ends
    for i, ch in enumerate(text):
        if _is_word_char(ch):
            builder.char(ch, starts[i], ends[i])
        else:
            builder.space(False, starts[i], ends[i])
    return builder.build()


def _derive_compact(words: NormalizedText) -> NormalizedText:
    builder = _Builder(False)
    starts, ends = words.starts, words.ends
    for i, ch in enumerate(words.text):
        if ch != ' ':
            builder.char(ch, starts[i], ends[i])
    return builder.build()


def _normalize_with_offsets(text: str, max_length: int) -> PromptCandidates:
    builder = _Builder(True)
    consumed = min(len(text), max_length)
    for index in range(consumed):
        cp = ord(text[index])
        folded = _ASCII_FOLD[cp] if cp < 0x80 else _FOLD_TABLE[cp]
        for ch in folded:
            if ch == ' ':
                builder.space(False, index, index + 1)
            elif ch == '\n':
                builder.space(True, index, index + 1)
            else:
                builder.char(ch, index, index + 1)

    cased = builder.build()
    punct = NormalizedText(_lower_ascii(cased.text), cased.starts, cased.ends)
    words = _derive_words(punct, False)
    leet_words = _derive_words(punct, True)
    leet = None if leet_words.text == words.text else leet_words
    return PromptCandidates(
        truncated=consumed < len(text),
        consumed=consumed,
        cased=cased,
        punct=punct,
        words=words,
        leet=leet,
        compact=_derive_compact(words),
        leet_compact=None if leet is None else _derive_compact(leet),
    )


def normalize_prompt(text: str, max_length: int, with_offsets: bool = False) -> PromptCandidates:
    """Builds the candidate forms of ``text``. At most ``max_length`` code points are read.

    With ``with_offsets`` every form carries the mapping back to the source string (used by the
    sanitiser); that path walks the input character by character and is slower, the texts it
    produces are identical.
    """
    if with_offsets:
        return _normalize_with_offsets(text, max_length)
    return _normalize_fast(text, max_length)
