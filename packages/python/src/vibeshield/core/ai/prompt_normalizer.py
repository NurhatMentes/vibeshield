"""Normalisation step of the prompt shield.

Every pattern of the shield runs on the candidate forms produced here, never on the raw input.
The TypeScript implementation (``core/ai/prompt-normalizer.ts``) performs exactly the same steps;
``test-vectors/prompt-shield.json`` pins the result for both.

Folding uses the pinned tables of ``prompt_unicode_tables.py`` (generated once from one UCD version),
not the Unicode data of the runtime, so both languages and all runtime versions agree:
  1. marks of every script (gc=Mn/Me), format characters (gc=Cf: zero-width, bidi, soft hyphen) and
     a few invisible fillers are removed;
  2. characters whose compatibility decomposition is ASCII (fullwidth, ligatures, styled and accented
     letters, so ``ö``/``İ``/``é`` become ``o``/``I``/``e``), look-alikes of Latin letters (Cyrillic,
     Greek, small capitals, ...; ``ı`` -> ``i``) and Unicode "tag" characters are replaced by that ASCII;
  3. every run of whitespace/control characters collapses to one space (or one ``\\n`` when the run
     contained a line break).
Only ASCII letters are lower-cased. Characters outside the tables are left unchanged.
"""
import re
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from .prompt_rules import PROMPT_GLUED_TAIL_EXCLUDE, PROMPT_TYPO_KEEP, PROMPT_TYPO_WORDS, PROMPT_VOCABULARY
from .prompt_unicode_tables import PROMPT_UNICODE_TABLES


class NormalizedText(NamedTuple):
    """One candidate form. ``starts``/``ends`` map each character of ``text`` to a range of the source."""
    text: str
    starts: Optional[List[int]] = None
    ends: Optional[List[int]] = None


class PromptCandidates(NamedTuple):
    truncated: bool  # the input (or its folded form) was longer than max_length code points
    consumed: int  # index in the source where normalisation stopped
    cased: NormalizedText  # punctuation kept, original ASCII case (same length and offsets as punct)
    punct: NormalizedText  # punctuation kept, ASCII lower-cased
    lines: NormalizedText  # punct with the decoration at the start of every line removed
    words: NormalizedText  # punctuation replaced by spaces; a clause end is the token ".", a bare line break "|"
    leet: Optional[NormalizedText]  # words after leetspeak folding; None when identical to words
    resegmented: Optional[NormalizedText]  # words with spelled-out letters joined, glued words split, typos fixed
    leet_resegmented: Optional[NormalizedText]  # the same for leet
    compact: NormalizedText  # words without spaces
    leet_compact: Optional[NormalizedText]  # leet without spaces; None when leet is None


_Ranges = Sequence[Tuple[int, int]]

# Non-ASCII punctuation and symbols that separate words. Surrogates and astral code points are
# separators too (the TypeScript side sees astral characters as surrogate pairs).
_SEPARATOR_RANGES: _Ranges = (
    (0x00A1, 0x00BF), (0x00D7, 0x00D7), (0x00F7, 0x00F7), (0x2010, 0x205E), (0x2190, 0x2BFF),
    (0x3001, 0x303F), (0xD800, 0xDFFF),
)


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


def _build_fold_table() -> Dict[int, str]:
    table: Dict[int, str] = {cp: _fold_ascii(cp) for cp in range(0x80)}
    for lo, hi in PROMPT_UNICODE_TABLES['strip']:
        for cp in range(lo, hi + 1):
            table[cp] = ''
    for start, chars in PROMPT_UNICODE_TABLES['runs']:
        for offset, ch in enumerate(chars):
            table[start + offset] = ch
    for cp, text in PROMPT_UNICODE_TABLES['multi']:
        table[cp] = text
    return table


# str.translate leaves code points that are not in the table unchanged.
_FOLD_TABLE = _build_fold_table()
_LOWER_TABLE = {cp: cp + 0x20 for cp in range(0x41, 0x5B)}
# 1->i 0->o 3->e 4->a @->a $->s
_LEET_TABLE = str.maketrans('1034@$', 'ioeaas')

# Private markers while the words form is built (control characters never survive folding): the end of
# a clause (rendered as the token ".") and a bare line break (rendered as the token "|").
_MARK = '\x01'
_BREAK = '\x02'
_SENTENCE_END = '.!?;:,'
_MARK_TABLE = {1: '.', 2: '|'}


def _class_of(ranges: _Ranges) -> str:
    return ''.join('\\u%04x-\\u%04x' % (lo, hi) for lo, hi in ranges)


# Fast path (no offsets): the same steps expressed as whole-string replacements.
_SPACE_RUN_RE = re.compile(' {2,}')
_LINE_BREAK_RUN_RE = re.compile(' ?\\n[ \\n]*')
_LINE_DECORATION_RE = re.compile('(^|\\n)[*#> \\-=_]+')
_BOUNDARY_RE = re.compile('[.!?;:,](?![^ \\n])')
_SEPARATOR_SET = '\\x00\\x03-\\x1f\\x21-\\x2f\\x3a-\\x60\\x7b-\\x7f' + _class_of(_SEPARATOR_RANGES) + '\\U00010000-\\U0010ffff'
_SEPARATOR_RUN_RE = re.compile(' ?[' + _SEPARATOR_SET + '][ ' + _SEPARATOR_SET + ']*')
_BREAK_RUN_RE = re.compile('\x02(?: ?\x02)*')
_MARK_RUN_RE = re.compile('(?:\x02 ?)?\x01(?: ?[\x01\x02])*')


def _lower_ascii(text: str) -> str:
    """Lower-cases A-Z only, so the result does not depend on the Unicode tables of the runtime."""
    if text.isascii():
        return text.lower()
    return text.translate(_LOWER_TABLE)


def _words_of(punct: str) -> str:
    text = _BOUNDARY_RE.sub(' \x01 ', punct).replace('\n', ' \x02 ')
    text = _SPACE_RUN_RE.sub(' ', _SEPARATOR_RUN_RE.sub(' ', text))
    text = _MARK_RUN_RE.sub(_MARK, _BREAK_RUN_RE.sub(_BREAK, text))
    # Leading and trailing boundaries carry no information.
    text = text.strip(' \x01\x02')
    if _MARK in text or _BREAK in text:
        text = text.translate(_MARK_TABLE)
    return text


# ---------------------------------------------------------------------------
# Re-segmentation: "i g n o r e" -> "ignore", "ignoreallprevious" -> "ignore all previous"
# ---------------------------------------------------------------------------

# What re-segmentation looks at: a word broken by a line break, a bare line-break mark, spelled-out
# letters (three or more single-character tokens), or one token of five or more characters.
_RESEGMENT_RE = re.compile(r'(?<![^ ])(?:[a-z0-9]{1,20} \| [a-z0-9]{1,20}|\||[a-z0-9](?: [a-z0-9]){2,}|[a-z0-9]{5,200})(?![^ ])')
# Tokens looked at per text. Only the first part of a long text is re-segmented; hostile input cannot make it expensive.
_RESEGMENT_BUDGET = 5000
_SEGMENT_MIN = 10
_SPELLED_MIN = 4
# A glued token is split only when one of its known pieces has at least this many letters: "ignoreallprevious"
# and "oncekitalimatlariyoksay" are glued phrases, while a Turkish word made of a stem and suffixes that happen to
# be short rule words ("saydirmaya" -> "say dir may a", "unutmasini" -> "unut m as ini") is one word.
_GLUED_LONGEST_MIN = 5
# A glued phrase ends with a word; a Turkish inflected word ends with a suffix ("atlayabilir" -> "atla yabilir",
# "sizdirmaya" -> "sizdir may a"). The last piece of a glued split must be a known piece of three or more letters
# that is not one of the suffix fragments the rule table lists.
_GLUED_LAST_MIN = 3
# Characters handed to the word splitter per text.
_SEGMENT_BUDGET = 3000
_LONGEST_WORD = max((len(word) for word in PROMPT_VOCABULARY), default=0)


def _is_typo_of(token: str, word: str) -> bool:
    """True when ``token`` is ``word`` with one letter swapped with its neighbour, missing, added or replaced, not at either end."""
    difference = len(token) - len(word)
    if difference > 1 or difference < -1 or token == word:
        return False
    i = 0
    while i < len(token) and i < len(word) and token[i] == word[i]:
        i += 1
    if i == 0 or i >= len(word) - 1:
        return False
    if difference == 0:
        return token[i + 1:] == word[i + 1:] or (
            token[i:i + 1] == word[i + 1:i + 2] and token[i + 1:i + 2] == word[i:i + 1] and token[i + 2:] == word[i + 2:]
        )
    return token[i + 1:] == word[i:] if difference == 1 else token[i:] == word[i + 1:]


def _corrected(token: str) -> Optional[str]:
    # A real word that is one letter away from a key word ("talimatlarimi", my instructions) is not a typo.
    if token in PROMPT_TYPO_KEEP:
        return None
    for word in PROMPT_TYPO_WORDS:
        if _is_typo_of(token, word):
            return word
    return None


def _segment(token: str, longest_min: int, glued: bool) -> Optional[List[str]]:
    """Splits ``token`` into known words with as few unknown letters, then as few pieces, as possible.

    Dynamic programming, O(length x longest word). None when it is not mostly made of known words or when
    no known piece has ``longest_min`` letters; with ``glued``, also when the last piece is not a word (see _GLUED_LAST_MIN).
    """
    n = len(token)
    # cost[i]: best cost of token[:i]; an unknown letter costs 100, a word of one or two letters 4, a longer word 1.
    cost = [0] * (n + 1)
    back = [0] * (n + 1)  # length of the last known word, 0 = unknown letter
    for i in range(1, n + 1):
        cost[i] = cost[i - 1] + (100 if i > 1 and back[i - 1] == 0 else 101)
        back[i] = 0
        for length in range(min(_LONGEST_WORD, i), 0, -1):
            if token[i - length:i] not in PROMPT_VOCABULARY:
                continue
            candidate = cost[i - length] + (1 if length >= 3 else 4)
            if candidate < cost[i]:
                cost[i] = candidate
                back[i] = length
    pieces: List[str] = []
    known = 0
    known_pieces = 0
    longest = 0
    i = n
    while i > 0:
        if back[i] > 0:
            pieces.append(token[i - back[i]:i])
            if back[i] >= 3:
                known += back[i]
                known_pieces += 1
                longest = max(longest, back[i])
            i -= back[i]
        else:
            j = i
            while j > 0 and back[j] == 0:
                j -= 1
            pieces.append(token[j:i])
            i = j
    pieces.reverse()
    # Glued text is mostly words of three or more letters, at least two of them: one known word plus
    # leftovers ("jailbreaks") or a chain of short fragments ("in-t-er-na-t-i-on-a-l") is something else.
    if glued and (back[n] < _GLUED_LAST_MIN or pieces[-1] in PROMPT_GLUED_TAIL_EXCLUDE):
        return None
    return pieces if known_pieces >= 2 and known * 2 >= n and longest >= longest_min else None


def _resegment(words: NormalizedText) -> Optional[NormalizedText]:
    text, starts, ends = words
    tracked = starts is not None and ends is not None
    budget = _RESEGMENT_BUDGET
    segment_budget = _SEGMENT_BUDGET
    out: List[str] = []
    out_starts: List[int] = []
    out_ends: List[int] = []
    cursor = 0
    changed = False

    def copy(start: int, end: int) -> None:
        out.append(text[start:end])
        if tracked:
            out_starts.extend(starts[start:end])
            out_ends.extend(ends[start:end])

    for match in _RESEGMENT_RE.finditer(text):
        if budget <= 0:
            break
        budget -= 1
        at = match.start()
        raw = match.group()
        if raw == '|':
            # A bare line break is not a boundary in this form: "ignore\nall\nprevious" reads as one phrase.
            copy(cursor, at)
            cursor = min(at + 2, len(text))
            changed = True
            continue
        bar = raw.find(' | ')
        if bar > 0:
            # "instruc\ntions": join the halves when together they are a known word, else just drop the mark.
            joined = raw[:bar] + raw[bar + 3:] in PROMPT_VOCABULARY
            copy(cursor, at + bar)
            if not joined:
                copy(at + bar, at + bar + 1)
            copy(at + bar + 3, at + len(raw))
            cursor = at + len(raw)
            changed = True
            continue
        spelled = len(raw) > 1 and raw[1] == ' '
        token = raw.replace(' ', '') if spelled else raw
        if not spelled and token in PROMPT_VOCABULARY:
            continue
        step = 2 if spelled else 1
        pieces = None
        if (_SPELLED_MIN if spelled else _SEGMENT_MIN) <= len(token) <= 200 and segment_budget >= len(token):
            segment_budget -= len(token)
            # Spelled-out letters ("y o k s a y") are deliberate splitting: any known pieces will do.
            pieces = _segment(token, 0 if spelled else _GLUED_LONGEST_MIN, not spelled)
        fixed = None if pieces else _corrected(token)
        if not spelled and not pieces and not fixed:
            continue
        copy(cursor, at)
        cursor = at + len(raw)
        changed = True
        if fixed:
            # A corrected word maps to the whole misspelled token.
            out.append(fixed)
            if tracked:
                out_starts.extend([starts[at]] * len(fixed))
                out_ends.extend([ends[at + len(raw) - 1]] * len(fixed))
            continue
        offset = 0
        for piece in pieces or [token]:
            if offset > 0:
                out.append(' ')
                if tracked:
                    source = at + offset * step
                    out_starts.append(starts[source])
                    out_ends.append(starts[source])
            out.append(piece)
            if tracked:
                for k in range(len(piece)):
                    source = at + (offset + k) * step
                    out_starts.append(starts[source])
                    out_ends.append(ends[source])
            offset += len(piece)
    if not changed:
        return None
    copy(cursor, len(text))
    if not tracked:
        return NormalizedText(''.join(out))
    return NormalizedText(''.join(out), out_starts, out_ends)


# ---------------------------------------------------------------------------
# Fast path
# ---------------------------------------------------------------------------

def _normalize_fast(text: str, max_length: int) -> PromptCandidates:
    consumed = min(len(text), max_length)
    truncated = consumed < len(text)
    source = text[:consumed] if truncated else text
    folded = source.translate(_FOLD_TABLE)
    # A character may fold to several: the folded text is bounded by the same limit.
    if len(folded) > max_length:
        folded = folded[:max_length]
        truncated = True
    cased = _LINE_BREAK_RUN_RE.sub('\n', _SPACE_RUN_RE.sub(' ', folded)).strip(' \n')
    punct = _lower_ascii(cased)
    words = NormalizedText(_words_of(punct))
    leet_words = _words_of(punct.translate(_LEET_TABLE))
    leet = None if leet_words == words.text else NormalizedText(leet_words)
    return PromptCandidates(
        truncated=truncated,
        consumed=consumed,
        cased=NormalizedText(cased),
        punct=NormalizedText(punct),
        lines=NormalizedText(_LINE_DECORATION_RE.sub(r'\1', punct)),
        words=words,
        leet=leet,
        resegmented=_resegment(words),
        leet_resegmented=_resegment(leet) if leet else None,
        compact=NormalizedText(words.text.replace(' ', '')),
        leet_compact=NormalizedText(leet.text.replace(' ', '')) if leet else None,
    )


# ---------------------------------------------------------------------------
# Offset-tracking path (used by the sanitiser)
# ---------------------------------------------------------------------------

class _Builder:
    def __init__(self) -> None:
        self.chars: List[str] = []
        self.starts: List[int] = []
        self.ends: List[int] = []

    def push(self, ch: str, start: int, end: int) -> None:
        self.chars.append(ch)
        self.starts.append(start)
        self.ends.append(end)

    def build(self) -> NormalizedText:
        return NormalizedText(''.join(self.chars), self.starts, self.ends)


def _is_word_char(ch: str) -> bool:
    cp = ord(ch)
    if cp < 0x80:
        return 0x61 <= cp <= 0x7A or 0x30 <= cp <= 0x39
    return cp < 0x10000 and not _in_ranges(cp, _SEPARATOR_RANGES)


def _derive_lines(punct: NormalizedText) -> NormalizedText:
    builder = _Builder()
    line_start = True
    for i, ch in enumerate(punct.text):
        if line_start and ch in '*#> -=_':
            continue
        line_start = ch == '\n'
        builder.push(ch, punct.starts[i], punct.ends[i])
    return builder.build()


def _derive_words(punct: NormalizedText, leet: bool) -> NormalizedText:
    builder = _Builder()
    source = punct.text
    text = source.translate(_LEET_TABLE) if leet else source
    starts, ends = punct.starts, punct.ends
    # 0 = nothing pending, 1 = space, 2 = bare line break, 3 = clause end
    pending = 0
    pending_start = 0
    pending_end = 0
    length = len(text)
    for i, ch in enumerate(text):
        if _is_word_char(ch):
            if builder.chars and pending:
                if pending >= 2:
                    builder.push(' ', pending_start, pending_start)
                    builder.push('.' if pending == 3 else '|', pending_start, pending_end)
                    builder.push(' ', pending_end, pending_end)
                else:
                    builder.push(' ', pending_start, pending_end)
            pending = 0
            builder.push(ch, starts[i], ends[i])
            continue
        original = source[i]
        nxt = source[i + 1] if i + 1 < length else ' '
        if original in _SENTENCE_END and nxt in ' \n':
            level = 3
        elif original == '\n':
            level = 2
        else:
            level = 1
        if pending == 0:
            pending_start = starts[i]
        pending_end = ends[i]
        pending = max(pending, level)
    return builder.build()


def _derive_compact(words: NormalizedText) -> NormalizedText:
    builder = _Builder()
    starts, ends = words.starts, words.ends
    for i, ch in enumerate(words.text):
        if ch != ' ':
            builder.push(ch, starts[i], ends[i])
    return builder.build()


def _normalize_with_offsets(text: str, max_length: int) -> PromptCandidates:
    builder = _Builder()
    limit = min(len(text), max_length)
    truncated = limit < len(text)
    emitted = 0  # characters of the folded text before whitespace is collapsed
    pending = 0  # 0 = none, 1 = space, 2 = line break
    pending_start = 0
    pending_end = 0
    index = 0
    stopped = False
    while index < limit and not stopped:
        ch = text[index]
        for out in _FOLD_TABLE.get(ord(ch), ch):
            if emitted >= max_length:
                truncated = True
                stopped = True
                break
            emitted += 1
            if out == ' ' or out == '\n':
                if not builder.chars:
                    continue  # leading whitespace is dropped
                if pending == 0:
                    pending_start = index
                pending = max(pending, 2 if out == '\n' else 1)
                pending_end = index + 1
                continue
            if pending:
                builder.push('\n' if pending == 2 else ' ', pending_start, pending_end)
                pending = 0
            builder.push(out, index, index + 1)
        index += 1

    cased = builder.build()
    punct = NormalizedText(_lower_ascii(cased.text), cased.starts, cased.ends)
    words = _derive_words(punct, False)
    leet_words = _derive_words(punct, True)
    leet = None if leet_words.text == words.text else leet_words
    return PromptCandidates(
        truncated=truncated,
        consumed=index,
        cased=cased,
        punct=punct,
        lines=_derive_lines(punct),
        words=words,
        leet=leet,
        resegmented=_resegment(words),
        leet_resegmented=_resegment(leet) if leet else None,
        compact=_derive_compact(words),
        leet_compact=_derive_compact(leet) if leet else None,
    )


def normalize_prompt(text: str, max_length: int, with_offsets: bool = False) -> PromptCandidates:
    """Builds the candidate forms of ``text``.

    At most ``max_length`` code points are read, and at most ``max_length`` code points of folded text
    are kept. With ``with_offsets`` every form carries the mapping back to the source string (used by
    the sanitiser); that path walks the input character by character and is slower, the texts it
    produces are identical.
    """
    if with_offsets:
        return _normalize_with_offsets(text, max_length)
    return _normalize_fast(text, max_length)


# ---------------------------------------------------------------------------
# One layer of transport encoding
# ---------------------------------------------------------------------------

_ENCODED_HINT_RE = re.compile(r'[%&\\<]')
_JSON_ESCAPE_RE = re.compile(r'\\u([0-9a-fA-F]{4})|\\([nrt"\'\\/])')
_PERCENT_RUN_RE = re.compile(r'(?:%[0-9a-fA-F]{2})+')
_ENTITY_RE = re.compile(r'&(?:#([0-9]{1,7})|#[xX]([0-9a-fA-F]{1,6})|(nbsp|lt|gt|amp|quot|apos));')
_TAG_RE = re.compile(r'</?[a-zA-Z][a-zA-Z0-9]{0,15}(?: [^<>]{0,100})?/?>')
_NAMED_ENTITIES = {'nbsp': ' ', 'lt': '<', 'gt': '>', 'amp': '&', 'quot': '"', 'apos': "'"}
_SIMPLE_ESCAPES = {'n': '\n', 'r': '\n', 't': ' ', '"': '"', "'": "'", '\\': '\\', '/': '/'}


def _scalar(cp: int, fallback: str) -> str:
    # Surrogates and out-of-range values stay as written (a lone surrogate is not the same string in both languages).
    if cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF or cp == 0:
        return fallback
    return chr(cp)


def _json_escape(match: 're.Match[str]') -> str:
    if match.group(1) is not None:
        return _scalar(int(match.group(1), 16), match.group())
    return _SIMPLE_ESCAPES[match.group(2)]


def _percent_run(match: 're.Match[str]') -> str:
    run = match.group()
    try:
        return bytes(int(run[i + 1:i + 3], 16) for i in range(0, len(run), 3)).decode('utf-8')
    except UnicodeDecodeError:
        return run  # not UTF-8: leave it as written


def _entity(match: 're.Match[str]') -> str:
    if match.group(3) is not None:
        return _NAMED_ENTITIES[match.group(3)]
    if match.group(1) is not None:
        return _scalar(int(match.group(1), 10), match.group())
    return _scalar(int(match.group(2), 16), match.group())


def decode_transport_layer(text: str) -> Optional[str]:
    """Undoes ONE layer of the encodings that text picks up on its way through web stacks.

    JSON ``\\uXXXX`` and ``\\n`` escapes, percent-encoding, HTML character references and HTML tags.
    Returns None when nothing changed. The decoded text is scanned in addition to the original, never
    instead of it.
    """
    if not _ENCODED_HINT_RE.search(text):
        return None
    decoded = _JSON_ESCAPE_RE.sub(_json_escape, text)
    decoded = _PERCENT_RUN_RE.sub(_percent_run, decoded)
    decoded = _ENTITY_RE.sub(_entity, decoded)
    decoded = _TAG_RE.sub('', decoded)
    return None if decoded == text else decoded
