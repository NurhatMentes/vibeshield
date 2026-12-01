"""Lexer-level pre-pass shared by every static detector.

``lex_source`` classifies comments and string literals of JavaScript/TypeScript or Python source in
left-to-right passes and returns a view of the code in which comments and literal contents are blank.
``tokenize`` turns that view into identifier / number / punctuation / string tokens with line numbers,
columns and matched brackets. Both run in time linear in the input.

The lexer never calls a file clean because it lost its place. When a multi-line construct (template
literal, block comment, JSX text, triple-quoted string) is still open at the end of the input, its
opening offset is recorded in ``unterminated`` and lexing starts again, as code, on the line after
that opening. At most ``MAX_RECOVERIES`` restarts are made; what is left after the last one is blank.
The detectors turn every recorded offset into a ``scan-incomplete`` finding.

Known limits (kept on purpose; this is not a parser):

- JavaScript regex literals are told apart from division by the previous token. A slash after ``)``
  starts a regex only when the parenthesis closes an ``if`` / ``while`` / ``for`` / ``with`` head; after any
  other ``)`` and after ``]`` it is division. A slash without a closing slash on its line is division,
  and so is every later slash on that line.
- JSX is recognised by shape, not parsed: ``<Name`` in expression position whose ``</Name>`` occurs later
  in the file (or ``<>`` with a later ``</>``). Its text is blank, ``{...}`` inside it is code. A tag that
  is never closed is not treated as JSX; more than 64 distinct tag names are not tracked.
- A quote that is not closed on its line ends at the line break.
- Unicode escapes in identifiers (``\\u0065val``) are not decoded.
- Only ``\\n``, ``\\r\\n`` and ``\\r`` count as line breaks for line numbers (U+2028 / U+2029 end a ``//``
  comment but do not start a new line number).
- A construct that is closed by an unrelated later delimiter (a stray backtick in code that is not
  JSX, closed by the next template literal) cannot be noticed; the text in between is blank. For a
  template literal whose text spans lines, ``template_text_view`` builds a second view in which that text
  is lexed as code, so the detectors can report what it would hide (``scan-template-text``); two stray
  backticks on the same line still hide the code between them.

TypeScript tarafı (``source-lexer.ts``) bu dosyanın satır satır karşılığıdır; birini değiştiren diğerini de değiştirmeli.
"""
import re
from bisect import bisect_left
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

#: How often lexing restarts after a construct that ran to the end of the input.
MAX_RECOVERIES = 4
_MAX_JSX_TAG_NAMES = 64

_FRAME_CODE = 0  # code inside `${...}`, a JSX `{...}` or an f-string field
_FRAME_TEMPLATE = 1  # template literal text
_FRAME_JSX_TAG = 2  # `<Name ...` up to its `>`: code
_FRAME_JSX_TEXT = 3  # text between JSX tags
_FRAME_FSTRING = 4  # f-string text
_FRAME_FORMAT_SPEC = 5  # f-string format spec after `:`

_NOT_LINE_BREAK = re.compile(r"[^\r\n]")
_LINE_BREAK = re.compile(r"[\r\n]")
_JS_COMMENT_END = re.compile("[\r\n\u2028\u2029]")
_JS_CODE_NEXT = re.compile(r"[\"'`/{}()<>]")
_JS_TEMPLATE_NEXT = re.compile(r"[`\\$]")
_JSX_TEXT_NEXT = re.compile(r"[<{]")
_JSX_NAME = re.compile(r"[A-Za-z_$][A-Za-z0-9_$.:-]*")
_PY_CODE_NEXT = re.compile(r"[\"'#{}]")
_PY_FIELD_NEXT = re.compile(r"[\"'#{}()\[\]:]")
_PY_SPEC_NEXT = re.compile(r"[{}\r\n]")
_DQ_NEXT = re.compile(r"[\"\\\r\n]")
_SQ_NEXT = re.compile(r"['\\\r\n]")
_DQ_TRIPLE_NEXT = re.compile(r"[\"\\]")
_SQ_TRIPLE_NEXT = re.compile(r"['\\]")
_DQ_FSTRING_NEXT = re.compile(r"[\"\\{}\r\n]")
_SQ_FSTRING_NEXT = re.compile(r"['\\{}\r\n]")
_REGEX_NEXT = re.compile(r"[/\\\[\r\n]")
_REGEX_CLASS_NEXT = re.compile(r"[\]\\\r\n]")
_ALL_LINE_BREAKS = re.compile(r"\r\n|\r|\n")

#: Keywords after which a slash starts a regex literal and ``<`` can start a JSX element.
_EXPRESSION_KEYWORDS = frozenset((
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await", "default",
))
#: Keywords whose parenthesised head is followed by a statement, so a slash after it starts a regex literal.
_HEAD_KEYWORDS = frozenset(("if", "while", "for", "with"))
_SPACES = frozenset(" \t\n\v\f\r")
_ASCII_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_NAME_START = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$")
_PREFIX_LETTERS = frozenset("rRbBuUfFtT")
_INTERPOLATED_PREFIX = frozenset("fFtT")
_RAW_PREFIX = frozenset("rR")
_NO_EXPRESSION_AFTER = frozenset("]\"'`")


class TemplateText(NamedTuple):
    """Text of a template literal that spans lines: the runs of text outside ``${...}`` and escapes."""

    #: Offset of the opening backtick.
    open: int
    #: Offset of the closing backtick.
    close: int
    #: Flat ``[start, end)`` pairs of the text runs, in source order.
    segments: List[int]


class LexedSource(NamedTuple):
    source: str
    language: str
    #: Same length as ``source``; comments, literal contents and string prefixes are spaces, line breaks are kept.
    code: str
    #: Complete string literals without interpolation: offset of the opening delimiter -> (content start, content end, offset after the literal).
    strings: Dict[int, Tuple[int, int, int]]
    #: Offsets at which a multi-line construct opened that was still open at the end of the input.
    unterminated: List[int]
    #: Closed JavaScript template literals whose text contains a line break, in the order they closed.
    templates: List[TemplateText]


class _Frame:
    __slots__ = ("kind", "depth", "open", "plain", "quote", "triple", "raw", "name", "segments", "multiline")

    def __init__(self, kind: int, open_at: int) -> None:
        self.kind = kind
        self.depth = 0
        self.open = open_at
        self.plain = True
        self.quote = ""
        self.triple = False
        self.raw = False
        self.name = ""
        #: Template literal: ``[start, end)`` pairs of its text runs, and whether the text holds a line break.
        self.segments: List[int] = []
        self.multiline = False


_HAS_LINE_BREAK = re.compile(r"[\r\n]")


def _add_template_text(top: _Frame, text: str, start: int, end: int) -> None:
    """Adds the text run ``[start, end)`` to a template frame, joined to the previous run when they touch."""
    if end <= start:
        return
    segments = top.segments
    if segments and segments[-1] == start:
        segments[-1] = end
    else:
        segments.append(start)
        segments.append(end)
    if not top.multiline and _HAS_LINE_BREAK.search(text) is not None:
        top.multiline = True


def _blank(text: str) -> str:
    return _NOT_LINE_BREAK.sub(" ", text)


def _next_index(pattern: "re.Pattern[str]", text: str, start: int) -> int:
    match = pattern.search(text, start)
    return -1 if match is None else match.start()


def _line_end(text: str, start: int) -> int:
    index = _next_index(_LINE_BREAK, text, start)
    return len(text) if index < 0 else index


def _is_word(ch: str) -> bool:
    return ch in _ASCII_WORD or ch >= "\x80"


def _last_significant(text: str, start: int, end: int, previous: int) -> int:
    """Index of the last non-blank character in ``[start, end)``, or ``previous`` when the range is blank."""
    k = end - 1
    while k >= start and text[k] in _SPACES:
        k -= 1
    return k if k >= start else previous


def _word_ending_at(text: str, last: int) -> str:
    """The identifier that ends at ``last`` (at most 12 characters of it)."""
    start = last
    while start > 0 and last - start < 12 and _is_word(text[start - 1]):
        start -= 1
    return text[start:last + 1]


def _scan_quoted(text: str, start: int, quote: str) -> int:
    """Scans a one-line quoted string body. Returns the offset of the closing quote, or ``-(end + 1)`` when it is not closed."""
    pattern = _DQ_NEXT if quote == '"' else _SQ_NEXT
    n = len(text)
    p = start
    while True:
        k = _next_index(pattern, text, p)
        if k < 0:
            return -(n + 1)
        ch = text[k]
        if ch == quote:
            return k
        if ch != "\\":
            return -(k + 1)
        # Ters bölü sonraki karakteri (ya da \r\n çiftini) kapsar; satır devamı da böyle geçilir.
        p = k + 2
        if text[k + 1:k + 3] == "\r\n":
            p = k + 3
        if p > n:
            return -(n + 1)


def _scan_triple(text: str, start: int, quote: str) -> int:
    """Scans a triple-quoted body. Returns the offset of the closing delimiter or -1."""
    pattern = _DQ_TRIPLE_NEXT if quote == '"' else _SQ_TRIPLE_NEXT
    closing = quote * 3
    p = start
    while True:
        k = _next_index(pattern, text, p)
        if k < 0:
            return -1
        if text[k] == "\\":
            p = k + 2
        elif text.startswith(closing, k):
            return k
        else:
            p = k + 1


def _scan_regex(text: str, start: int) -> int:
    """Scans a regex literal body that starts after the opening slash. Returns the offset of the closing slash or -1."""
    p = start
    in_class = False
    while True:
        k = _next_index(_REGEX_CLASS_NEXT if in_class else _REGEX_NEXT, text, p)
        if k < 0:
            return -1
        ch = text[k]
        if ch == "\\":
            following = text[k + 1:k + 2]
            if following == "" or following == "\r" or following == "\n":
                return -1
            p = k + 2
        elif ch == "[":
            in_class = True
            p = k + 1
        elif ch == "]":
            in_class = False
            p = k + 1
        elif ch == "/":
            return k
        else:
            return -1


def _open_text_frame(frames: List[_Frame]) -> int:
    """Offset of the earliest multi-line text frame, or -1."""
    for item in frames:
        if item.kind == _FRAME_TEMPLATE or item.kind == _FRAME_JSX_TEXT or (item.kind == _FRAME_FSTRING and item.triple):
            return item.open
    return -1


def _earliest(a: int, b: int) -> int:
    if a < 0:
        return b
    if b < 0:
        return a
    return min(a, b)


def _lex_javascript_from(
    source: str, start: int, out: List[str], strings: Dict[int, Tuple[int, int, int]], templates: List[TemplateText]
) -> int:
    """One JavaScript pass over ``source[start:]``. Returns the offset of the construct that was still
    open at the end of the input, or -1."""
    n = len(source)
    frames: List[_Frame] = []
    # Açık her parantez için: bir if/while/for/with başlığı mı?
    parens: List[bool] = []
    closing_tags: Dict[str, int] = {}
    i = start
    last_sig = -1
    last_regex_end = -2
    head_close = -2
    no_regex_before = 0
    pending_open = -1

    def expression_start() -> bool:
        """True when an expression can start after the last significant character."""
        if last_sig < 0:
            return True
        if last_sig == last_regex_end:
            return False
        ch = source[last_sig]
        # ) ve ] ile tırnaklardan sonra gelen eğik çizgi bölmedir; if (...) gibi bir başlığı kapatan ) hariç.
        if ch == ")":
            return last_sig == head_close
        if ch in _NO_EXPRESSION_AFTER:
            return False
        if not _is_word(ch):
            return True
        return _word_ending_at(source, last_sig) in _EXPRESSION_KEYWORDS

    def closing_tag_after(name: str, position: int) -> bool:
        """True when ``</name>`` occurs after ``position``. Each name is searched over disjoint ranges, so this stays linear."""
        cached = closing_tags.get(name)
        if cached is not None and (cached < 0 or cached >= position):
            return cached >= 0
        if cached is None and len(closing_tags) >= _MAX_JSX_TAG_NAMES:
            return False
        found = source.find("</" + name + ">", position)
        closing_tags[name] = found
        return found >= 0

    if start == 0:
        first = 1 if source[:1] == "\ufeff" else 0
        if source.startswith("#!", first):
            i = _line_end(source, 0)
            out.append(_blank(source[:i]))

    while i < n:
        top = frames[-1] if frames else None

        if top is not None and top.kind == _FRAME_TEMPLATE:
            j = _next_index(_JS_TEMPLATE_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            run = source[i:j]
            out.append(_blank(run))
            _add_template_text(top, run, i, j)
            ch = source[j]
            if ch == "\\":
                e = min(n, j + 2)
                escaped = source[j:e]
                out.append(_blank(escaped))
                # Ters bölüyle sürdürülen satır da şablonu çok satırlı yapar.
                if not top.multiline and _HAS_LINE_BREAK.search(escaped) is not None:
                    top.multiline = True
                i = e
            elif ch == "`":
                out.append("`")
                if top.plain:
                    strings[top.open] = (top.open + 1, j, j + 1)
                if top.multiline:
                    templates.append(TemplateText(top.open, j, top.segments))
                frames.pop()
                last_sig = j
                i = j + 1
            elif source[j + 1:j + 2] == "{":
                out.append("${")
                top.plain = False
                frames.append(_Frame(_FRAME_CODE, j))
                last_sig = j + 1
                i = j + 2
            else:
                out.append(" ")
                _add_template_text(top, "$", j, j + 1)
                i = j + 1
            continue

        if top is not None and top.kind == _FRAME_JSX_TEXT:
            j = _next_index(_JSX_TEXT_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            out.append(_blank(source[i:j]))
            if source[j] == "{":
                out.append("{")
                frames.append(_Frame(_FRAME_CODE, j))
                last_sig = j
                i = j + 1
                continue
            following = source[j + 1:j + 2]
            if following == "/":
                # Kapanış etiketi: `</Name>`
                close = source.find(">", j)
                e = n if close < 0 else close + 1
                out.append(source[j:e])
                frames.pop()
                last_sig = e - 1
                i = e
            elif following in _NAME_START or following == ">":
                match = _JSX_NAME.match(source, j + 1)
                name = "" if match is None else match.group()
                tag = _Frame(_FRAME_JSX_TAG, j)
                tag.name = name
                frames.append(tag)
                out.append("<")
                out.append(name)
                i = j + 1 + len(name)
                last_sig = i - 1
            else:
                out.append(" ")
                i = j + 1
            continue

        found = _next_index(_JS_CODE_NEXT, source, i)
        j = n if found < 0 else found
        if j > i:
            out.append(source[i:j])
            last_sig = _last_significant(source, i, j, last_sig)
        if found < 0:
            i = n
            continue
        ch = source[j]
        if ch == "{":
            if top is not None:
                top.depth += 1
            out.append("{")
            last_sig = j
            i = j + 1
        elif ch == "}":
            if top is not None:
                if top.depth > 0:
                    top.depth -= 1
                elif top.kind == _FRAME_CODE:
                    frames.pop()
            out.append("}")
            last_sig = j
            i = j + 1
        elif ch == "(":
            parens.append(last_sig >= 0 and _is_word(source[last_sig]) and _word_ending_at(source, last_sig) in _HEAD_KEYWORDS)
            out.append("(")
            last_sig = j
            i = j + 1
        elif ch == ")":
            if parens and parens.pop():
                head_close = j
            out.append(")")
            last_sig = j
            i = j + 1
        elif ch == "<":
            following = source[j + 1:j + 2]
            if (following in _NAME_START or following == ">") and following != "" and expression_start():
                match = _JSX_NAME.match(source, j + 1)
                name = "" if match is None else match.group()
                tag = _Frame(_FRAME_JSX_TAG, j)
                tag.name = name
                frames.append(tag)
                out.append("<")
                out.append(name)
                i = j + 1 + len(name)
                last_sig = i - 1
            else:
                out.append("<")
                last_sig = j
                i = j + 1
        elif ch == ">":
            if top is not None and top.kind == _FRAME_JSX_TAG and top.depth == 0:
                frames.pop()
                # Kendini kapatan etiketin (`<A />`) metni yoktur; kapanışı hiç görünmeyen bir ad JSX sayılmaz.
                if source[j - 1] != "/" and closing_tag_after(top.name, j + 1):
                    frames.append(_Frame(_FRAME_JSX_TEXT, top.open))
            out.append(">")
            last_sig = j
            i = j + 1
        elif ch == "`":
            frames.append(_Frame(_FRAME_TEMPLATE, j))
            out.append("`")
            i = j + 1
        elif ch == "/":
            following = source[j + 1:j + 2]
            if following == "/":
                found2 = _next_index(_JS_COMMENT_END, source, j)
                e = n if found2 < 0 else found2
                out.append(_blank(source[j:e]))
                i = e
            elif following == "*":
                k = source.find("*/", j + 2)
                e = n if k < 0 else k + 2
                if k < 0:
                    pending_open = _earliest(pending_open, j)
                out.append(_blank(source[j:e]))
                i = e
            elif following == ">" and top is not None and top.kind == _FRAME_JSX_TAG and top.depth == 0:
                out.append("/")
                last_sig = j
                i = j + 1
            else:
                e = -1
                if j >= no_regex_before and (j == 0 or source[j - 1] != "<") and expression_start():
                    e = _scan_regex(source, j + 1)
                    # Kapanmayan aday satır sonuna kadar tarandı; aynı satırdaki sonraki adaylar yeniden taranmaz.
                    if e < 0:
                        no_regex_before = _line_end(source, j)
                if e >= 0:
                    out.append("/")
                    out.append(_blank(source[j + 1:e]))
                    out.append("/")
                    last_sig = e
                    last_regex_end = e
                    i = e + 1
                else:
                    out.append("/")
                    last_sig = j
                    i = j + 1
        else:
            e = _scan_quoted(source, j + 1, ch)
            if e >= 0:
                out.append(ch)
                out.append(_blank(source[j + 1:e]))
                out.append(ch)
                strings[j] = (j + 1, e, e + 1)
                last_sig = e
                i = e + 1
            else:
                end = -e - 1
                out.append(ch)
                out.append(_blank(source[j + 1:end]))
                last_sig = j
                i = end
    return _earliest(_open_text_frame(frames), pending_open)


def _lex_python_from(
    source: str, start: int, out: List[str], strings: Dict[int, Tuple[int, int, int]], templates: List[TemplateText]
) -> int:
    """One Python pass over ``source[start:]``; see ``_lex_javascript_from``."""
    n = len(source)
    frames: List[_Frame] = []
    i = start
    pending_open = -1

    while i < n:
        top = frames[-1] if frames else None

        if top is not None and top.kind == _FRAME_FSTRING:
            quote = top.quote
            j = _next_index(_DQ_FSTRING_NEXT if quote == '"' else _SQ_FSTRING_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            out.append(_blank(source[i:j]))
            ch = source[j]
            if ch == "\\":
                e = j + 2
                if top.raw:
                    # Ham dizede ters bölü sonraki karakterle (tırnak ya da ters bölü) birlikte okunur: rf"\\" iki ters
                    # bölüdür ve orada biter. Yalnızca ardından gelen `{` / `}` yine bir alanı açar ya da kapatır.
                    if source[j + 1:j + 2] in ("{", "}"):
                        e = j + 1
                elif source[j + 1:j + 3] == "N{":
                    # \N{KARAKTER ADI} bir alan değildir.
                    close = source.find("}", j + 3)
                    stop = _line_end(source, j)
                    e = j + 2 if close < 0 or (not top.triple and close > stop) else close + 1
                e = min(n, e)
                out.append(_blank(source[j:e]))
                i = e
            elif ch == "{":
                if source[j + 1:j + 2] == "{":
                    out.append("  ")
                    i = j + 2
                else:
                    out.append("{")
                    top.plain = False
                    frames.append(_Frame(_FRAME_CODE, j))
                    i = j + 1
            elif ch == "}":
                out.append(" ")
                i = j + 1
            elif ch == quote:
                if not top.triple:
                    out.append(quote)
                    if top.plain:
                        strings[top.open] = (top.open + 1, j, j + 1)
                    frames.pop()
                    i = j + 1
                elif source.startswith(quote * 3, j):
                    out.append(quote * 3)
                    if top.plain:
                        strings[top.open] = (top.open + 3, j, j + 3)
                    frames.pop()
                    i = j + 3
                else:
                    out.append(" ")
                    i = j + 1
            elif top.triple:
                out.append(ch)
                i = j + 1
            else:
                # Tek satırlık f-string satır sonunda kapanmadan bitti.
                frames.pop()
                i = j
            continue

        if top is not None and top.kind == _FRAME_FORMAT_SPEC:
            j = _next_index(_PY_SPEC_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            out.append(_blank(source[i:j]))
            ch = source[j]
            if ch == "{":
                out.append("{")
                frames.append(_Frame(_FRAME_CODE, j))
                i = j + 1
            elif ch == "}":
                out.append("}")
                frames.pop()
                i = j + 1
            elif len(frames) >= 2 and frames[-2].triple:
                out.append(ch)
                i = j + 1
            else:
                frames.pop()
                i = j
            continue

        # Alan içinde (f"{...}") ayraç derinliği ve biçim belirtimini başlatan `:` de izlenir.
        found = _next_index(_PY_CODE_NEXT if top is None else _PY_FIELD_NEXT, source, i)
        if found < 0:
            out.append(source[i:])
            i = n
            continue
        j = found
        ch = source[j]
        if ch != '"' and ch != "'":
            out.append(source[i:j])
            if ch == "#":
                e = _line_end(source, j)
                out.append(_blank(source[j:e]))
                i = e
                continue
            if top is not None:
                if ch == "{" or ch == "(" or ch == "[":
                    top.depth += 1
                elif ch == ":":
                    if top.depth == 0:
                        frames.pop()
                        frames.append(_Frame(_FRAME_FORMAT_SPEC, j))
                elif top.depth > 0:
                    top.depth -= 1
                elif ch == "}":
                    frames.pop()
            out.append(ch)
            i = j + 1
            continue

        # Dize öneki (r, b, f, rb, ...) kod görünümünde boşluğa çevrilir; yoksa tanımlayıcı gibi okunur.
        k = j
        while k > i and j - k < 2 and source[k - 1] in _PREFIX_LETTERS:
            k -= 1
        if k < j and k > 0 and _is_word(source[k - 1]):
            k = j
        out.append(source[i:k])
        out.append(_blank(source[k:j]))
        prefix = source[k:j]
        interpolated = any(letter in _INTERPOLATED_PREFIX for letter in prefix)
        triple = source.startswith(ch * 3, j)
        delimiter = ch * 3 if triple else ch

        if interpolated:
            text = _Frame(_FRAME_FSTRING, j)
            text.quote = ch
            text.triple = triple
            text.raw = any(letter in _RAW_PREFIX for letter in prefix)
            frames.append(text)
            out.append(delimiter)
            i = j + len(delimiter)
        elif triple:
            e = _scan_triple(source, j + 3, ch)
            if e >= 0:
                out.append(delimiter)
                out.append(_blank(source[j + 3:e]))
                out.append(delimiter)
                strings[j] = (j + 3, e, e + 3)
                i = e + 3
            else:
                pending_open = _earliest(pending_open, j)
                out.append(delimiter)
                out.append(_blank(source[j + 3:]))
                i = n
        else:
            e = _scan_quoted(source, j + 1, ch)
            if e >= 0:
                out.append(ch)
                out.append(_blank(source[j + 1:e]))
                out.append(ch)
                strings[j] = (j + 1, e, e + 1)
                i = e + 1
            else:
                end = -e - 1
                out.append(ch)
                out.append(_blank(source[j + 1:end]))
                i = end
    return _earliest(_open_text_frame(frames), pending_open)


def lex_source(source: str, language: str) -> LexedSource:
    """Classifies comments and string literals of ``source``. Linear time."""
    lex_pass: Callable[[str, int, List[str], Dict[int, Tuple[int, int, int]], List[TemplateText]], int] = (
        _lex_python_from if language == "python" else _lex_javascript_from
    )
    n = len(source)
    strings: Dict[int, Tuple[int, int, int]] = {}
    pieces: List[str] = []
    unterminated: List[int] = []
    templates: List[TemplateText] = []
    start = 0
    while True:
        out: List[str] = []
        opener = lex_pass(source, start, out, strings, templates)
        text = "".join(out)
        if opener < 0:
            pieces.append(text)
            break
        unterminated.append(opener)
        # Açılışın bulunduğu satır olduğu gibi kalır; taramaya bir sonraki satırdan, kod olarak devam edilir.
        resume = _line_end(source, opener)
        pieces.append(text[:resume - start])
        for key in [key for key in strings if key >= resume]:
            del strings[key]
        # Yeniden kod olarak taranacak bölgeye uzanan şablon metinleri bırakılır.
        templates[:] = [item for item in templates if item.close < resume]
        if len(unterminated) > MAX_RECOVERIES or resume >= n:
            pieces.append(_blank(source[resume:]))
            break
        start = resume
    return LexedSource(source, language, "".join(pieces), strings, unterminated, templates)


class TemplateTextView(NamedTuple):
    #: The code view of the source in which the text of every multi-line template literal is lexed as code.
    lexed: LexedSource
    #: 1 at every offset that belongs to such template text.
    in_text: bytearray


def template_text_view(lexed: LexedSource) -> Optional["TemplateTextView"]:
    """Second view of ``lexed`` for the template-text pass: the text of every JavaScript template literal that
    spans lines is lexed on its own, as code, and put in place of its blank text in the code view. The
    backticks of such a template become ``;``, so text never joins the code around it into one call; the
    code inside ``${...}`` stays as it is. Returns None when there is no such template. Linear time:
    every text run is lexed once, and an interpolation counts as one character of the text it interrupts."""
    if not lexed.templates:
        return None
    source = lexed.source
    chars = list(lexed.code)
    strings = dict(lexed.strings)
    in_text = bytearray(len(source))
    breaks = [match.start() for match in _LINE_BREAK.finditer(source)]

    for template in lexed.templates:
        segments = template.segments
        parts: List[str] = []
        # Parçadaki her karakterin kaynaktaki yeri; aradaki `${...}` ya da kaçış için -1.
        offsets: List[int] = []
        for s in range(0, len(segments), 2):
            if s > 0:
                index = bisect_left(breaks, segments[s - 1])
                parts.append("\n" if index < len(breaks) and breaks[index] < segments[s] else " ")
                offsets.append(-1)
            parts.append(source[segments[s]:segments[s + 1]])
            offsets.extend(range(segments[s], segments[s + 1]))
            in_text[segments[s]:segments[s + 1]] = b"\x01" * (segments[s + 1] - segments[s])
        piece = lex_source("".join(parts), "javascript")
        piece_code = piece.code
        for k, offset in enumerate(offsets):
            if offset >= 0:
                chars[offset] = piece_code[k]
        for key, (start, end, after) in piece.strings.items():
            open_at = offsets[key]
            close_at = offsets[end]
            if open_at < 0 or close_at < 0:
                continue
            strings[open_at] = (open_at + (start - key), close_at, close_at + (after - end))
        strings.pop(template.open, None)
        chars[template.open] = ";"
        chars[template.close] = ";"
    return TemplateTextView(LexedSource(source, lexed.language, "".join(chars), strings, [], []), in_text)


TOKEN_IDENTIFIER = 0
TOKEN_NUMBER = 1
TOKEN_PUNCTUATION = 2
TOKEN_STRING = 3

#: Longest string literal (in code points) whose content is kept on its token.
MAX_STRING_TOKEN_LENGTH = 256

# ASCII olmayan karakterler tanımlayıcı sayılır; Unicode boşlukları hariç (JS bunları boşluk kabul eder).
_NON_ASCII_WORD = (
    "\\u0080-\\u009F\\u00A1-\\u167F\\u1681-\\u1FFF\\u200B-\\u2027\\u202A-\\u202E\\u2030-\\u205E\\u2060-\\u2FFF\\u3001-\\uFEFE\\uFF00-\\U0010FFFF"
)
_TOKEN_PATTERN = re.compile(
    "[A-Za-z_$" + _NON_ASCII_WORD + "][A-Za-z0-9_$" + _NON_ASCII_WORD + "]*|[0-9][A-Za-z0-9_.]*|[!-#%-\\/:-@\\[-\\^`{-~]"
)
_QUOTES = frozenset("\"'`")
_DIGITS = frozenset("0123456789")
_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = frozenset(")]}")


class TokenStream(NamedTuple):
    count: int
    kind: List[int]
    #: Identifier / number / punctuation text, or the content of a string literal ('' when longer than the limit).
    text: List[str]
    pos: List[int]
    #: Offset just after each token (after the closing delimiter for a string literal).
    end: List[int]
    #: 1-based line of each token.
    line: List[int]
    #: Number of code points between the start of the line and the token.
    column: List[int]
    #: True for the first token of its line, unless the line continues the previous one with a backslash (Python)
    #: or starts inside a string literal that began on an earlier line.
    first: List[bool]
    #: Index of the matching closing bracket for ``(``, ``[``, ``{``, or -1.
    close: List[int]
    #: Index of the matching opening bracket for ``)``, ``]``, ``}``, or -1.
    open: List[int]
    #: Number of brackets open before each token.
    depth: List[int]


def tokenize(lexed: LexedSource) -> TokenStream:
    """Splits the code view into tokens. Linear time."""
    source, language, code, strings, _unterminated, _templates = lexed
    python = language == "python"
    kind: List[int] = []
    text: List[str] = []
    pos: List[int] = []
    end: List[int] = []
    joined: List[bool] = []
    join_next = False
    match_at = _TOKEN_PATTERN.search
    get_string = strings.get
    at = 0
    while True:
        match = match_at(code, at)
        if match is None:
            break
        value = match.group()
        start = match.start()
        at = match.end()
        first = value[0]
        if first in _QUOTES:
            span = get_string(start)
            if span is not None:
                kind.append(TOKEN_STRING)
                text.append(source[span[0]:span[1]] if span[1] - span[0] <= MAX_STRING_TOKEN_LENGTH else "")
                pos.append(start)
                end.append(span[2])
                joined.append(join_next)
                join_next = False
                at = span[2]
                continue
            kind.append(TOKEN_PUNCTUATION)
        elif first in _DIGITS:
            kind.append(TOKEN_NUMBER)
        elif len(value) == 1 and first < "\x80" and first not in _ASCII_WORD:
            if python and first == "\\" and code[at:at + 1] in ("\n", "\r"):
                # Satır sonundaki ters bölü satırı sürdürür: belirteç üretmez, sonraki satır yeni ifade sayılmaz.
                join_next = True
                continue
            kind.append(TOKEN_PUNCTUATION)
        else:
            kind.append(TOKEN_IDENTIFIER)
        text.append(value)
        pos.append(start)
        end.append(at)
        joined.append(join_next)
        join_next = False

    count = len(kind)
    line = [0] * count
    column = [0] * count
    first_on_line = [False] * count
    current = 1
    line_start = 0
    breaks = _ALL_LINE_BREAKS.finditer(source)
    next_break = next(breaks, None)
    # Önceki belirtecin bittiği satır: birden çok satıra yayılan bir dizeden sonra gelen belirteç satır başı değildir.
    previous_end_line = 0
    for t in range(count):
        token_pos = pos[t]
        previous_end = 0 if t == 0 else end[t - 1]
        while next_break is not None and next_break.start() < token_pos:
            if next_break.start() < previous_end:
                previous_end_line += 1
            current += 1
            line_start = next_break.end()
            next_break = next(breaks, None)
        line[t] = current
        column[t] = token_pos - line_start
        first_on_line[t] = (t == 0 or current > previous_end_line) and not joined[t]
        previous_end_line = current

    close = [-1] * count
    open_ = [-1] * count
    depth = [0] * count
    stack: List[int] = []
    for t in range(count):
        depth[t] = len(stack)
        if kind[t] != TOKEN_PUNCTUATION:
            continue
        value = text[t]
        if value in _OPENERS:
            stack.append(t)
        elif value in _CLOSERS and stack and _OPENERS[text[stack[-1]]] == value:
            opener = stack.pop()
            close[opener] = t
            open_[t] = opener
            depth[t] = len(stack)
    return TokenStream(count, kind, text, pos, end, line, column, first_on_line, close, open_, depth)
