"""Lexer-level pre-pass shared by every static detector.

``lex_source`` classifies comments and string literals of JavaScript/TypeScript or Python source in one
left-to-right pass and returns a view of the code in which comments and string contents are blank.
``tokenize`` turns that view into identifier / number / punctuation / string tokens with line numbers
and matched brackets. Both run in time linear in the input.

Known limits (kept on purpose; this is not a parser):

- JavaScript regex literals are told apart from division by the previous token. After ``)`` or ``]`` a
  slash is read as division, so the body of ``if (x) /'/.test(y)`` is lexed as code and its quote blanks
  the rest of that line. A slash that has no closing slash on the same line is division, and so is
  every later slash on that line.
- JSX is not understood. Text between tags is code to the lexer: an apostrophe in it blanks the rest
  of that line, and the slash of a self-closing tag after ``}`` (``<A x={1} /> ... <B />``) can be read
  as the start of a regex literal that ends at the next slash on the line. ``</`` never starts one.
- A quote that is not closed on its line ends at the line break (a file is never blanked past it).
  An unterminated template literal or triple-quoted string blanks the rest of the file, as it would
  for the language itself.
- Unicode escapes in identifiers (``\\u0065val``) are not decoded.
- Only ``\\n``, ``\\r\\n`` and ``\\r`` count as line breaks (not U+2028 / U+2029).
- Python f-string replacement fields are code; nested quotes of the same kind inside a field
  (allowed since Python 3.12) end the string early.

TypeScript tarafı (``source-lexer.ts``) bu dosyanın satır satır karşılığıdır; birini değiştiren diğerini de değiştirmeli.
"""
import re
from typing import Dict, List, NamedTuple, Tuple

_NOT_LINE_BREAK = re.compile(r"[^\r\n]")
_LINE_BREAK = re.compile(r"[\r\n]")
_JS_CODE_NEXT = re.compile(r"[\"'`/{}]")
_JS_TEMPLATE_NEXT = re.compile(r"[`\\$]")
_PY_CODE_NEXT = re.compile(r"[\"'#{}]")
_DQ_NEXT = re.compile(r"[\"\\\r\n]")
_SQ_NEXT = re.compile(r"['\\\r\n]")
_DQ_TRIPLE_NEXT = re.compile(r"[\"\\]")
_SQ_TRIPLE_NEXT = re.compile(r"['\\]")
_DQ_FSTRING_NEXT = re.compile(r"[\"\\{}\r\n]")
_SQ_FSTRING_NEXT = re.compile(r"['\\{}\r\n]")
_REGEX_NEXT = re.compile(r"[/\\\[\r\n]")
_REGEX_CLASS_NEXT = re.compile(r"[\]\\\r\n]")
_ALL_LINE_BREAKS = re.compile(r"\r\n|\r|\n")

#: Keywords after which a slash starts a regex literal.
_REGEX_KEYWORDS = frozenset((
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw", "case", "do", "else", "yield", "await",
))
_SPACES = frozenset(" \t\n\v\f\r")
_ASCII_WORD = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$")
_PREFIX_LETTERS = frozenset("rRbBuUfFtT")
_INTERPOLATED_PREFIX = frozenset("fFtT")
_NO_REGEX_AFTER = frozenset(")]\"'`")


class LexedSource(NamedTuple):
    source: str
    #: Same length as ``source``; comments, string contents and string prefixes are spaces, line breaks are kept.
    code: str
    #: Complete string literals without interpolation: offset of the opening delimiter -> (content start, content end, offset after the literal).
    strings: Dict[int, Tuple[int, int, int]]


class _Frame:
    __slots__ = ("text", "depth", "open", "plain", "quote", "triple")

    def __init__(self, text: bool, open_at: int, quote: str = "", triple: bool = False) -> None:
        #: True: template literal / f-string text. False: code inside ``${...}`` / ``{...}``.
        self.text = text
        self.depth = 0
        self.open = open_at
        self.plain = text
        self.quote = quote
        self.triple = triple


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


def _regex_allowed(text: str, last_sig: int, last_regex_end: int) -> bool:
    if last_sig < 0:
        return True
    if last_sig == last_regex_end:
        return False
    ch = text[last_sig]
    # ) ] ve tırnaklardan sonra gelen eğik çizgi bölmedir.
    if ch in _NO_REGEX_AFTER:
        return False
    if not _is_word(ch):
        return True
    start = last_sig
    while start > 0 and last_sig - start < 12 and _is_word(text[start - 1]):
        start -= 1
    return text[start:last_sig + 1] in _REGEX_KEYWORDS


def _lex_javascript(source: str) -> LexedSource:
    n = len(source)
    out: List[str] = []
    strings: Dict[int, Tuple[int, int, int]] = {}
    frames: List[_Frame] = []
    i = 0
    last_sig = -1
    last_regex_end = -2
    no_regex_before = 0

    if source.startswith("#!"):
        i = _line_end(source, 0)
        out.append(_blank(source[:i]))

    while i < n:
        top = frames[-1] if frames else None

        if top is not None and top.text:
            j = _next_index(_JS_TEMPLATE_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            out.append(_blank(source[i:j]))
            ch = source[j]
            if ch == "\\":
                e = min(n, j + 2)
                out.append(_blank(source[j:e]))
                i = e
            elif ch == "`":
                out.append("`")
                if top.plain:
                    strings[top.open] = (top.open + 1, j, j + 1)
                frames.pop()
                last_sig = j
                i = j + 1
            elif source[j + 1:j + 2] == "{":
                out.append("${")
                top.plain = False
                frames.append(_Frame(False, j))
                last_sig = j + 1
                i = j + 2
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
                if top.depth == 0:
                    frames.pop()
                else:
                    top.depth -= 1
            out.append("}")
            last_sig = j
            i = j + 1
        elif ch == "`":
            frames.append(_Frame(True, j, "`"))
            out.append("`")
            i = j + 1
        elif ch == "/":
            following = source[j + 1:j + 2]
            if following == "/":
                e = _line_end(source, j)
                out.append(_blank(source[j:e]))
                i = e
            elif following == "*":
                k = source.find("*/", j + 2)
                e = n if k < 0 else k + 2
                out.append(_blank(source[j:e]))
                i = e
            else:
                e = -1
                if j >= no_regex_before and (j == 0 or source[j - 1] != "<") and _regex_allowed(source, last_sig, last_regex_end):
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
    return LexedSource(source, "".join(out), strings)


def _lex_python(source: str) -> LexedSource:
    n = len(source)
    out: List[str] = []
    strings: Dict[int, Tuple[int, int, int]] = {}
    frames: List[_Frame] = []
    i = 0

    while i < n:
        top = frames[-1] if frames else None

        if top is not None and top.text:
            quote = top.quote
            j = _next_index(_DQ_FSTRING_NEXT if quote == '"' else _SQ_FSTRING_NEXT, source, i)
            if j < 0:
                out.append(_blank(source[i:]))
                i = n
                continue
            out.append(_blank(source[i:j]))
            ch = source[j]
            if ch == "\\":
                e = min(n, j + 2)
                out.append(_blank(source[j:e]))
                i = e
            elif ch == "{":
                if source[j + 1:j + 2] == "{":
                    out.append("  ")
                    i = j + 2
                else:
                    out.append("{")
                    top.plain = False
                    frames.append(_Frame(False, j))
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

        found = _next_index(_PY_CODE_NEXT, source, i)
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
            else:
                if top is not None:
                    if ch == "{":
                        top.depth += 1
                    elif top.depth == 0:
                        frames.pop()
                    else:
                        top.depth -= 1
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
        interpolated = any(letter in _INTERPOLATED_PREFIX for letter in source[k:j])
        triple = source.startswith(ch * 3, j)
        delimiter = ch * 3 if triple else ch

        if interpolated:
            frames.append(_Frame(True, j, ch, triple))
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
    return LexedSource(source, "".join(out), strings)


def lex_source(source: str, language: str) -> LexedSource:
    """Classifies comments and string literals of ``source``. Linear time."""
    return _lex_python(source) if language == "python" else _lex_javascript(source)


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
    #: Offset of each token from the start of its line.
    column: List[int]
    #: Index of the matching closing bracket for ``(``, ``[``, ``{``, or -1.
    close: List[int]
    #: Index of the matching opening bracket for ``)``, ``]``, ``}``, or -1.
    open: List[int]
    #: Number of brackets open before each token.
    depth: List[int]


def tokenize(lexed: LexedSource) -> TokenStream:
    """Splits the code view into tokens. Linear time."""
    source, code, strings = lexed
    kind: List[int] = []
    text: List[str] = []
    pos: List[int] = []
    end: List[int] = []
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
                at = span[2]
                continue
            kind.append(TOKEN_PUNCTUATION)
        elif first in _DIGITS:
            kind.append(TOKEN_NUMBER)
        elif len(value) == 1 and first < "\x80" and first not in _ASCII_WORD:
            kind.append(TOKEN_PUNCTUATION)
        else:
            kind.append(TOKEN_IDENTIFIER)
        text.append(value)
        pos.append(start)
        end.append(at)

    count = len(kind)
    line = [0] * count
    column = [0] * count
    current = 1
    line_start = 0
    breaks = _ALL_LINE_BREAKS.finditer(source)
    next_break = next(breaks, None)
    for t in range(count):
        token_pos = pos[t]
        while next_break is not None and next_break.start() < token_pos:
            current += 1
            line_start = next_break.end()
            next_break = next(breaks, None)
        line[t] = current
        column[t] = token_pos - line_start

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
    return TokenStream(count, kind, text, pos, end, line, column, close, open_, depth)
