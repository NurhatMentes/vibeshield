"""Token view of one source text plus the helpers every rule kind needs (counterpart of ``scan-context.ts``)."""
import re
from bisect import bisect_left
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .source_lexer import (
    TOKEN_IDENTIFIER,
    TOKEN_NUMBER,
    TOKEN_PUNCTUATION,
    TOKEN_STRING,
    LexedSource,
    lex_source,
    template_text_view,
    tokenize,
)

#: Default input limit in code points.
DEFAULT_SCAN_MAX_LENGTH = 1_048_576
#: A result never carries more findings than this; ``complete`` is False when the list was cut.
MAX_SCAN_FINDINGS = 500
#: Longest excerpt in code points.
MAX_EXCERPT_LENGTH = 120
#: How far (in tokens) a statement-level construct is followed before the scanner gives up on it.
TOKEN_WINDOW = 256

_EXCERPT_TOKENS_BEFORE = 12
_EXCERPT_TOKENS_AFTER = 24
_EXCERPT_TOKEN_LENGTH = 40
_STRING_PLACEHOLDER = "'…'"
_MAX_SAFE_INTEGER = 2 ** 53 - 1
_LINE_BREAKS = re.compile(r"\r\n|\r|\n")

#: Pseudo-rules without a row in the rule table.
_SCAN_LIMIT_RULE = {
    "id": "scan-limit",
    "severity": "high",
    "description": "Input larger than the scan limit",
    "suggestion": "The source was not scanned. Split it, or raise the limit if the input is trusted.",
}
_SCAN_INCOMPLETE_RULE = {
    "id": "scan-incomplete",
    "severity": "high",
    "description": "Template literal, block comment, JSX text or multi-line string that is never closed",
    "suggestion": (
        "The construct that opens on this line is still open at the end of the input, so the code after it could not be "
        "classified reliably. The scan restarted on the next line; review the rest of the file by hand."
    ),
}

_SCAN_TEMPLATE_TEXT_RULE = {
    "id": "scan-template-text",
    "severity": "high",
    "description": "Call the detector reports, inside the text of a template literal that spans lines",
    "suggestion": (
        "Read as code, this template text contains a call the detector reports. If a backtick before it is stray (in JSX "
        "text, a regex, a comment or a string the scanner misread), this is code that was not scanned; if the template is "
        "real, check whether the generated code is ever run."
    ),
}


def _scan_limit_result() -> Dict[str, Any]:
    return {
        "safe": False,
        "heuristic": True,
        "complete": False,
        "findings": [{
            "rule": _SCAN_LIMIT_RULE["id"],
            "line": 1,
            "severity": _SCAN_LIMIT_RULE["severity"],
            "pattern": _SCAN_LIMIT_RULE["description"],
            "suggestion": _SCAN_LIMIT_RULE["suggestion"],
            "excerpt": "",
        }],
    }


def _line_at(source: str, offset: int) -> int:
    """1-based line of ``offset``."""
    line = 1
    for match in _LINE_BREAKS.finditer(source):
        if match.start() >= offset:
            break
        line += 1
    return line


def resolve_scan_options(code: Any, language: Any, max_length: Any, default_language: str = "python") -> Tuple[str, int]:
    """Validates the arguments of a detector call. Raises ``TypeError`` for anything that is not understood."""
    if not isinstance(code, str):
        raise TypeError("code must be a string")
    if language is None:
        language = default_language
    if language == "python":
        resolved = "python"
    elif language == "javascript" or language == "typescript":
        resolved = "javascript"
    else:
        raise TypeError("language must be 'javascript', 'typescript' or 'python'")
    if max_length is None:
        max_length = DEFAULT_SCAN_MAX_LENGTH
    elif isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 1 or max_length > _MAX_SAFE_INTEGER:
        raise TypeError("max_length must be a positive integer")
    return resolved, max_length


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


class ScanContext:
    """Tokens of one source text plus the helpers every rule kind needs."""

    def __init__(self, code: str, language: str, lexed: Optional[LexedSource] = None) -> None:
        """``lexed`` is given for the template-text pass; otherwise ``code`` is lexed here."""
        self.language = language
        #: True for the context of the template-text pass (see ``scan_template_text``).
        self.template_text = lexed is not None
        if lexed is None:
            lexed = lex_source(code, language)
        self._lexed = lexed
        self.tokens = tokenize(lexed)
        #: (source offset, token or -1, line, rule)
        self._hits: List[Tuple[int, int, int, Dict[str, Any]]] = []
        self._seen: Set[Tuple[str, int]] = set()
        self._sequence_cache: Dict[Tuple[str, ...], List[int]] = {}
        self._incomplete = False
        for offset in lexed.unterminated:
            self._incomplete = True
            self._hits.append((offset, -1, _line_at(code, offset), _SCAN_INCOMPLETE_RULE))

    def is_id(self, i: int, value: Optional[str] = None) -> bool:
        t = self.tokens
        return 0 <= i < t.count and t.kind[i] == TOKEN_IDENTIFIER and (value is None or t.text[i] == value)

    def is_punct(self, i: int, value: str) -> bool:
        t = self.tokens
        return 0 <= i < t.count and t.kind[i] == TOKEN_PUNCTUATION and t.text[i] == value

    def is_string(self, i: int) -> bool:
        t = self.tokens
        return 0 <= i < t.count and t.kind[i] == TOKEN_STRING

    def is_number(self, i: int) -> bool:
        t = self.tokens
        return 0 <= i < t.count and t.kind[i] == TOKEN_NUMBER

    def starts_line(self, i: int) -> bool:
        """True when token ``i`` is the first token of its line (a line joined by a backslash does not count)."""
        return 0 <= i < self.tokens.count and self.tokens.first[i]

    def occurrences(self, sequence: Sequence[str]) -> List[int]:
        """Sorted token indices at which ``sequence`` occurs. ``<str>`` matches any string literal."""
        key = tuple(sequence)
        cached = self._sequence_cache.get(key)
        if cached is not None:
            return cached
        text, kind, count = self.tokens.text, self.tokens.kind, self.tokens.count
        found: List[int] = []
        first = sequence[0]
        length = len(sequence)
        start = 0
        while True:
            try:
                at = text.index(first, start)
            except ValueError:
                break
            start = at + 1
            if at + length > count:
                break
            ok = True
            for k in range(length):
                want = sequence[k]
                is_string_token = kind[at + k] == TOKEN_STRING
                if (not is_string_token) if want == "<str>" else (is_string_token or text[at + k] != want):
                    ok = False
                    break
            if ok:
                found.append(at)
        self._sequence_cache[key] = found
        return found

    def any_sequence_in(self, sequences: Sequence[Sequence[str]], start: int, end: int) -> bool:
        """True when one of ``sequences`` lies completely inside the token range ``[start, end)``."""
        for sequence in sequences:
            positions = self.occurrences(sequence)
            index = bisect_left(positions, start)
            if index < len(positions) and positions[index] + len(sequence) <= end:
                return True
        return False

    def report(self, rule: Dict[str, Any], token: int) -> None:
        key = (rule["id"], token)
        if key in self._seen:
            return
        self._seen.add(key)
        self._hits.append((self.tokens.pos[token], token, self.tokens.line[token], rule))

    def scan_template_text(self, scan: Callable[["ScanContext"], None]) -> None:
        """Template-text pass: runs ``scan`` again over a view in which the text of every template literal that spans
        lines is read as code (``template_text_view``), and reports each line of such text on which ``scan`` found
        something as one ``scan-template-text`` finding. Two stray backticks pair with each other and turn the
        code between them into template text; this pass makes that visible. The result is then incomplete."""
        view = template_text_view(self._lexed)
        if view is None:
            return
        inner = ScanContext(self._lexed.source, self.language, view.lexed)
        scan(inner)
        for offset, token, line, _rule in inner._hits:
            if token < 0 or view.in_text[offset] != 1:
                continue
            self._incomplete = True
            # Şablon metni alıntılanmaz (içinde gizli bir değer olabilir); bulgunun alıntısı boştur.
            self._hits.append((offset, -1, line, _SCAN_TEMPLATE_TEXT_RULE))

    def _excerpt(self, token: int) -> str:
        if token < 0:
            return ""
        t = self.tokens
        line = t.line[token]
        first = token
        while first > 0 and token - first < _EXCERPT_TOKENS_BEFORE and t.line[first - 1] == line:
            first -= 1
        last = token
        while last + 1 < t.count and last - token < _EXCERPT_TOKENS_AFTER and t.line[last + 1] == line:
            last += 1
        parts: List[str] = []
        if first > 0 and t.line[first - 1] == line:
            parts.append("… ")
        for i in range(first, last + 1):
            # Kaynakta bitişik olan belirteçler bitişik, aralarında boşluk ya da yorum olanlar tek boşlukla yazılır.
            if i > first and t.end[i - 1] < t.pos[i]:
                parts.append(" ")
            parts.append(_STRING_PLACEHOLDER if t.kind[i] == TOKEN_STRING else _truncate(t.text[i], _EXCERPT_TOKEN_LENGTH))
        if last + 1 < t.count and t.line[last + 1] == line:
            parts.append(" …")
        return _truncate("".join(parts), MAX_EXCERPT_LENGTH)

    def result(self) -> Dict[str, Any]:
        hits = sorted(self._hits, key=lambda hit: hit[0])
        # Aynı kural aynı satırda bir kez bildirilir.
        distinct: List[Tuple[int, int, int, Dict[str, Any]]] = []
        reported: Set[Tuple[str, int]] = set()
        for hit in hits:
            key = (hit[3]["id"], hit[2])
            if key in reported:
                continue
            reported.add(key)
            distinct.append(hit)
        findings = [
            {
                "rule": rule["id"],
                "line": line,
                "severity": rule["severity"],
                "pattern": rule["description"],
                "suggestion": rule["suggestion"],
                "excerpt": self._excerpt(token),
            }
            for _offset, token, line, rule in distinct[:MAX_SCAN_FINDINGS]
        ]
        return {
            "safe": len(findings) == 0,
            "heuristic": True,
            "complete": len(distinct) <= MAX_SCAN_FINDINGS and not self._incomplete,
            "findings": findings,
        }


def run_scan(code: Any, language: Any, max_length: Any, scan: Callable[[ScanContext], None]) -> Dict[str, Any]:
    """Shared entry point of the detectors: validates the input, applies the size limit and hands a
    ``ScanContext`` to ``scan``. Input above the limit is reported as one ``scan-limit`` finding and not scanned."""
    resolved_language, limit = resolve_scan_options(code, language, max_length)
    if len(code) > limit:
        return _scan_limit_result()
    context = ScanContext(code, resolved_language)
    scan(context)
    return context.result()
