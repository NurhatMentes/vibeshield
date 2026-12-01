"""Token view of one source text plus the helpers every rule kind needs (counterpart of ``scan-context.ts``)."""
from bisect import bisect_left
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from .source_lexer import (
    TOKEN_IDENTIFIER,
    TOKEN_NUMBER,
    TOKEN_PUNCTUATION,
    TOKEN_STRING,
    lex_source,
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


def _scan_limit_result() -> Dict[str, Any]:
    return {
        "safe": False,
        "heuristic": True,
        "complete": False,
        "findings": [{
            "rule": "scan-limit",
            "line": 1,
            "severity": "high",
            "pattern": "Input larger than the scan limit",
            "suggestion": "The source was not scanned. Split it, or raise the limit if the input is trusted.",
            "excerpt": "",
        }],
    }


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

    def __init__(self, code: str, language: str) -> None:
        self.language = language
        self.tokens = tokenize(lex_source(code, language))
        self._hits: List[Tuple[int, Dict[str, Any]]] = []
        self._seen: Set[Tuple[str, int]] = set()
        self._sequence_cache: Dict[Tuple[str, ...], List[int]] = {}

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
        """True when token ``i`` is the first token of its line."""
        return i == 0 or self.tokens.line[i - 1] < self.tokens.line[i]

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
        self._hits.append((token, rule))

    def _excerpt(self, token: int) -> str:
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
        distinct: List[Tuple[int, Dict[str, Any]]] = []
        reported: Set[Tuple[str, int]] = set()
        lines = self.tokens.line
        for token, rule in hits:
            key = (rule["id"], lines[token])
            if key in reported:
                continue
            reported.add(key)
            distinct.append((token, rule))
        findings = [
            {
                "rule": rule["id"],
                "line": lines[token],
                "severity": rule["severity"],
                "pattern": rule["description"],
                "suggestion": rule["suggestion"],
                "excerpt": self._excerpt(token),
            }
            for token, rule in distinct[:MAX_SCAN_FINDINGS]
        ]
        return {
            "safe": len(findings) == 0,
            "heuristic": True,
            "complete": len(distinct) <= MAX_SCAN_FINDINGS,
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
