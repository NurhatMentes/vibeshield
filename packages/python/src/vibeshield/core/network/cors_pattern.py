"""
VibeShield CORS origin pattern inspection.

Gerçek CORS yapılandırmalarında origin olarak düzenli ifade vermek yaygındır ve en sık hata
çapasız (`example\\.com$`) ya da gevşek (`^https://.*example\\.com$`) desenlerdir; ikisi de
`https://evil-example.com` gibi saldırgan alan adlarını kabul eder. Desen kaynağı sözcüklere
ayrılır ve yapısal kurallarla denetlenir; ardından birkaç ilgisiz origin ile sınanır.
Sezgiseldir: geçen bir desen kanıtlanmış güvenli değildir, yakalanan desen kesin hatalıdır.
"""

import re
from typing import Callable, List, NamedTuple, Optional, Sequence

# Rejection codes: unanchored, unescaped-dot, wildcard, matches-unrelated, malformed


class _Token(NamedTuple):
    kind: str  # start | end | any | class | escape | literal | quantifier | open | close | alternation
    text: str
    depth: int


# Origins that no sane allow-list pattern should accept.
UNRELATED_ORIGIN_PROBES = (
    "https://evil.example",
    "https://evil.com",
    "https://a.evil.com",
    "http://evil.com",
    "https://evil.com:8443",
    "https://vibeshield-probe.invalid",
    "null",
)

_BRACE_QUANTIFIER = re.compile(r"\{[0-9]*,?[0-9]*\}")
_DIGIT_ONLY_ATOMS = frozenset({"\\d", "[0-9]", "[\\d]"})
# Escapes that stand for a whole character class rather than one literal character.
_CLASS_ESCAPES = "dDwWsS"
_MAX_PATTERN_LENGTH = 2048


def _tokenize(source: str) -> Optional[List[_Token]]:
    tokens: List[_Token] = []
    depth = 0
    index = 0
    length = len(source)

    def at(position: int) -> str:
        return source[position] if position < length else ""

    while index < length:
        character = source[index]
        if character == "\\":
            if index + 1 >= length:
                return None
            tokens.append(_Token("escape", source[index:index + 2], depth))
            index += 2
        elif character == "[":
            end = index + 1
            if at(end) == "^":
                end += 1
            if at(end) == "]":
                end += 1
            while end < length and source[end] != "]":
                end += 2 if source[end] == "\\" else 1
            if end >= length:
                return None
            tokens.append(_Token("class", source[index:end + 1], depth))
            index = end + 1
        elif character == "(":
            depth += 1
            tokens.append(_Token("open", character, depth))
            index += 1
            if at(index) == "?":
                # Grup öneki (`?:`, `?=`, `?<ad>`, `?P<ad>` ...) desenin parçası değildir, atlanır.
                index += 1
                if at(index) == "P":
                    index += 1
                if at(index) == "<" and at(index + 1) != "=" and at(index + 1) != "!":
                    close = source.find(">", index)
                    if close == -1:
                        return None
                    index = close + 1
                else:
                    if at(index) == "<":
                        index += 1
                    index += 1
        elif character == ")":
            if depth == 0:
                return None
            tokens.append(_Token("close", character, depth))
            depth -= 1
            index += 1
        elif character == "|":
            tokens.append(_Token("alternation", character, depth))
            index += 1
        elif character in "^$":
            tokens.append(_Token("start" if character == "^" else "end", character, depth))
            index += 1
        elif character == ".":
            tokens.append(_Token("any", character, depth))
            index += 1
        elif character in "*+?":
            end = index + 1
            if at(end) in ("?", "+"):
                end += 1
            tokens.append(_Token("quantifier", source[index:end], depth))
            index = end
        else:
            brace = _BRACE_QUANTIFIER.match(source[index:index + 24]) if character == "{" else None
            if brace is not None:
                tokens.append(_Token("quantifier", brace.group(0), depth))
                index += len(brace.group(0))
            else:
                tokens.append(_Token("literal", character, depth))
                index += 1
    return tokens if depth == 0 else None


def _is_repeating(token: Optional[_Token]) -> bool:
    return token is not None and token.kind == "quantifier" and not token.text.startswith("?")


def _is_wide_atom(token: _Token) -> bool:
    if token.text in _DIGIT_ONLY_ATOMS:
        return False
    if token.kind in ("any", "class"):
        return True
    return token.kind == "escape" and token.text[1] in _CLASS_ESCAPES


def inspect_pattern_source(
    source: str,
    start_anchors: Sequence[str] = (),
    end_anchors: Sequence[str] = (),
) -> Optional[str]:
    """
    Structural checks on the pattern source; returns a rejection code or `None`.

    `start_anchors` / `end_anchors` are escapes that anchor in this regex dialect besides `^` / `$`
    (Python: `\\A` and `\\Z`).
    """
    if len(source) > _MAX_PATTERN_LENGTH:
        return "malformed"
    tokens = _tokenize(source)
    if tokens is None:
        return "malformed"
    if not tokens:
        return "unanchored"

    first, last = tokens[0], tokens[-1]
    anchored_start = first.kind == "start" or (first.kind == "escape" and first.text in start_anchors)
    anchored_end = last.kind == "end" or (last.kind == "escape" and last.text in end_anchors)
    # `^a|b$` her dalın yalnızca bir ucunu çapalar.
    if not anchored_start or not anchored_end or any(t.kind == "alternation" and t.depth == 0 for t in tokens):
        return "unanchored"

    for index, token in enumerate(tokens):
        following = tokens[index + 1] if index + 1 < len(tokens) else None
        if token.kind == "any" and not _is_repeating(following):
            return "unescaped-dot"
        if _is_repeating(following) and _is_wide_atom(token):
            # Tekrarlanan geniş bir atom yalnızca bir etiketin tamamıysa (hemen ardından `\.`) güvenlidir;
            # aksi halde alan adına ön ek/son ek eklenebilir (`[a-z]+example\.com`, `example\.[a-z]+`).
            after = tokens[index + 2] if index + 2 < len(tokens) else None
            if after is None or after.text != "\\.":
                return "wildcard"
    return None


def matches_unrelated_origin(matches: Callable[[str], bool]) -> bool:
    """Runs the unrelated-origin probes."""
    return any(matches(probe) for probe in UNRELATED_ORIGIN_PROBES)
