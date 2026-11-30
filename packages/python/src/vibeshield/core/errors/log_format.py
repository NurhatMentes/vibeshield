"""Shared formatting for VibeShield log lines."""

import math
import re

_LINE_BREAKING_CHARACTERS = re.compile("[\\x00-\\x1f\\x7f\\x85\\u2028\\u2029]")
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _escape(match: "re.Match[str]") -> str:
    character = match.group(0)
    named = _NAMED_ESCAPES.get(character)
    if named is not None:
        return named
    code = ord(character)
    return f"\\u{code:04x}" if code > 0xFF else f"\\x{code:02x}"


def to_single_line(text: str) -> str:
    """
    Escapes line breaks and control characters so one log call is always one log line.
    İstek yolu ya da hata iletisi içindeki bir satır sonu sahte log kaydı üretememelidir.
    """
    return _LINE_BREAKING_CHARACTERS.sub(_escape, text)


def format_milliseconds(duration_ms: float) -> str:
    """
    Formats a duration in milliseconds with exactly three decimals (microsecond resolution).
    `:.3f` ile JavaScript'in `toFixed` biçimi yarım değerlerde farklı yuvarlar; tam sayı
    aritmetiği iki dilde aynı metni verir.
    """
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)):
        return "0.000"
    if not math.isfinite(duration_ms) or duration_ms < 0:
        return "0.000"
    microseconds = math.floor(float(duration_ms) * 1000 + 0.5)
    whole, fraction = divmod(microseconds, 1000)
    return f"{whole}.{fraction:03d}"
