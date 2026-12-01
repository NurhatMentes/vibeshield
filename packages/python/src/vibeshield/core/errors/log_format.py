"""
Shared formatting for VibeShield log lines. Every function here is total: it never raises,
whatever it is given, and prints the same text as the TypeScript package.
"""

import math
import re
from typing import Any

# Characters that must not reach a log line verbatim: C0/C1 controls and DEL (line breaks,
# terminal escapes), Unicode line/paragraph separators, bidirectional and other invisible
# format controls, and the backslash itself (so an attacker-typed `\n` cannot be mistaken for
# an escaped real line break).
_UNSAFE_LOG_CHARACTERS = re.compile(
    "[\\x00-\\x1f\\x7f-\\x9f\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069\\ufeff\\\\]"
)
_NAMED_ESCAPES = {"\n": "\\n", "\r": "\\r", "\t": "\\t", "\\": "\\\\"}

# Largest duration that is printed (about 31 years); beyond it the value is not a duration.
_MAX_DURATION_MS = 1e12
_MAX_SAFE_INTEGER = 2 ** 53 - 1


def _escape(match: "re.Match[str]") -> str:
    character = match.group(0)
    named = _NAMED_ESCAPES.get(character)
    if named is not None:
        return named
    code = ord(character)
    return f"\\u{code:04x}" if code > 0xFF else f"\\x{code:02x}"


def to_single_line(text: str) -> str:
    """
    Escapes line breaks, control and invisible characters so one log call is always one log line.
    İstek yolu ya da hata iletisi içindeki bir satır sonu sahte log kaydı üretememelidir.
    """
    return _UNSAFE_LOG_CHARACTERS.sub(_escape, text)


def format_log_text(value: Any) -> str:
    """A request method or path for a log line: a string is escaped, anything else is printed as `?`."""
    return to_single_line(value) if isinstance(value, str) else "?"


def format_log_integer(value: Any) -> str:
    """
    An integer (HTTP status) for a log line: a whole number within the safe-integer range is
    printed in decimal, anything else (fraction, NaN, string, bool, object) as `?`.
    """
    if isinstance(value, bool):
        return "?"
    if isinstance(value, float):
        # JavaScript 200 ile 200.0'ı ayırt etmez; tam değerli float tam sayı gibi yazılır.
        if not math.isfinite(value) or not value.is_integer():
            return "?"
        value = int(value)
    if isinstance(value, int):
        return str(value) if -_MAX_SAFE_INTEGER <= value <= _MAX_SAFE_INTEGER else "?"
    return "?"


def format_milliseconds(duration_ms: Any) -> str:
    """
    Formats a duration in milliseconds with exactly three decimals (microsecond resolution).
    A value that is not a finite number between 0 and 1e12 is printed as `?`.
    `:.3f` ile JavaScript'in `toFixed` biçimi yarım değerlerde farklı yuvarlar; tam sayı
    aritmetiği iki dilde aynı metni verir.
    """
    if isinstance(duration_ms, bool) or not isinstance(duration_ms, (int, float)):
        return "?"
    if isinstance(duration_ms, float) and not math.isfinite(duration_ms):
        return "?"
    if duration_ms < 0 or duration_ms > _MAX_DURATION_MS:
        return "?"
    microseconds = math.floor(float(duration_ms) * 1000 + 0.5)
    whole, fraction = divmod(microseconds, 1000)
    return f"{whole}.{fraction:03d}"
