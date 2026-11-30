"""
VibeShield Stack Trace Sanitizer (Python)

Prevents sensitive information from leaking through error tracebacks and messages.
Redacts credentials in URLs, secrets, SQL statements, file paths and IP addresses.

Tasarım notları:
- Her desen bir sınır koşuluyla başlar ve yalnızca sınırlı ya da tek anlamlı tekrarlar içerir;
  düşmanca girdide de doğrusal zamanda çalışır. Karar gerektiren işler (hangi `@` kimlik
  bilgisini bitirir, bu aday gerçekten IPv6 mı, yolun hangi kısmı proje içi) desenle değil,
  eşleşme üzerinde çalışan küçük fonksiyonlarla verilir.
- Desenler ve çıktılar TypeScript sürümüyle birebir aynıdır (`test-vectors/stack-sanitizer.json`).
  Bu yüzden `\\s`, `\\w`, `.` gibi iki dilde farklı davranan kısaltmalar yerine açık karakter
  sınıfları ve `re.ASCII` kullanılır.
- Sezgiseldir: tanınan biçimleri kapatır, serbest metindeki her sırrı bulamaz.

Standard library only.
"""

import re
import traceback
from typing import Any, List

from ..network.ip_literal import parse_ipv6

# Redaction markers
MARKERS = {
    "PROJECT_ROOT": "[PROJECT_ROOT]/...",
    "NODE_MODULES": "[NODE_MODULES]/...",
    "PYTHON_ENV": "[PYTHON_ENV]/...",
    "REDACTED_IP": "[REDACTED_IP]",
    "REDACTED_DB": "[REDACTED_DB_INFO]",
    "REDACTED_CREDENTIALS": "[REDACTED_CREDENTIALS]",
    "REDACTED_SECRET": "[REDACTED_SECRET]",
    "REDACTED": "[REDACTED]",
}

# ---------------------------------------------------------------------------
# 1. URLs: credentials in any scheme, whole connection strings for data stores
# ---------------------------------------------------------------------------

# `scheme://rest-up-to-whitespace`; the scheme may only start at a boundary so letter runs are scanned once.
_URL_TOKEN = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31})://([^ \t\r\n\f\v]+)", re.ASCII)

# Schemes whose URLs are connection strings: host, port and database name are sensitive too.
_DATA_STORE_SCHEMES = frozenset({
    "postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis", "rediss", "mssql", "sqlserver", "sqlite",
    "oracle", "clickhouse", "cockroachdb", "cassandra", "couchbase", "neo4j", "bolt", "memcached", "db2",
    "snowflake", "redshift", "trino", "presto", "amqp", "amqps", "kafka", "nats", "mqtt", "ldap", "ldaps",
})

_TRAILING_PUNCTUATION = ")]}'\",.;>"
_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _redact_url(match: "re.Match[str]") -> str:
    scheme, rest = match.group(1), match.group(2)
    # Parola `,` `/` `:` gibi her noktalamayı içerebilir: kimlik bilgisi son `@` işaretine kadar sürer.
    at = rest.rfind("@")
    end = len(rest)
    while end > at + 1 and rest[end - 1] in _TRAILING_PUNCTUATION:
        end -= 1
    trailing = rest[end:]

    family = scheme.translate(_ASCII_LOWER).split("+")[0]
    if family in _DATA_STORE_SCHEMES:
        return MARKERS["REDACTED_DB"] + trailing
    if at == -1:
        return f"{scheme}://{rest}"
    return f"{scheme}://{MARKERS['REDACTED_CREDENTIALS']}@{rest[at + 1:end]}{trailing}"


# ---------------------------------------------------------------------------
# 2. Secrets: key=value pairs, Authorization schemes, well-known key formats
# ---------------------------------------------------------------------------

_SECRET_ASSIGNMENT = re.compile(
    r"((?:password|passwd|passphrase|pwd|secret|token|(?:api|access|secret|private)[_-]?key|apikey|client[_-]?secret)"
    r"[\"']?[ \t]*[=:][ \t]*)(?!\[REDACTED)(?:\"[^\"\r\n]*\"|'[^'\r\n]*'|[^ \t\r\n\f\v;&,'\")\]}]+)",
    re.ASCII | re.IGNORECASE,
)

_AUTHORIZATION_VALUE = re.compile(r"\b(Bearer|bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{8,}", re.ASCII)

_KNOWN_SECRET_FORMAT = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+|gh[pousr]_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)",
    re.ASCII,
)

# ---------------------------------------------------------------------------
# 3. SQL: only inside recognised statements (never bare English words)
# ---------------------------------------------------------------------------

_SQL_NAME = r'(?:[A-Za-z0-9_$]+|"[^"\r\n]{1,128}"|`[^`\r\n]{1,128}`|\[[^\]\r\n]{1,128}\])'
_SQL_QUALIFIED_NAME = rf"{_SQL_NAME}(?:\.{_SQL_NAME}){{0,3}}"
_SQL_GAP = r"[ \t]+"
_SQL_COMPARISON = (
    rf"(?:[ \t]*(?:=|<|>|!=)|{_SQL_GAP}(?:LIKE|IN|BETWEEN)\b|{_SQL_GAP}IS{_SQL_GAP}(?:NOT{_SQL_GAP})?NULL\b)"
)
_SQL_ALIAS = rf"(?:{_SQL_GAP}(?:AS{_SQL_GAP})?[A-Za-z0-9_$]+)?"

# Starts of statements (or clauses) that are unmistakably SQL. A bare `update`, `from` or `join`
# in a sentence does not match: every alternative needs the structure that follows the keyword.
_SQL_STATEMENT_STARTS = (
    rf"SELECT{_SQL_GAP}(?:DISTINCT{_SQL_GAP}|TOP{_SQL_GAP}[0-9]+{_SQL_GAP})?"
    rf"(?:\*|{_SQL_QUALIFIED_NAME}(?:[ \t]*[,(]|{_SQL_GAP}(?:FROM|AS)\b))",
    rf"INSERT{_SQL_GAP}INTO{_SQL_GAP}{_SQL_NAME}",
    rf"DELETE{_SQL_GAP}FROM{_SQL_GAP}{_SQL_NAME}",
    rf"UPDATE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_GAP}SET{_SQL_GAP}{_SQL_QUALIFIED_NAME}[ \t]*=",
    rf"(?:CREATE|ALTER|DROP|TRUNCATE){_SQL_GAP}(?:(?:TEMP|TEMPORARY|UNLOGGED|UNIQUE|MATERIALIZED){_SQL_GAP})?"
    rf"(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA|SEQUENCE){_SQL_GAP}{_SQL_NAME}",
    rf'FROM{_SQL_GAP}"[^"\r\n]{{1,128}}"\."',
    rf"FROM{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_ALIAS}{_SQL_GAP}WHERE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_COMPARISON}",
    rf"FROM{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_ALIAS}{_SQL_GAP}"
    rf"(?:(?:INNER|LEFT|RIGHT|FULL|CROSS){_SQL_GAP}(?:OUTER{_SQL_GAP})?)?JOIN{_SQL_GAP}{_SQL_NAME}",
    rf"WHERE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_COMPARISON}",
    r"VALUES[ \t]*\(",
)

# Following lines that open with a clause keyword belong to the same (pretty-printed) statement.
_SQL_CONTINUATION_LINE = (
    r"\r?\n[ \t]*(?:(?:FROM|WHERE|AND|OR|SET|VALUES|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|ON|GROUP|ORDER|HAVING|LIMIT"
    r"|OFFSET|RETURNING|UNION|INTO)\b|[()])[^\r\n]*"
)

# A recognised statement is redacted to the end of its line: columns, tables and literals all go.
_SQL_STATEMENT = re.compile(
    rf"\b(?:{'|'.join(_SQL_STATEMENT_STARTS)})[^\r\n]*(?:{_SQL_CONTINUATION_LINE})*",
    re.ASCII | re.IGNORECASE,
)

# Database error messages name objects in quotes: `relation "users"`, `Duplicate entry '...' for key '...'`.
_SQL_OBJECT_NAME = re.compile(
    r"\b(relation|table|column|constraint|database|schema|role|user|index|key|entry|view|sequence)[ \t]+"
    r"(?:\"[^\"\r\n]{1,128}\"|'[^'\r\n]{1,128}'|`[^`\r\n]{1,128}`)",
    re.ASCII | re.IGNORECASE,
)


def _redact_sql_statement(match: "re.Match[str]") -> str:
    text = match.group(0)
    end = 0
    while end < len(text) and text[end] not in " \t(":
        end += 1
    return f"{text[:end]} {MARKERS['REDACTED_DB']}"


# ---------------------------------------------------------------------------
# 4. File paths: any root, spaces in directory names, Windows drive and UNC paths
# ---------------------------------------------------------------------------

# Characters that can never be part of a path in a log line.
_PATH_STOP = r"\r\n:*?\"'<>|`"
_NOT_INSIDE_WORD = r"(?<![A-Za-z0-9_/\\.-])"

# Where a path can begin. Every alternative is anchored by a look-behind, so scanning is linear.
_PATH_START = re.compile(
    "|".join((
        r"file:///?(?:[A-Za-z]:[/\\])?",  # file URL
        r"(?<![A-Za-z0-9])[A-Za-z]:[/\\]+",  # Windows drive, either slash
        r"(?<![A-Za-z0-9:/\\])\\\\(?=[A-Za-z0-9_.$-])",  # UNC share
        r"(?<![A-Za-z0-9._~/\\$@%+\])-])/(?=[A-Za-z0-9_.@~+-])",  # absolute POSIX path
        _NOT_INSIDE_WORD + r"~[A-Za-z0-9_.-]*[/\\]",  # home directory
        _NOT_INSIDE_WORD + r"(?:\.\.[/\\])+",  # relative path leaving the project
        _NOT_INSIDE_WORD + r"(?:node_modules|site-packages|dist-packages|\.?venv)[/\\]",  # dependency directories
    )),
    re.ASCII,
)

# Path body without spaces: directories, then a final segment that stops at punctuation.
_PATH_BODY = re.compile(
    rf"(?:[^ \t\f\v{_PATH_STOP}/\\]+[/\\]+)*[^ \t\f\v{_PATH_STOP}/\\()\[\]{{}},;=]*",
    re.ASCII,
)
# Everything up to the next character that cannot be in a path; may contain spaces and parentheses.
_PATH_RUN = re.compile(rf"[^{_PATH_STOP};,=]*", re.ASCII)
_PATH_SEPARATORS = re.compile(r"[/\\]+")
_DECIMAL_DIGITS = "0123456789"

_PYTHON_ENVIRONMENT_DIRECTORIES = frozenset({"site-packages", "dist-packages", "venv", ".venv"})
# Directory names that start the project-relative part worth keeping for debugging.
_PROJECT_DIRECTORIES = frozenset({"src", "lib", "dist", "build", "test", "tests"})


def _redact_path(path: str) -> str:
    segments = [segment for segment in _PATH_SEPARATORS.split(path) if segment != ""]
    # `/health` gibi tek parçalı bir yol dosya yolu değil, büyük olasılıkla bir rotadır.
    if path.startswith("/") and len(segments) < 2:
        return path
    if "node_modules" in segments:
        return MARKERS["NODE_MODULES"]
    if any(segment in _PYTHON_ENVIRONMENT_DIRECTORIES for segment in segments):
        return MARKERS["PYTHON_ENV"]
    # Mutlak ön ek (kullanıcı dizini, dağıtım kökü) tümüyle atılır; yalnızca proje içi kısım kalır.
    for index, segment in enumerate(segments[:-1]):
        if segment in _PROJECT_DIRECTORIES:
            return f"{MARKERS['PROJECT_ROOT']}/{'/'.join(segments[index:])}"
    return MARKERS["PROJECT_ROOT"]


def _spaced_path_end(text: str, body_start: int, run_end: int) -> int:
    """
    End of a path that may contain spaces ("/Users/John Smith/Secret Project/src/db.ts").
    Boşluklu yol yalnızca nerede bittiği belli olduğunda kabul edilir: tırnak, `:satır` ya da
    satır sonundaki `)`. Aksi halde `-1` döner ve boşluksuz biçim kullanılır; böylece bir yolun
    ardından gelen düz yazı yutulmaz.
    """
    following = text[run_end] if run_end < len(text) else ""
    if following in ('"', "'", "`"):
        return run_end
    if following == ":":
        after = text[run_end + 1] if run_end + 1 < len(text) else ""
        return run_end if after != "" and after in _DECIMAL_DIGITS else -1
    if following in ("", "\r", "\n"):
        end = run_end
        while end > body_start and text[end - 1] == ")":
            end -= 1
        return end if end < run_end else -1
    return -1


def _redact_paths(text: str) -> str:
    """
    Finds and redacts file paths. Written as a scan instead of one regular expression so that the
    "path with spaces" attempt runs at most once over any part of the text (`dead_until`).
    """
    parts: List[str] = []
    copied = 0
    dead_until = 0
    position = 0
    while True:
        start = _PATH_START.search(text, position)
        if start is None:
            break
        body_start = start.end()
        end = -1
        if body_start >= dead_until:
            run_end = _PATH_RUN.match(text, body_start).end()  # type: ignore[union-attr]
            end = _spaced_path_end(text, body_start, run_end)
            # Bu koşunun içinden başlayan her aday aynı yerde biter; yeniden taranmaz.
            if end == -1:
                dead_until = run_end
        if end == -1:
            end = _PATH_BODY.match(text, body_start).end()  # type: ignore[union-attr]
        parts.append(text[copied:start.start()])
        parts.append(_redact_path(text[start.start():end]))
        copied = end
        position = max(end, start.start() + 1)
    parts.append(text[copied:])
    return "".join(parts)


# ---------------------------------------------------------------------------
# 5. IP addresses
# ---------------------------------------------------------------------------

# Candidate only; `_redact_ipv6` decides. Starting at a boundary keeps `Foo::bar` and `12:34:56` intact.
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z:])", re.ASCII)

_IPV4_ADDRESS = re.compile(
    r"(?<![0-9A-Za-z.])(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})"
    r"(?![0-9A-Za-z]|\.[0-9])",
    re.ASCII,
)

_HEX_DIGIT = re.compile(r"[0-9A-Fa-f]", re.ASCII)


def _redact_ipv6(match: "re.Match[str]") -> str:
    text = match.group(0)
    # Tek başına `::` (kod metni, kapsam işleci) adres değildir.
    if not _HEX_DIGIT.search(text):
        return text
    # Cümle sonu noktası ya da `adres:` biçimindeki iki nokta adaya dahil olabilir; en fazla iki
    # karakter geri çekilerek denenir.
    trimmed = 0
    while trimmed <= 2 and trimmed < len(text):
        candidate = text[:len(text) - trimmed]
        if candidate.count(":") >= 2 and parse_ipv6(candidate) is not None:
            return MARKERS["REDACTED_IP"] + text[len(text) - trimmed:]
        if candidate[-1] not in ".:":
            break
        trimmed += 1
    return text


def redact_sensitive_text(text: str) -> str:
    """
    Redacts sensitive data from arbitrary text (an error message, a log line, a traceback).

    Order matters: URLs first (they contain `/`, `:` and digits the later passes would split),
    then secrets, SQL, paths and finally IP addresses.
    """
    text = _URL_TOKEN.sub(_redact_url, text)
    text = _SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + MARKERS["REDACTED"], text)
    text = _AUTHORIZATION_VALUE.sub(lambda match: f"{match.group(1)} {MARKERS['REDACTED']}", text)
    text = _KNOWN_SECRET_FORMAT.sub(MARKERS["REDACTED_SECRET"], text)
    text = _SQL_STATEMENT.sub(_redact_sql_statement, text)
    text = _SQL_OBJECT_NAME.sub(lambda match: f"{match.group(1)} {MARKERS['REDACTED_DB']}", text)
    text = _redact_paths(text)
    text = _IPV6_CANDIDATE.sub(_redact_ipv6, text)
    return _IPV4_ADDRESS.sub(MARKERS["REDACTED_IP"], text)


_MAX_DESCRIPTION_LENGTH = 16_384
# How many `__cause__` / `__context__` links are followed.
MAX_CAUSE_DEPTH = 5


def _format_exception(exc: BaseException) -> str:
    try:
        return "".join(traceback.format_exception(type(exc), exc, exc.__traceback__, chain=False)).rstrip("\n")
    except Exception:
        return type(exc).__name__


def _next_in_chain(exc: BaseException) -> Any:
    if exc.__cause__ is not None:
        return exc.__cause__
    return None if exc.__suppress_context__ else exc.__context__


def describe_throwable(value: Any) -> str:
    """
    Turns any raised (or otherwise reported) value into text without trusting it: `__str__` may
    raise. Exceptions are formatted with their traceback and a bounded, cycle-safe cause chain.
    """
    try:
        if isinstance(value, BaseException):
            parts = [_format_exception(value)]
            seen = {id(value)}
            current = _next_in_chain(value)
            while current is not None and id(current) not in seen and len(parts) <= MAX_CAUSE_DEPTH:
                seen.add(id(current))
                parts.append("Caused by: " + _format_exception(current))
                current = _next_in_chain(current)
            text = "\n".join(parts)
        else:
            text = value if isinstance(value, str) else str(value)
    except Exception:
        text = f"[unprintable {type(value).__name__}]"
    if len(text) > _MAX_DESCRIPTION_LENGTH:
        return text[:_MAX_DESCRIPTION_LENGTH] + "…[truncated]"
    return text


def sanitize_traceback(exc: Any) -> str:
    """
    Sanitizes a traceback or error string by redacting sensitive information:
    credentials in URLs of any scheme and whole data-store connection strings, `password=`-style
    pairs, bearer tokens and well-known API key formats, recognised SQL statements, absolute file
    paths (POSIX, Windows, UNC, with spaces) and IPv4/IPv6 addresses.

    Args:
        exc: An exception, a string, or any other value.

    Returns:
        The sanitized string with all sensitive data replaced by safe markers.
    """
    return redact_sensitive_text(describe_throwable(exc))
