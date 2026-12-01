"""
VibeShield Stack Trace Sanitizer (Python)

Prevents sensitive information from leaking through error tracebacks and messages.
Redacts private keys, credentials in URLs, secrets, SQL statements, file paths and IP addresses.

Tasarım notları:
- Her desen bir sınır koşuluyla başlar ve yalnızca sınırlı ya da tek anlamlı tekrarlar içerir;
  düşmanca girdide de doğrusal zamanda çalışır. Karar gerektiren işler (yol nerede biter, bu
  aday gerçekten IPv6 mı, SQL ifadesi hangi satırda sona erer) desenle değil, eşleşme üzerinde
  çalışan küçük taramalarla verilir; her tarama metnin bir bölümünü en fazla bir kez okur.
- Desenler ve çıktılar TypeScript sürümüyle birebir aynıdır (`test-vectors/stack-sanitizer.json`).
  Bu yüzden `\\s`, `\\w`, `.` gibi iki dilde farklı davranan kısaltmalar yerine açık karakter
  sınıfları ve `re.ASCII` kullanılır.
- Sezgiseldir: aşağıda sayılan biçimleri kapatır, serbest metindeki her sırrı bulamaz.
  Bilinçli sınırlar: SQL yalnızca BÜYÜK HARFLİ anahtar sözcüklerle tanınır; şemasız
  `kullanıcı:parola@host` ve parolasında kodlanmamış `/` olan URL'ler kapsam dışıdır.

Standard library only.
"""

import json
import math
import re
import traceback
from typing import Any, List

from ..network.ip_classifier import parse_ipv6

# Redaction markers
MARKERS = {
    "PATH": "[PATH]",
    "REDACTED_IP": "[REDACTED_IP]",
    "REDACTED_DB": "[REDACTED_DB_INFO]",
    "REDACTED_CREDENTIALS": "[REDACTED_CREDENTIALS]",
    "REDACTED_SECRET": "[REDACTED_SECRET]",
    "REDACTED_PRIVATE_KEY": "[REDACTED_PRIVATE_KEY]",
    "REDACTED": "[REDACTED]",
}

_ASCII_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}

# ---------------------------------------------------------------------------
# 1. Private keys and URLs
# ---------------------------------------------------------------------------

# A PEM private-key block; the body cannot contain `-`, so the scan stops at the END line.
_PRIVATE_KEY_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[^-]*(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----)?", re.ASCII
)

# `scheme://rest-up-to-whitespace`; the scheme may only start at a boundary so letter runs are scanned once.
_URL_TOKEN = re.compile(r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31})://([^ \t\r\n\f\v]+)", re.ASCII)

# Schemes whose URLs are connection strings: host, port and database name are sensitive too.
_DATA_STORE_SCHEMES = frozenset({
    "postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis", "rediss", "mssql", "sqlserver", "sqlite",
    "oracle", "clickhouse", "cockroachdb", "cassandra", "couchbase", "neo4j", "bolt", "memcached", "db2",
    "snowflake", "redshift", "trino", "presto", "amqp", "amqps", "kafka", "nats", "mqtt", "ldap", "ldaps",
})

_TRAILING_PUNCTUATION = ")]}'\",.;>"


def _redact_url(match: "re.Match[str]") -> str:
    scheme, rest = match.group(1), match.group(2)
    if scheme.translate(_ASCII_LOWER).split("+")[0] in _DATA_STORE_SCHEMES:
        # Bağlantı dizgisinde parola her noktalamayı içerebilir; son `@` işaretinden önce kesilmez.
        at = rest.rfind("@")
        end = len(rest)
        while end > at + 1 and rest[end - 1] in _TRAILING_PUNCTUATION:
            end -= 1
        return MARKERS["REDACTED_DB"] + rest[end:]
    # Kimlik bilgisi yalnızca "authority" bölümündedir: yol ya da sorgudaki `@` (`/@types/node`,
    # `?email=a@b.com`) kimlik bilgisi değildir.
    authority_end = 0
    while authority_end < len(rest) and rest[authority_end] not in "/?#":
        authority_end += 1
    at = rest.rfind("@", 0, authority_end)
    if authority_end == 0 or at == -1:
        return f"{scheme}://{rest}"
    return f"{scheme}://{MARKERS['REDACTED_CREDENTIALS']}@{rest[at + 1:]}"


# ---------------------------------------------------------------------------
# 2. Secrets: HTTP credential headers, key=value pairs, well-known key formats
# ---------------------------------------------------------------------------

_ALREADY_REDACTED = r"(?!\[REDACTED)"

# `Authorization: <scheme> <credentials>`; `_redact_authorization` keeps the scheme name only.
_AUTHORIZATION_HEADER = re.compile(
    r"\b(Authorization[\"']?[ \t]*[:=][ \t]*[\"']?)([^\r\n\"',;]+)", re.ASCII | re.IGNORECASE
)
_AUTHORIZATION_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,20}\Z", re.ASCII)


def _redact_authorization(match: "re.Match[str]") -> str:
    prefix, value = match.group(1), match.group(2)
    if "[REDACTED" in value:
        return match.group(0)
    space = value.find(" ")
    scheme = "" if space == -1 else value[:space]
    if _AUTHORIZATION_SCHEME.match(scheme):
        return f"{prefix}{scheme} {MARKERS['REDACTED']}"
    return prefix + MARKERS["REDACTED"]


_COOKIE_HEADER = re.compile(rf"\b((?:Set-)?Cookie[ \t]*:[ \t]*)(?![ \t]){_ALREADY_REDACTED}[^\r\n]+", re.ASCII | re.IGNORECASE)

_SECRET_KEY_NAME = (
    r"(?:password|passwd|passphrase|pwd|secret|token|(?:x-)?(?:api|access|secret|private|account|sharedaccess)[_-]?key"
    r"|apikey|client[_-]?secret|sharedaccesssignature)"
)
# A quoted value may contain spaces and escaped quotes; an unterminated quote runs to the end of the line.
_SECRET_VALUE = (
    r"(?:\"(?:[^\"\\\r\n]|\\[^\r\n])*\"|'(?:[^'\\\r\n]|\\[^\r\n])*'|[\"'][^\r\n]*|[^ \t\r\n\f\v;&,'\")\]}]+)"
)
# `key=value` / `key: value`. When whitespace follows the separator the value must not read as
# prose (`password: must be at least 8 characters`, `The token = operator is invalid`):
# a lower-case word followed by another word is left alone.
_SECRET_ASSIGNMENT = re.compile(
    rf"({_SECRET_KEY_NAME}[\"']?[ \t]*[=:](?:[ \t]+(?![a-z]+[ \t]+[A-Za-z])|(?![ \t]))){_ALREADY_REDACTED}{_SECRET_VALUE}",
    re.ASCII | re.IGNORECASE,
)

# Short query-parameter names that carry secrets only inside a query string.
_SECRET_QUERY_PARAMETER = re.compile(
    rf"([?&](?:sig|signature|code|key)=){_ALREADY_REDACTED}[^ \t\r\n\f\v&#'\")\]}}]+", re.ASCII
)

# `Bearer <token>` outside an Authorization header: only a token-shaped value (16+ characters,
# not a plain lower-case word) so that "Bearer authentication is required" stays readable.
_BARE_AUTHORIZATION_VALUE = re.compile(
    r"\b([Bb]earer|BEARER|[Bb]asic|BASIC)[ \t]+(?![a-z]+(?![A-Za-z0-9._~+/=-]))[A-Za-z0-9._~+/=-]{16,}", re.ASCII
)

_KNOWN_SECRET_FORMAT = re.compile(
    r"(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+|whsec_[A-Za-z0-9]{16,}"
    r"|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}"
    r"|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)",
    re.ASCII,
)

_SLACK_WEBHOOK = re.compile(rf"(hooks\.slack\.com/services/){_ALREADY_REDACTED}[A-Za-z0-9/]+", re.ASCII)

# ---------------------------------------------------------------------------
# 3. SQL: statements with UPPER-CASE keywords only (lower-case text is treated as prose)
# ---------------------------------------------------------------------------

_SQL_NAME = r'(?:[A-Za-z0-9_$]+|"[^"\r\n]{1,128}"|`[^`\r\n]{1,128}`|\[[^\]\r\n]{1,128}\])'
_SQL_QUALIFIED_NAME = rf"{_SQL_NAME}(?:\.{_SQL_NAME}){{0,3}}"
# Whitespace inside a statement head: spaces and at most one line break (never a blank line).
_SQL_GAP = r"(?:[ \t]+(?:\r?\n[ \t]*)?|\r?\n[ \t]*)"
_SQL_COMPARISON = (
    rf"(?:[ \t]*(?:=|<|>|!=)|{_SQL_GAP}(?:LIKE|IN|BETWEEN)\b|{_SQL_GAP}IS{_SQL_GAP}(?:NOT{_SQL_GAP})?NULL\b)"
)
_SQL_ALIAS = rf"(?:{_SQL_GAP}(?:AS{_SQL_GAP})?[A-Za-z0-9_$]+)?"

# Starts of statements (or clauses). Keywords are matched case-sensitively in upper case and every
# alternative except `SELECT` carries its own structure; `SELECT` is confirmed in `_redact_sql_statements`.
_SQL_START = re.compile(
    r"\b(?:" + "|".join((
        r"SELECT(?=[ \t\r\n])",
        rf"INSERT{_SQL_GAP}INTO{_SQL_GAP}{_SQL_NAME}",
        rf"DELETE{_SQL_GAP}FROM{_SQL_GAP}{_SQL_NAME}",
        rf"UPDATE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_ALIAS}{_SQL_GAP}SET\b",
        rf"(?:CREATE|ALTER|DROP){_SQL_GAP}(?:(?:OR{_SQL_GAP}REPLACE|TEMP|TEMPORARY|UNLOGGED|UNIQUE|MATERIALIZED|GLOBAL|LOCAL)"
        rf"{_SQL_GAP}){{0,2}}(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA|SEQUENCE|USER|ROLE|LOGIN|FUNCTION|PROCEDURE|TRIGGER)\b",
        rf"TRUNCATE{_SQL_GAP}(?:TABLE{_SQL_GAP})?{_SQL_NAME}",
        rf"IDENTIFIED{_SQL_GAP}BY\b",
        rf"CALL{_SQL_GAP}[A-Za-z0-9_$.]+[ \t]*\(",
        rf"EXEC(?:UTE)?{_SQL_GAP}[A-Za-z0-9_$.]+",
        rf'FROM{_SQL_GAP}"[^"\r\n]{{1,128}}"\."',
        rf"FROM{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_ALIAS}{_SQL_GAP}WHERE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_COMPARISON}",
        rf"FROM{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_ALIAS}{_SQL_GAP}"
        rf"(?:(?:INNER|LEFT|RIGHT|FULL|CROSS){_SQL_GAP}(?:OUTER{_SQL_GAP})?)?JOIN{_SQL_GAP}{_SQL_NAME}",
        rf"WHERE{_SQL_GAP}{_SQL_QUALIFIED_NAME}{_SQL_COMPARISON}",
        rf"SET{_SQL_GAP}{_SQL_QUALIFIED_NAME}[ \t]*=",
        r"VALUES[ \t]*\(",
    )) + ")",
    re.ASCII,
)

# `SELECT` that is followed by a literal, `*`, a number or a function call needs no `FROM`.
_SQL_SELECT_EXPRESSION = re.compile(
    r"SELECT[ \t\r\n]+(?:['*0-9]|DISTINCT\b|TOP\b|[A-Za-z_][A-Za-z0-9_.]{0,64}\()", re.ASCII
)
_SQL_FROM = re.compile(r"\bFROM\b", re.ASCII)
# A following line that opens with a clause keyword (or the SQLAlchemy parameter line) continues the statement.
_SQL_CONTINUATION_LINE = re.compile(
    r"[ \t]*(?:(?:SELECT|FROM|WHERE|AND|OR|SET|VALUES|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|ON|GROUP|ORDER|HAVING|LIMIT|OFFSET"
    r"|RETURNING|UNION|INTO|WITH|AS|CASE|WHEN|THEN|ELSE|END|IN|NOT|EXISTS|USING)\b|[(),]|\[parameters:)",
    re.ASCII,
)
# A line that ends with one of these is not finished: the next line belongs to the statement.
_SQL_OPEN_LINE_END = re.compile(
    r"(?:[,(=]|(?:^|[^A-Za-z0-9_])(?:SELECT|DISTINCT|FROM|WHERE|AND|OR|SET|VALUES|ON|BY|INTO|JOIN|AS|IN|UPDATE|TABLE|LIKE"
    r"|NOT|WHEN|THEN|ELSE))\Z",
    re.ASCII,
)

# Database error messages name objects in quotes: `relation "users"`, `Duplicate entry '...' for key '...'`.
_SQL_OBJECT_NAME = re.compile(
    r"\b(relation|table|column|constraint|database|schema|role|user|index|key|entry|view|sequence)[ \t]+"
    r"(?:\"[^\"\r\n]{1,128}\"|'[^'\r\n]{1,128}'|`[^`\r\n]{1,128}`)",
    re.ASCII | re.IGNORECASE,
)

_LINE_BLANKS = " \t\r"


def _line_end_from(text: str, position: int) -> int:
    end = text.find("\n", position)
    return len(text) if end == -1 else end


def _sql_statement_end(text: str, first_line_end: int) -> int:
    """End (exclusive) of the pretty-printed statement whose first line ends at `first_line_end`."""
    line_start = text.rfind("\n", 0, first_line_end) + 1
    line_end = first_line_end
    while True:
        content_end = line_end
        while content_end > line_start and text[content_end - 1] in _LINE_BLANKS:
            content_end -= 1
        if line_end >= len(text) or (content_end > 0 and text[content_end - 1] == ";"):
            return line_end
        next_start = line_end + 1
        next_end = _line_end_from(text, next_start)
        next_content = next_start
        while next_content < next_end and text[next_content] in _LINE_BLANKS:
            next_content += 1
        if next_content == next_end:
            return line_end  # boş satır ifadeyi bitirir
        continues = _SQL_CONTINUATION_LINE.match(text, next_start) is not None or (
            _SQL_OPEN_LINE_END.search(text[max(line_start, content_end - 12):content_end]) is not None
        )
        if not continues:
            return line_end
        line_start, line_end = next_start, next_end


def _redact_sql_statements(text: str) -> str:
    """
    Redacts recognised statements from their keyword to the end of the statement.
    The statement end and the next `FROM` are remembered between candidates, so a text full of
    unconfirmed `SELECT` words is still scanned once.
    """
    parts: List[str] = []
    copied = 0
    chain_start = chain_end = -1
    from_searched = from_found = -1
    position = 0
    while True:
        match = _SQL_START.search(text, position)
        if match is None:
            break
        start, head_end = match.start(), match.end()
        position = head_end
        if not (chain_start <= head_end <= chain_end):
            first_line_end = _line_end_from(text, head_end)
            chain_start = text.rfind("\n", 0, first_line_end) + 1
            chain_end = _sql_statement_end(text, first_line_end)
        end = chain_end

        if match.group(0) == "SELECT":
            confirmed = _SQL_SELECT_EXPRESSION.match(text, start) is not None
            if not confirmed:
                if from_searched == -1 or (from_found != -1 and from_found < head_end):
                    found = _SQL_FROM.search(text, head_end)
                    from_found = -1 if found is None else found.start()
                    from_searched = head_end
                confirmed = from_found != -1 and from_found < end
            if not confirmed:
                continue

        keyword_end = start
        while keyword_end < head_end and "A" <= text[keyword_end] <= "Z":
            keyword_end += 1
        parts.append(text[copied:start])
        parts.append(f"{text[start:keyword_end]} {MARKERS['REDACTED_DB']}")
        copied = end
        position = end
    parts.append(text[copied:])
    return "".join(parts)


# ---------------------------------------------------------------------------
# 4. File paths: redacted to `[PATH]/<file name>`; no directory name survives
# ---------------------------------------------------------------------------

# Characters that can never be part of a path in a log line.
_PATH_STOP = r"\r\n:*?\"'<>|`"
_NOT_INSIDE_WORD = r"(?<![A-Za-z0-9_/\\.-])"
# Directories that only exist as filesystem roots; a route such as `/api/users/42` is not a file path.
_POSIX_ROOTS = "Users|home|root|var|opt|srv|app|usr|etc|tmp|mnt|private|workspace|workspaces|data|proc|run|builds|github"
_FILE_NAME_CHARACTER = r"[A-Za-z0-9_.@~+%$-]"

_PATH_ROOT = "|".join((
    r"file:///?(?:[A-Za-z]:[/\\])?",  # file URL
    r"(?<![A-Za-z0-9])[A-Za-z]:(?:\\+|/(?!/))",  # Windows drive, either slash
    r"(?<![A-Za-z0-9:/\\])\\\\(?=[A-Za-z0-9_.$-])",  # UNC share
    rf"(?<![A-Za-z0-9._~/\\$@%+\])-])/(?:{_POSIX_ROOTS})(?=[/\\])",  # POSIX root
    _NOT_INSIDE_WORD + r"~[A-Za-z0-9_.-]*(?=[/\\])",  # home directory
))
# Group 1: a path that starts at a filesystem root (the body is found by `_rooted_path_end`).
# Group 2: any other slash-separated token; it is a file path only when it ends in a file extension.
_PATH_CANDIDATE = re.compile(
    rf"({_PATH_ROOT})|((?<![A-Za-z0-9_.~/\\$@%+:\]-])(?:{_FILE_NAME_CHARACTER}+)?"
    rf"(?:[/\\]+{_FILE_NAME_CHARACTER}+)+)",
    re.ASCII,
)
_PATH_ROOT_HERE = re.compile(_PATH_ROOT, re.ASCII)

# One space-free piece of a path; may contain parentheses ("Files (x86)\Acme").
_PATH_PIECE = re.compile(rf"[^ \t\f\v{_PATH_STOP};,=]*", re.ASCII)
_FILE_EXTENSION = re.compile(r"\.[A-Za-z][A-Za-z0-9]{0,9}\Z", re.ASCII)
_HAS_LETTER = re.compile(r"[A-Za-z]", re.ASCII)
# How many plain words may sit between two pieces of a directory name ("My Secret Project Files/src").
_MAX_WORDS_INSIDE_DIRECTORY_NAME = 3
_CLOSERS = ")]}."


def _trim_closers(text: str, start: int, end: int) -> int:
    while end > start and text[end - 1] in _CLOSERS:
        end -= 1
    return end


def _file_name_of(path: str) -> str:
    cut = len(path)
    while cut > 0 and path[cut - 1] not in "/\\":
        cut -= 1
    name = path[cut:]
    return name if _FILE_EXTENSION.search(name) else ""


def _redacted_path(path: str) -> str:
    name = _file_name_of(path)
    # Uzantısız son parça bir dizin adıdır (kullanıcı adı, proje adı); tutulmaz.
    return MARKERS["PATH"] if name == "" else f"{MARKERS['PATH']}/{name}"


def _rooted_path_end(text: str, body_start: int) -> int:
    """
    End of a path that starts at a filesystem root. Directory names may contain spaces
    ("/Users/John Smith/Secret Project/src/db.ts"): the path is extended across single spaces
    while a following piece still contains a separator, and it ends at the first piece that is a
    file name. Bir dosya adından sonra gelen düz yazı ("... secret.txt not found") yola katılmaz.
    """
    piece_end = _PATH_PIECE.match(text, body_start).end()  # type: ignore[union-attr]
    end = _trim_closers(text, body_start, piece_end)
    if end != piece_end or _file_name_of(text[body_start:end]) != "":
        return end

    words = 0
    length = len(text)
    while words <= _MAX_WORDS_INSIDE_DIRECTORY_NAME and piece_end < length and text[piece_end] == " ":
        piece_start = piece_end + 1
        if _PATH_ROOT_HERE.match(text, piece_start) is not None:
            break  # yeni bir kök: ayrı yol
        piece_end = _PATH_PIECE.match(text, piece_start).end()  # type: ignore[union-attr]
        if piece_end == piece_start:
            break
        trimmed_end = _trim_closers(text, piece_start, piece_end)
        piece = text[piece_start:trimmed_end]
        has_separator = "/" in piece or "\\" in piece
        if has_separator and _HAS_LETTER.search(piece):
            end = trimmed_end
            words = 0
            if trimmed_end != piece_end or _file_name_of(piece) != "":
                break
        elif words == 0 and _FILE_EXTENSION.search(piece):
            end = trimmed_end  # "my notes.txt": son parçada da boşluk olabilir
            break
        else:
            words += 1
    return end


def _redact_paths(text: str) -> str:
    parts: List[str] = []
    copied = 0
    position = 0
    while True:
        match = _PATH_CANDIDATE.search(text, position)
        if match is None:
            break
        start, end = match.start(), match.end()
        if match.group(1) is not None:
            end = _rooted_path_end(text, end)
            replacement = _redacted_path(text[start:end])
        else:
            name = _file_name_of(match.group(0))
            if name == "":
                position = end
                continue  # `/api/users/42`, `text/html`, `11/30/2026`: dosya yolu değil
            replacement = f"{MARKERS['PATH']}/{name}"
        parts.append(text[copied:start])
        parts.append(replacement)
        copied = end
        position = max(end, start + 1)
    parts.append(text[copied:])
    return "".join(parts)


# ---------------------------------------------------------------------------
# 5. IP addresses
# ---------------------------------------------------------------------------

# Candidate only; `_redact_ipv6` decides. Starting at a boundary keeps `Foo::bar` and `12:34:56` intact.
_IPV6_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z:])", re.ASCII)

# Not after `version ` and not followed by a further `.digit`, so `version 1.2.3.4` and `1.2.3.4.5` stay.
_IPV4_ADDRESS = re.compile(
    r"(?<![0-9A-Za-z.])(?<!version )(?<!Version )(?<!VERSION )"
    r"(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})"
    r"(?![0-9A-Za-z]|\.[0-9])",
    re.ASCII,
)

_DECIMAL_DIGIT = re.compile(r"[0-9]", re.ASCII)


def _looks_like_ipv6(candidate: str) -> bool:
    """`abc::def` and `dead::beef` are identifiers more often than addresses: require a digit or three groups."""
    if _DECIMAL_DIGIT.search(candidate):
        return parse_ipv6(candidate) is not None
    groups = sum(1 for part in candidate.split(":") if part != "")
    return groups >= 3 and parse_ipv6(candidate) is not None


def _redact_ipv6(match: "re.Match[str]") -> str:
    text = match.group(0)
    # Cümle sonu noktası ya da `adres:` biçimindeki iki nokta adaya dahil olabilir; en fazla iki
    # karakter geri çekilerek denenir.
    trimmed = 0
    while trimmed <= 2 and trimmed < len(text):
        candidate = text[:len(text) - trimmed]
        if candidate.count(":") >= 2 and _looks_like_ipv6(candidate):
            return MARKERS["REDACTED_IP"] + text[len(text) - trimmed:]
        if candidate[-1] not in ".:":
            break
        trimmed += 1
    return text


def _redact_once(text: str) -> str:
    """
    One pass over the text. Order matters: key blocks and URLs first (they contain `/`, `:` and
    digits the later passes would split), then secrets, SQL, paths and finally IP addresses.
    """
    redacted = MARKERS["REDACTED"]
    text = _PRIVATE_KEY_BLOCK.sub(MARKERS["REDACTED_PRIVATE_KEY"], text)
    text = _URL_TOKEN.sub(_redact_url, text)
    text = _AUTHORIZATION_HEADER.sub(_redact_authorization, text)
    text = _COOKIE_HEADER.sub(lambda match: match.group(1) + redacted, text)
    text = _SECRET_ASSIGNMENT.sub(lambda match: match.group(1) + redacted, text)
    text = _SECRET_QUERY_PARAMETER.sub(lambda match: match.group(1) + redacted, text)
    text = _BARE_AUTHORIZATION_VALUE.sub(lambda match: f"{match.group(1)} {redacted}", text)
    text = _KNOWN_SECRET_FORMAT.sub(MARKERS["REDACTED_SECRET"], text)
    text = _SLACK_WEBHOOK.sub(lambda match: match.group(1) + MARKERS["REDACTED_SECRET"], text)
    text = _redact_sql_statements(text)
    text = _SQL_OBJECT_NAME.sub(lambda match: f"{match.group(1)} {MARKERS['REDACTED_DB']}", text)
    text = _redact_paths(text)
    text = _IPV6_CANDIDATE.sub(_redact_ipv6, text)
    return _IPV4_ADDRESS.sub(MARKERS["REDACTED_IP"], text)


# A second pass almost always confirms the first; the bound only guards against pathological input.
_MAX_REDACTION_PASSES = 6


def redact_sensitive_text(text: str) -> str:
    """
    Redacts sensitive data from arbitrary text (an error message, a log line, a traceback).

    Idempotent: redacting the result again changes nothing. Bir geçişin yerleştirdiği işaret
    komşu metnin sınırlarını değiştirebilir (ör. bir adresin hemen ardından gelen yol); bu yüzden
    metin değişmeyene kadar yeniden taranır.
    """
    current = text
    for _ in range(_MAX_REDACTION_PASSES):
        following = _redact_once(current)
        if following == current:
            break
        current = following
    return current


# ---------------------------------------------------------------------------
# 6. Describing raised values and bounding the output
# ---------------------------------------------------------------------------

# Longest text returned by `sanitize_traceback` (and sent to a client with `mask_errors=False`).
MAX_SANITIZED_LENGTH = 16_384
# Input beyond this is not scanned at all.
_MAX_SCANNED_LENGTH = 262_144
_TRUNCATION_MARK = "…[truncated]"
_MAX_JSON_DEPTH = 8
_MAX_JSON_NODES = 1_000
# How many `__cause__` / `__context__` links are followed.
MAX_CAUSE_DEPTH = 5
_LONE_SURROGATE = re.compile("[\ud800-\udfff]")


def _stable_string(value: str) -> str:
    encoded = json.dumps(value, ensure_ascii=False)
    # JavaScript eşi olmayan vekil kod noktalarını `\udXXX` olarak yazar.
    return _LONE_SURROGATE.sub(lambda match: f"\\u{ord(match.group(0)):04x}", encoded)


def _stable_number(value: Any) -> str:
    if isinstance(value, int):
        return str(value)
    if not math.isfinite(value):
        return "null"
    magnitude = abs(value)
    if value.is_integer():
        return str(int(value)) if magnitude < 1e21 else "null"
    # Bu aralığın dışında JavaScript ve Python sayıyı farklı yazar (üstel gösterim).
    return repr(value) if 1e-4 <= magnitude < 1e16 else "null"


def _is_plain_container(value: Any) -> bool:
    return type(value) in (dict, list, tuple)


def _stable_json(value: Any, depth: int, budget: List[int]) -> str:
    """
    JSON with one spelling in both languages: no spaces, insertion order, integers as digits,
    anything JSON cannot carry as `null`. Bounded in depth and size.
    """
    budget[0] -= 1
    if budget[0] < 0 or depth > _MAX_JSON_DEPTH:
        return "null"
    if value is None:
        return "null"
    if isinstance(value, str):
        return _stable_string(value)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _stable_number(value)
    if type(value) in (list, tuple):
        items: List[str] = []
        for item in value:
            if budget[0] <= 0:
                break
            items.append(_stable_json(item, depth + 1, budget))
        return "[" + ",".join(items) + "]"
    if type(value) is not dict:
        return "null"
    members: List[str] = []
    for key, member in value.items():
        if budget[0] <= 0:
            break
        if not isinstance(key, str) or callable(member):
            continue
        members.append(f"{_stable_string(key)}:{_stable_json(member, depth + 1, budget)}")
    return "{" + ",".join(members) + "}"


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
    raise. Exceptions are formatted with their traceback and a bounded, cycle-safe cause chain;
    plain data (dicts, lists, numbers, `None`) is written as compact JSON, identically in the
    TypeScript package.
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
            return "\n".join(parts)
        if isinstance(value, str):
            return value
        if value is None or isinstance(value, (bool, int, float)) or _is_plain_container(value):
            return _stable_json(value, 0, [_MAX_JSON_NODES])
        return str(value)
    except Exception:
        return f"[unprintable {type(value).__name__}]"


def sanitize_text(text: str) -> str:
    """
    Redacts `text` and bounds the result. The cut is made AFTER redaction, so a secret that
    straddles the limit is never returned in part; oversized input is first cut at a whitespace
    boundary (no token is split) before it is scanned.
    """
    truncated = False
    if len(text) > _MAX_SCANNED_LENGTH:
        # Sınırı aşan parça (içinde yarım bir sır olabilir) tümüyle atılır: son boşluğa kadar geri gidilir.
        cut = _MAX_SCANNED_LENGTH
        while cut > 0 and text[cut] not in " \n\t\r":
            cut -= 1
        text = text[:cut]
        truncated = True
    redacted = redact_sensitive_text(text)
    if len(redacted) <= MAX_SANITIZED_LENGTH and not truncated:
        return redacted
    return redacted[:MAX_SANITIZED_LENGTH] + _TRUNCATION_MARK


def sanitize_traceback(exc: Any) -> str:
    """
    Sanitizes a traceback or error string by redacting sensitive information:
    private-key blocks, credentials in URLs and whole data-store connection strings, credential
    headers, `password=`-style pairs and well-known API key formats, SQL statements, file paths
    (POSIX, Windows, UNC, with spaces) and IPv4/IPv6 addresses. At most `MAX_SANITIZED_LENGTH`
    characters are returned.

    Args:
        exc: An exception, a string, or any other value.

    Returns:
        The sanitized string with all sensitive data replaced by safe markers.
    """
    return sanitize_text(describe_throwable(exc))
