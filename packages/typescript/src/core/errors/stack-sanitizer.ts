/**
 * VibeShield Stack Trace Sanitizer
 *
 * Prevents sensitive information from leaking through error stack traces and messages.
 * Redacts private keys, credentials in URLs, secrets, SQL statements, file paths and IP addresses.
 *
 * Tasarım notları:
 * - Her desen bir sınır koşuluyla başlar ve yalnızca sınırlı ya da tek anlamlı tekrarlar içerir;
 *   düşmanca girdide de doğrusal zamanda çalışır. Karar gerektiren işler (yol nerede biter, bu
 *   aday gerçekten IPv6 mı, SQL ifadesi hangi satırda sona erer) desenle değil, eşleşme üzerinde
 *   çalışan küçük taramalarla verilir; her tarama metnin bir bölümünü en fazla bir kez okur.
 * - Desenler ve çıktılar Python sürümüyle birebir aynıdır (`test-vectors/stack-sanitizer.json`).
 *   Bu yüzden `\s`, `\w`, `.` gibi iki dilde farklı davranan kısaltmalar yerine açık karakter
 *   sınıfları kullanılır.
 * - Sezgiseldir: aşağıda sayılan biçimleri kapatır, serbest metindeki her sırrı bulamaz.
 *   Bilinçli sınırlar: SQL yalnızca BÜYÜK HARFLİ anahtar sözcüklerle tanınır; şemasız
 *   `kullanıcı:parola@host` ve parolasında kodlanmamış `/` olan URL'ler kapsam dışıdır.
 *
 * Zero external dependencies.
 */

import { parseIpv6 } from '../network/ip-classifier.js';

/** Redaction markers */
export const MARKERS = {
  PATH: '[PATH]',
  REDACTED_IP: '[REDACTED_IP]',
  REDACTED_DB: '[REDACTED_DB_INFO]',
  REDACTED_CREDENTIALS: '[REDACTED_CREDENTIALS]',
  REDACTED_SECRET: '[REDACTED_SECRET]',
  REDACTED_PRIVATE_KEY: '[REDACTED_PRIVATE_KEY]',
  REDACTED: '[REDACTED]',
} as const;

// ---------------------------------------------------------------------------
// 1. Private keys and URLs
// ---------------------------------------------------------------------------

/** A PEM private-key block; the body cannot contain `-`, so the scan stops at the END line. */
const PRIVATE_KEY_BLOCK = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[^-]*(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----)?/g;

/** `scheme://rest-up-to-whitespace`; the scheme may only start at a boundary so letter runs are scanned once. */
const URL_TOKEN = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}):\/\/([^ \t\r\n\f\v]+)/g;

/** Schemes whose URLs are connection strings: host, port and database name are sensitive too. */
const DATA_STORE_SCHEMES: ReadonlySet<string> = new Set([
  'postgres', 'postgresql', 'mysql', 'mariadb', 'mongodb', 'redis', 'rediss', 'mssql', 'sqlserver', 'sqlite',
  'oracle', 'clickhouse', 'cockroachdb', 'cassandra', 'couchbase', 'neo4j', 'bolt', 'memcached', 'db2',
  'snowflake', 'redshift', 'trino', 'presto', 'amqp', 'amqps', 'kafka', 'nats', 'mqtt', 'ldap', 'ldaps',
]);

const TRAILING_PUNCTUATION = ')]}\'",.;>';

function asciiLowerCase(text: string): string {
  return text.replace(/[A-Z]/g, (letter) => String.fromCharCode(letter.charCodeAt(0) + 32));
}

function redactUrl(_match: string, scheme: string, rest: string): string {
  if (DATA_STORE_SCHEMES.has(asciiLowerCase(scheme).split('+')[0])) {
    // Bağlantı dizgisinde parola her noktalamayı içerebilir; son `@` işaretinden önce kesilmez.
    const at = rest.lastIndexOf('@');
    let end = rest.length;
    while (end > at + 1 && TRAILING_PUNCTUATION.includes(rest[end - 1])) end--;
    return `${MARKERS.REDACTED_DB}${rest.slice(end)}`;
  }
  // Kimlik bilgisi yalnızca "authority" bölümündedir: yol ya da sorgudaki `@` (`/@types/node`,
  // `?email=a@b.com`) kimlik bilgisi değildir.
  let authorityEnd = 0;
  while (authorityEnd < rest.length && rest[authorityEnd] !== '/' && rest[authorityEnd] !== '?' && rest[authorityEnd] !== '#') {
    authorityEnd++;
  }
  const at = rest.lastIndexOf('@', authorityEnd - 1);
  if (authorityEnd === 0 || at === -1) return `${scheme}://${rest}`;
  return `${scheme}://${MARKERS.REDACTED_CREDENTIALS}@${rest.slice(at + 1)}`;
}

// ---------------------------------------------------------------------------
// 2. Secrets: HTTP credential headers, key=value pairs, well-known key formats
// ---------------------------------------------------------------------------

const ALREADY_REDACTED = '(?!\\[REDACTED)';

/** `Authorization: <scheme> <credentials>`; `redactAuthorization` keeps the scheme name only. */
const AUTHORIZATION_HEADER = /\b(Authorization["']?[ \t]*[:=][ \t]*["']?)([^\r\n"',;]+)/gi;
const AUTHORIZATION_SCHEME = /^[A-Za-z][A-Za-z0-9_-]{0,20}$/;

function redactAuthorization(match: string, prefix: string, value: string): string {
  if (value.includes('[REDACTED')) return match;
  const space = value.indexOf(' ');
  const scheme = space === -1 ? '' : value.slice(0, space);
  return AUTHORIZATION_SCHEME.test(scheme) ? `${prefix}${scheme} ${MARKERS.REDACTED}` : `${prefix}${MARKERS.REDACTED}`;
}

const COOKIE_HEADER = new RegExp(`\\b((?:Set-)?Cookie[ \\t]*:[ \\t]*)(?![ \\t])${ALREADY_REDACTED}[^\\r\\n]+`, 'gi');

const SECRET_KEY_NAME =
  '(?:password|passwd|passphrase|pwd|secret|token|(?:x-)?(?:api|access|secret|private|account|sharedaccess)[_-]?key|apikey|client[_-]?secret|sharedaccesssignature)';
/** A quoted value may contain spaces and escaped quotes; an unterminated quote runs to the end of the line. */
const SECRET_VALUE =
  '(?:"(?:[^"\\\\\\r\\n]|\\\\[^\\r\\n])*"|\'(?:[^\'\\\\\\r\\n]|\\\\[^\\r\\n])*\'|["\'][^\\r\\n]*|[^ \\t\\r\\n\\f\\v;&,\'")\\]}]+)';
/**
 * `key=value` / `key: value`. When whitespace follows the separator the value must not read as
 * prose (`password: must be at least 8 characters`, `The token = operator is invalid`):
 * a lower-case word followed by another word is left alone.
 */
const SECRET_ASSIGNMENT = new RegExp(
  `(${SECRET_KEY_NAME}["']?[ \\t]*[=:](?:[ \\t]+(?![a-z]+[ \\t]+[A-Za-z])|(?![ \\t])))${ALREADY_REDACTED}${SECRET_VALUE}`,
  'gi',
);

/** Short query-parameter names that carry secrets only inside a query string. */
const SECRET_QUERY_PARAMETER = new RegExp(`([?&](?:sig|signature|code|key)=)${ALREADY_REDACTED}[^ \\t\\r\\n\\f\\v&#'")\\]}]+`, 'g');

/**
 * `Bearer <token>` outside an Authorization header: only a token-shaped value (16+ characters,
 * not a plain lower-case word) so that "Bearer authentication is required" stays readable.
 */
const BARE_AUTHORIZATION_VALUE =
  /\b([Bb]earer|BEARER|[Bb]asic|BASIC)[ \t]+(?![a-z]+(?![A-Za-z0-9._~+\/=-]))[A-Za-z0-9._~+\/=-]{16,}/g;

const KNOWN_SECRET_FORMAT =
  /(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+|whsec_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)/g;

const SLACK_WEBHOOK = new RegExp(`(hooks\\.slack\\.com/services/)${ALREADY_REDACTED}[A-Za-z0-9/]+`, 'g');

// ---------------------------------------------------------------------------
// 3. SQL: statements with UPPER-CASE keywords only (lower-case text is treated as prose)
// ---------------------------------------------------------------------------

const SQL_NAME = '(?:[A-Za-z0-9_$]+|"[^"\\r\\n]{1,128}"|`[^`\\r\\n]{1,128}`|\\[[^\\]\\r\\n]{1,128}\\])';
const SQL_QUALIFIED_NAME = `${SQL_NAME}(?:\\.${SQL_NAME}){0,3}`;
/** Whitespace inside a statement head: spaces and at most one line break (never a blank line). */
const SQL_GAP = '(?:[ \\t]+(?:\\r?\\n[ \\t]*)?|\\r?\\n[ \\t]*)';
const SQL_COMPARISON = `(?:[ \\t]*(?:=|<|>|!=)|${SQL_GAP}(?:LIKE|IN|BETWEEN)\\b|${SQL_GAP}IS${SQL_GAP}(?:NOT${SQL_GAP})?NULL\\b)`;
const SQL_ALIAS = `(?:${SQL_GAP}(?:AS${SQL_GAP})?[A-Za-z0-9_$]+)?`;

/**
 * Starts of statements (or clauses). Keywords are matched case-sensitively in upper case and every
 * alternative except `SELECT` carries its own structure; `SELECT` is confirmed by `isSelectStatement`.
 */
const SQL_START = new RegExp(
  `\\b(?:${[
    'SELECT(?=[ \\t\\r\\n])',
    `INSERT${SQL_GAP}INTO${SQL_GAP}${SQL_NAME}`,
    `DELETE${SQL_GAP}FROM${SQL_GAP}${SQL_NAME}`,
    `UPDATE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_ALIAS}${SQL_GAP}SET\\b`,
    `(?:CREATE|ALTER|DROP)${SQL_GAP}(?:(?:OR${SQL_GAP}REPLACE|TEMP|TEMPORARY|UNLOGGED|UNIQUE|MATERIALIZED|GLOBAL|LOCAL)${SQL_GAP}){0,2}(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA|SEQUENCE|USER|ROLE|LOGIN|FUNCTION|PROCEDURE|TRIGGER)\\b`,
    `TRUNCATE${SQL_GAP}(?:TABLE${SQL_GAP})?${SQL_NAME}`,
    `IDENTIFIED${SQL_GAP}BY\\b`,
    `CALL${SQL_GAP}[A-Za-z0-9_$.]+[ \\t]*\\(`,
    `EXEC(?:UTE)?${SQL_GAP}[A-Za-z0-9_$.]+`,
    `FROM${SQL_GAP}"[^"\\r\\n]{1,128}"\\."`,
    `FROM${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_ALIAS}${SQL_GAP}WHERE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_COMPARISON}`,
    `FROM${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_ALIAS}${SQL_GAP}(?:(?:INNER|LEFT|RIGHT|FULL|CROSS)${SQL_GAP}(?:OUTER${SQL_GAP})?)?JOIN${SQL_GAP}${SQL_NAME}`,
    `WHERE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_COMPARISON}`,
    `SET${SQL_GAP}${SQL_QUALIFIED_NAME}[ \\t]*=`,
    'VALUES[ \\t]*\\(',
  ].join('|')})`,
  'g',
);

/** `SELECT` that is followed by a literal, `*`, a number or a function call needs no `FROM`. */
const SQL_SELECT_EXPRESSION = /SELECT[ \t\r\n]+(?:['*0-9]|DISTINCT\b|TOP\b|[A-Za-z_][A-Za-z0-9_.]{0,64}\()/y;
const SQL_FROM = /\bFROM\b/g;
/** A following line that opens with a clause keyword (or the SQLAlchemy parameter line) continues the statement. */
const SQL_CONTINUATION_LINE =
  /[ \t]*(?:(?:SELECT|FROM|WHERE|AND|OR|SET|VALUES|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|ON|GROUP|ORDER|HAVING|LIMIT|OFFSET|RETURNING|UNION|INTO|WITH|AS|CASE|WHEN|THEN|ELSE|END|IN|NOT|EXISTS|USING)\b|[(),]|\[parameters:)/y;
/** A line that ends with one of these is not finished: the next line belongs to the statement. */
const SQL_OPEN_LINE_END =
  /(?:[,(=]|(?:^|[^A-Za-z0-9_])(?:SELECT|DISTINCT|FROM|WHERE|AND|OR|SET|VALUES|ON|BY|INTO|JOIN|AS|IN|UPDATE|TABLE|LIKE|NOT|WHEN|THEN|ELSE))$/;

/** Database error messages name objects in quotes: `relation "users"`, `Duplicate entry '...' for key '...'`. */
const SQL_OBJECT_NAME =
  /\b(relation|table|column|constraint|database|schema|role|user|index|key|entry|view|sequence)[ \t]+(?:"[^"\r\n]{1,128}"|'[^'\r\n]{1,128}'|`[^`\r\n]{1,128}`)/gi;

function lineEndFrom(text: string, position: number): number {
  const end = text.indexOf('\n', position);
  return end === -1 ? text.length : end;
}

/** End (exclusive) of the pretty-printed statement whose first line ends at `firstLineEnd`. */
function sqlStatementEnd(text: string, firstLineEnd: number): number {
  let lineStart = text.lastIndexOf('\n', firstLineEnd - 1) + 1;
  let lineEnd = firstLineEnd;
  for (;;) {
    let contentEnd = lineEnd;
    while (contentEnd > lineStart && (text[contentEnd - 1] === ' ' || text[contentEnd - 1] === '\t' || text[contentEnd - 1] === '\r')) {
      contentEnd--;
    }
    if (lineEnd >= text.length || text[contentEnd - 1] === ';') return lineEnd;
    const nextStart = lineEnd + 1;
    const nextEnd = lineEndFrom(text, nextStart);
    let nextContent = nextStart;
    while (nextContent < nextEnd && (text[nextContent] === ' ' || text[nextContent] === '\t' || text[nextContent] === '\r')) {
      nextContent++;
    }
    if (nextContent === nextEnd) return lineEnd; // boş satır ifadeyi bitirir
    SQL_CONTINUATION_LINE.lastIndex = nextStart;
    const continues =
      SQL_CONTINUATION_LINE.test(text) || SQL_OPEN_LINE_END.test(text.slice(Math.max(lineStart, contentEnd - 12), contentEnd));
    if (!continues) return lineEnd;
    lineStart = nextStart;
    lineEnd = nextEnd;
  }
}

/**
 * Redacts recognised statements from their keyword to the end of the statement.
 * The statement end and the next `FROM` are remembered between candidates, so a text full of
 * unconfirmed `SELECT` words is still scanned once.
 */
function redactSqlStatements(text: string): string {
  let result = '';
  let copied = 0;
  let chainStart = -1;
  let chainEnd = -1;
  let fromSearched = -1;
  let fromFound = -1;
  SQL_START.lastIndex = 0;
  for (let match = SQL_START.exec(text); match !== null; match = SQL_START.exec(text)) {
    const start = match.index;
    const headEnd = start + match[0].length;
    if (!(headEnd >= chainStart && headEnd <= chainEnd)) {
      const firstLineEnd = lineEndFrom(text, headEnd);
      chainStart = text.lastIndexOf('\n', firstLineEnd - 1) + 1;
      chainEnd = sqlStatementEnd(text, firstLineEnd);
    }
    const end = chainEnd;

    if (match[0] === 'SELECT') {
      SQL_SELECT_EXPRESSION.lastIndex = start;
      let confirmed = SQL_SELECT_EXPRESSION.test(text);
      if (!confirmed) {
        if (fromSearched === -1 || (fromFound !== -1 && fromFound < headEnd)) {
          SQL_FROM.lastIndex = headEnd;
          const found = SQL_FROM.exec(text);
          fromFound = found === null ? -1 : found.index;
          fromSearched = headEnd;
        }
        confirmed = fromFound !== -1 && fromFound < end;
      }
      if (!confirmed) continue;
    }

    let keywordEnd = start;
    while (keywordEnd < headEnd && text.charCodeAt(keywordEnd) >= 65 && text.charCodeAt(keywordEnd) <= 90) keywordEnd++;
    result += `${text.slice(copied, start)}${text.slice(start, keywordEnd)} ${MARKERS.REDACTED_DB}`;
    copied = end;
    SQL_START.lastIndex = end;
  }
  return result + text.slice(copied);
}

// ---------------------------------------------------------------------------
// 4. File paths: redacted to `[PATH]/<file name>`; no directory name survives
// ---------------------------------------------------------------------------

/** Characters that can never be part of a path in a log line. */
const PATH_STOP = '\\r\\n:*?"\'<>|`';
const NOT_INSIDE_WORD = '(?<![A-Za-z0-9_/\\\\.-])';
/** Directories that only exist as filesystem roots; a route such as `/api/users/42` is not a file path. */
const POSIX_ROOTS = 'Users|home|root|var|opt|srv|app|usr|etc|tmp|mnt|private|workspace|workspaces|data|proc|run|builds|github';
const FILE_NAME_CHARACTER = '[A-Za-z0-9_.@~+%$-]';

/**
 * Group 1: a path that starts at a filesystem root (the body is found by `rootedPathEnd`).
 * Group 2: any other slash-separated token; it is a file path only when it ends in a file extension.
 */
const PATH_ROOT = [
  'file:///?(?:[A-Za-z]:[/\\\\])?', // file URL
  '(?<![A-Za-z0-9])[A-Za-z]:(?:\\\\+|/(?!/))', // Windows drive, either slash
  '(?<![A-Za-z0-9:/\\\\])\\\\\\\\(?=[A-Za-z0-9_.$-])', // UNC share
  `(?<![A-Za-z0-9._~/\\\\$@%+\\])-])/(?:${POSIX_ROOTS})(?=[/\\\\])`, // POSIX root
  `${NOT_INSIDE_WORD}~[A-Za-z0-9_.-]*(?=[/\\\\])`, // home directory
].join('|');
const PATH_CANDIDATE = new RegExp(
  `(${PATH_ROOT})|((?<![A-Za-z0-9_.~/\\\\$@%+:\\]-])(?:${FILE_NAME_CHARACTER}+)?(?:[/\\\\]+${FILE_NAME_CHARACTER}+)+)`,
  'g',
);
const PATH_ROOT_HERE = new RegExp(PATH_ROOT, 'y');

/** One space-free piece of a path; may contain parentheses ("Files (x86)\Acme"). */
const PATH_PIECE = new RegExp(`[^ \\t\\f\\v${PATH_STOP};,=]*`, 'y');
const FILE_EXTENSION = /\.[A-Za-z][A-Za-z0-9]{0,9}$/;
const HAS_LETTER = /[A-Za-z]/;
/** How many plain words may sit between two pieces of a directory name ("My Secret Project Files/src"). */
const MAX_WORDS_INSIDE_DIRECTORY_NAME = 3;

function trimClosers(text: string, start: number, end: number): number {
  while (end > start && (text[end - 1] === ')' || text[end - 1] === ']' || text[end - 1] === '}' || text[end - 1] === '.')) end--;
  return end;
}

function fileNameOf(path: string): string {
  let cut = path.length;
  while (cut > 0 && path[cut - 1] !== '/' && path[cut - 1] !== '\\') cut--;
  const name = path.slice(cut);
  return FILE_EXTENSION.test(name) ? name : '';
}

function redactedPath(path: string): string {
  const name = fileNameOf(path);
  // Uzantısız son parça bir dizin adıdır (kullanıcı adı, proje adı); tutulmaz.
  return name === '' ? MARKERS.PATH : `${MARKERS.PATH}/${name}`;
}

/**
 * End of a path that starts at a filesystem root. Directory names may contain spaces
 * ("/Users/John Smith/Secret Project/src/db.ts"): the path is extended across single spaces
 * while a following piece still contains a separator, and it ends at the first piece that is a
 * file name. Bir dosya adından sonra gelen düz yazı ("... secret.txt not found") yola katılmaz.
 */
function rootedPathEnd(text: string, bodyStart: number): number {
  PATH_PIECE.lastIndex = bodyStart;
  PATH_PIECE.test(text);
  let pieceEnd = PATH_PIECE.lastIndex;
  let end = trimClosers(text, bodyStart, pieceEnd);
  if (end !== pieceEnd || fileNameOf(text.slice(bodyStart, end)) !== '') return end;

  let words = 0;
  while (words <= MAX_WORDS_INSIDE_DIRECTORY_NAME && text[pieceEnd] === ' ') {
    const pieceStart = pieceEnd + 1;
    PATH_ROOT_HERE.lastIndex = pieceStart;
    if (PATH_ROOT_HERE.test(text)) break; // yeni bir kök: ayrı yol
    PATH_PIECE.lastIndex = pieceStart;
    PATH_PIECE.test(text);
    pieceEnd = PATH_PIECE.lastIndex;
    if (pieceEnd === pieceStart) break;
    const trimmedEnd = trimClosers(text, pieceStart, pieceEnd);
    const piece = text.slice(pieceStart, trimmedEnd);
    const hasSeparator = piece.includes('/') || piece.includes('\\');
    if (hasSeparator && HAS_LETTER.test(piece)) {
      end = trimmedEnd;
      words = 0;
      if (trimmedEnd !== pieceEnd || fileNameOf(piece) !== '') break;
    } else if (words === 0 && FILE_EXTENSION.test(piece)) {
      end = trimmedEnd; // "my notes.txt": son parçada da boşluk olabilir
      break;
    } else {
      words++;
    }
  }
  return end;
}

function redactPaths(text: string): string {
  let result = '';
  let copied = 0;
  PATH_CANDIDATE.lastIndex = 0;
  for (let match = PATH_CANDIDATE.exec(text); match !== null; match = PATH_CANDIDATE.exec(text)) {
    const start = match.index;
    let end = start + match[0].length;
    let replacement: string;
    if (match[1] !== undefined) {
      end = rootedPathEnd(text, end);
      replacement = redactedPath(text.slice(start, end));
    } else {
      const name = fileNameOf(match[0]);
      if (name === '') {
        PATH_CANDIDATE.lastIndex = end;
        continue; // `/api/users/42`, `text/html`, `11/30/2026`: dosya yolu değil
      }
      replacement = `${MARKERS.PATH}/${name}`;
    }
    result += text.slice(copied, start) + replacement;
    copied = end;
    PATH_CANDIDATE.lastIndex = Math.max(end, start + 1);
  }
  return result + text.slice(copied);
}

// ---------------------------------------------------------------------------
// 5. IP addresses
// ---------------------------------------------------------------------------

/** Candidate only; `redactIpv6` decides. Starting at a boundary keeps `Foo::bar` and `12:34:56` intact. */
const IPV6_CANDIDATE = /(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z:])/g;

/** Not after `version ` and not followed by a further `.digit`, so `version 1.2.3.4` and `1.2.3.4.5` stay. */
const IPV4_ADDRESS =
  /(?<![0-9A-Za-z.])(?<!version )(?<!Version )(?<!VERSION )(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})(?![0-9A-Za-z]|\.[0-9])/g;

const DECIMAL_DIGIT = /[0-9]/;

/** `abc::def` and `dead::beef` are identifiers more often than addresses: require a digit or three groups. */
function looksLikeIpv6(candidate: string): boolean {
  if (DECIMAL_DIGIT.test(candidate)) return parseIpv6(candidate) !== null;
  let groups = 0;
  for (const part of candidate.split(':')) if (part !== '') groups++;
  return groups >= 3 && parseIpv6(candidate) !== null;
}

function redactIpv6(match: string): string {
  // Cümle sonu noktası ya da `adres:` biçimindeki iki nokta adaya dahil olabilir; en fazla iki
  // karakter geri çekilerek denenir.
  for (let trimmed = 0; trimmed <= 2 && trimmed < match.length; trimmed++) {
    const candidate = match.slice(0, match.length - trimmed);
    if (candidate.indexOf(':') !== candidate.lastIndexOf(':') && looksLikeIpv6(candidate)) {
      return `${MARKERS.REDACTED_IP}${match.slice(match.length - trimmed)}`;
    }
    const last = candidate[candidate.length - 1];
    if (last !== '.' && last !== ':') break;
  }
  return match;
}

/**
 * One pass over the text. Order matters: key blocks and URLs first (they contain `/`, `:` and
 * digits the later passes would split), then secrets, SQL, paths and finally IP addresses.
 */
function redactOnce(text: string): string {
  const withoutSecrets = text
    .replace(PRIVATE_KEY_BLOCK, MARKERS.REDACTED_PRIVATE_KEY)
    .replace(URL_TOKEN, redactUrl)
    .replace(AUTHORIZATION_HEADER, redactAuthorization)
    .replace(COOKIE_HEADER, `$1${MARKERS.REDACTED}`)
    .replace(SECRET_ASSIGNMENT, `$1${MARKERS.REDACTED}`)
    .replace(SECRET_QUERY_PARAMETER, `$1${MARKERS.REDACTED}`)
    .replace(BARE_AUTHORIZATION_VALUE, `$1 ${MARKERS.REDACTED}`)
    .replace(KNOWN_SECRET_FORMAT, MARKERS.REDACTED_SECRET)
    .replace(SLACK_WEBHOOK, `$1${MARKERS.REDACTED_SECRET}`);
  const withoutSql = redactSqlStatements(withoutSecrets).replace(SQL_OBJECT_NAME, `$1 ${MARKERS.REDACTED_DB}`);
  return redactPaths(withoutSql).replace(IPV6_CANDIDATE, redactIpv6).replace(IPV4_ADDRESS, MARKERS.REDACTED_IP);
}

/** A second pass almost always confirms the first; the bound only guards against pathological input. */
const MAX_REDACTION_PASSES = 6;

/**
 * Redacts sensitive data from arbitrary text (an error message, a log line, a stack trace).
 *
 * Idempotent: redacting the result again changes nothing. Bir geçişin yerleştirdiği işaret
 * komşu metnin sınırlarını değiştirebilir (ör. bir adresin hemen ardından gelen yol); bu yüzden
 * metin değişmeyene kadar yeniden taranır.
 */
export function redactSensitiveText(text: string): string {
  let current = text;
  for (let pass = 0; pass < MAX_REDACTION_PASSES; pass++) {
    const next = redactOnce(current);
    if (next === current) break;
    current = next;
  }
  return current;
}

// ---------------------------------------------------------------------------
// 6. Describing thrown values and bounding the output
// ---------------------------------------------------------------------------

/** Longest text returned by `sanitizeStackTrace` (and sent to a client with `maskErrors: false`). */
export const MAX_SANITIZED_LENGTH = 16_384;
/** Input beyond this is not scanned at all. */
const MAX_SCANNED_LENGTH = 262_144;
const TRUNCATION_MARK = '…[truncated]';
const MAX_JSON_DEPTH = 8;
const MAX_JSON_NODES = 1_000;

function stableNumber(value: number): string {
  if (!Number.isFinite(value)) return 'null';
  const magnitude = Math.abs(value);
  if (Number.isInteger(value)) return magnitude < 1e21 ? String(value) : 'null';
  // Bu aralığın dışında JavaScript ve Python sayıyı farklı yazar (üstel gösterim).
  return magnitude >= 1e-4 && magnitude < 1e16 ? String(value) : 'null';
}

function isPlainContainer(value: object): boolean {
  if (Array.isArray(value)) return true;
  const prototype = Object.getPrototypeOf(value);
  return (prototype === Object.prototype || prototype === null) && (value as { toString?: unknown }).toString === prototype?.toString;
}

/**
 * JSON with one spelling in both languages: no spaces, insertion order, integers as digits,
 * anything JSON cannot carry as `null`. Bounded in depth and size.
 */
function stableJson(value: unknown, depth: number, budget: { nodes: number }): string {
  if (budget.nodes-- <= 0 || depth > MAX_JSON_DEPTH) return 'null';
  if (value === null || value === undefined) return 'null';
  if (typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') return stableNumber(value);
  if (typeof value === 'bigint') return value.toString();
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value !== 'object') return 'null';
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let index = 0; index < value.length && budget.nodes > 0; index++) items.push(stableJson(value[index], depth + 1, budget));
    return `[${items.join(',')}]`;
  }
  if (!isPlainContainer(value)) return 'null';
  const members: string[] = [];
  for (const key of Object.keys(value)) {
    if (budget.nodes <= 0) break;
    const member = (value as Record<string, unknown>)[key];
    if (member === undefined || typeof member === 'function' || typeof member === 'symbol') continue;
    members.push(`${JSON.stringify(key)}:${stableJson(member, depth + 1, budget)}`);
  }
  return `{${members.join(',')}}`;
}

/**
 * Turns any thrown value into text without trusting it: `toString` and getters may throw, and a
 * plain object would otherwise be logged as `[object Object]`. Plain data (objects, arrays,
 * numbers, `null`) is written as compact JSON, identically in the Python package.
 */
export function describeThrowable(value: unknown): string {
  try {
    if (value instanceof Error) {
      return typeof value.stack === 'string' && value.stack !== '' ? value.stack : `${value.name}: ${value.message}`;
    }
    if (typeof value === 'string') return value;
    if (value === undefined) return 'undefined';
    if (typeof value === 'object' && value !== null ? isPlainContainer(value) : typeof value !== 'symbol' && typeof value !== 'function') {
      return stableJson(value, 0, { nodes: MAX_JSON_NODES });
    }
    return String(value);
  } catch {
    return `[unprintable ${typeof value}]`;
  }
}

/**
 * Redacts `text` and bounds the result. The cut is made AFTER redaction, so a secret that
 * straddles the limit is never returned in part; oversized input is first cut at a whitespace
 * boundary (no token is split) before it is scanned.
 */
export function sanitizeText(text: string): string {
  let scanned = text;
  let truncated = false;
  if (scanned.length > MAX_SCANNED_LENGTH) {
    // Sınırı aşan parça (içinde yarım bir sır olabilir) tümüyle atılır: son boşluğa kadar geri gidilir.
    let cut = MAX_SCANNED_LENGTH;
    while (cut > 0 && scanned[cut] !== ' ' && scanned[cut] !== '\n' && scanned[cut] !== '\t' && scanned[cut] !== '\r') cut--;
    scanned = scanned.slice(0, cut);
    truncated = true;
  }
  const redacted = redactSensitiveText(scanned);
  if (redacted.length <= MAX_SANITIZED_LENGTH && !truncated) return redacted;
  return `${redacted.slice(0, MAX_SANITIZED_LENGTH)}${TRUNCATION_MARK}`;
}

/**
 * Sanitizes stack trace content by redacting sensitive information:
 * private-key blocks, credentials in URLs and whole data-store connection strings, credential
 * headers, `password=`-style pairs and well-known API key formats, SQL statements, file paths
 * (POSIX, Windows, UNC, with spaces) and IPv4/IPv6 addresses. At most `MAX_SANITIZED_LENGTH`
 * characters are returned.
 *
 * @param error - An Error object, a string, or any other thrown value
 * @returns The sanitized string with all sensitive data replaced by safe markers
 */
export function sanitizeStackTrace(error: unknown): string {
  return sanitizeText(describeThrowable(error));
}
