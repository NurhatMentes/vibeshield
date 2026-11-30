/**
 * VibeShield Stack Trace Sanitizer
 *
 * Prevents sensitive information from leaking through error stack traces and messages.
 * Redacts credentials in URLs, secrets, SQL statements, file paths and IP addresses.
 *
 * Tasarım notları:
 * - Her desen bir sınır koşuluyla başlar ve yalnızca sınırlı ya da tek anlamlı tekrarlar içerir;
 *   düşmanca girdide de doğrusal zamanda çalışır. Karar gerektiren işler (hangi `@` kimlik
 *   bilgisini bitirir, bu aday gerçekten IPv6 mı, yolun hangi kısmı proje içi) desenle değil,
 *   eşleşme üzerinde çalışan küçük fonksiyonlarla verilir.
 * - Desenler ve çıktılar Python sürümüyle birebir aynıdır (`test-vectors/stack-sanitizer.json`).
 *   Bu yüzden `\s`, `\w`, `.` gibi iki dilde farklı davranan kısaltmalar yerine açık karakter
 *   sınıfları kullanılır.
 * - Sezgiseldir: tanınan biçimleri kapatır, serbest metindeki her sırrı bulamaz.
 *
 * Zero external dependencies.
 */

import { parseIpv6 } from '../network/ip-literal.js';

/** Redaction markers */
export const MARKERS = {
  PROJECT_ROOT: '[PROJECT_ROOT]/...',
  NODE_MODULES: '[NODE_MODULES]/...',
  PYTHON_ENV: '[PYTHON_ENV]/...',
  REDACTED_IP: '[REDACTED_IP]',
  REDACTED_DB: '[REDACTED_DB_INFO]',
  REDACTED_CREDENTIALS: '[REDACTED_CREDENTIALS]',
  REDACTED_SECRET: '[REDACTED_SECRET]',
  REDACTED: '[REDACTED]',
} as const;

// ---------------------------------------------------------------------------
// 1. URLs: credentials in any scheme, whole connection strings for data stores
// ---------------------------------------------------------------------------

/** `scheme://rest-up-to-whitespace`; the scheme may only start at a boundary so letter runs are scanned once. */
const URL_TOKEN = /(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{0,31}):\/\/([^ \t\r\n\f\v]+)/g;

/** Schemes whose URLs are connection strings: host, port and database name are sensitive too. */
const DATA_STORE_SCHEMES: ReadonlySet<string> = new Set([
  'postgres', 'postgresql', 'mysql', 'mariadb', 'mongodb', 'redis', 'rediss', 'mssql', 'sqlserver', 'sqlite',
  'oracle', 'clickhouse', 'cockroachdb', 'cassandra', 'couchbase', 'neo4j', 'bolt', 'memcached', 'db2',
  'snowflake', 'redshift', 'trino', 'presto', 'amqp', 'amqps', 'kafka', 'nats', 'mqtt', 'ldap', 'ldaps',
]);

const TRAILING_PUNCTUATION = ')]}\'",.;>';

function redactUrl(_match: string, scheme: string, rest: string): string {
  // Parola `,` `/` `:` gibi her noktalamayı içerebilir: kimlik bilgisi son `@` işaretine kadar sürer.
  const at = rest.lastIndexOf('@');
  let end = rest.length;
  while (end > at + 1 && TRAILING_PUNCTUATION.includes(rest[end - 1])) end--;
  const trailing = rest.slice(end);

  const family = scheme.toLowerCase().split('+')[0];
  if (DATA_STORE_SCHEMES.has(family)) return `${MARKERS.REDACTED_DB}${trailing}`;
  if (at === -1) return `${scheme}://${rest}`;
  return `${scheme}://${MARKERS.REDACTED_CREDENTIALS}@${rest.slice(at + 1, end)}${trailing}`;
}

// ---------------------------------------------------------------------------
// 2. Secrets: key=value pairs, Authorization schemes, well-known key formats
// ---------------------------------------------------------------------------

const SECRET_ASSIGNMENT =
  /((?:password|passwd|passphrase|pwd|secret|token|(?:api|access|secret|private)[_-]?key|apikey|client[_-]?secret)["']?[ \t]*[=:][ \t]*)(?!\[REDACTED)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^ \t\r\n\f\v;&,'")\]}]+)/gi;

const AUTHORIZATION_VALUE = /\b(Bearer|bearer|Basic)[ \t]+[A-Za-z0-9._~+\/=-]{8,}/g;

const KNOWN_SECRET_FORMAT =
  /(?<![A-Za-z0-9_-])(?:sk-[A-Za-z0-9_-]{16,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]+|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]*)/g;

// ---------------------------------------------------------------------------
// 3. SQL: only inside recognised statements (never bare English words)
// ---------------------------------------------------------------------------

const SQL_NAME = '(?:[A-Za-z0-9_$]+|"[^"\\r\\n]{1,128}"|`[^`\\r\\n]{1,128}`|\\[[^\\]\\r\\n]{1,128}\\])';
const SQL_QUALIFIED_NAME = `${SQL_NAME}(?:\\.${SQL_NAME}){0,3}`;
const SQL_GAP = '[ \\t]+';
const SQL_COMPARISON = `(?:[ \\t]*(?:=|<|>|!=)|${SQL_GAP}(?:LIKE|IN|BETWEEN)\\b|${SQL_GAP}IS${SQL_GAP}(?:NOT${SQL_GAP})?NULL\\b)`;
const SQL_ALIAS = `(?:${SQL_GAP}(?:AS${SQL_GAP})?[A-Za-z0-9_$]+)?`;

/**
 * Starts of statements (or clauses) that are unmistakably SQL. A bare `update`, `from` or `join`
 * in a sentence does not match: every alternative needs the structure that follows the keyword.
 */
const SQL_STATEMENT_STARTS: ReadonlyArray<string> = [
  `SELECT${SQL_GAP}(?:DISTINCT${SQL_GAP}|TOP${SQL_GAP}[0-9]+${SQL_GAP})?(?:\\*|${SQL_QUALIFIED_NAME}(?:[ \\t]*[,(]|${SQL_GAP}(?:FROM|AS)\\b))`,
  `INSERT${SQL_GAP}INTO${SQL_GAP}${SQL_NAME}`,
  `DELETE${SQL_GAP}FROM${SQL_GAP}${SQL_NAME}`,
  `UPDATE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_GAP}SET${SQL_GAP}${SQL_QUALIFIED_NAME}[ \\t]*=`,
  `(?:CREATE|ALTER|DROP|TRUNCATE)${SQL_GAP}(?:(?:TEMP|TEMPORARY|UNLOGGED|UNIQUE|MATERIALIZED)${SQL_GAP})?(?:TABLE|INDEX|VIEW|DATABASE|SCHEMA|SEQUENCE)${SQL_GAP}${SQL_NAME}`,
  `FROM${SQL_GAP}"[^"\\r\\n]{1,128}"\\."`,
  `FROM${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_ALIAS}${SQL_GAP}WHERE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_COMPARISON}`,
  `FROM${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_ALIAS}${SQL_GAP}(?:(?:INNER|LEFT|RIGHT|FULL|CROSS)${SQL_GAP}(?:OUTER${SQL_GAP})?)?JOIN${SQL_GAP}${SQL_NAME}`,
  `WHERE${SQL_GAP}${SQL_QUALIFIED_NAME}${SQL_COMPARISON}`,
  `VALUES[ \\t]*\\(`,
];

/** Following lines that open with a clause keyword belong to the same (pretty-printed) statement. */
const SQL_CONTINUATION_LINE =
  '\\r?\\n[ \\t]*(?:(?:FROM|WHERE|AND|OR|SET|VALUES|JOIN|INNER|LEFT|RIGHT|FULL|CROSS|ON|GROUP|ORDER|HAVING|LIMIT|OFFSET|RETURNING|UNION|INTO)\\b|[()])[^\\r\\n]*';

/** A recognised statement is redacted to the end of its line: columns, tables and literals all go. */
const SQL_STATEMENT = new RegExp(`\\b(?:${SQL_STATEMENT_STARTS.join('|')})[^\\r\\n]*(?:${SQL_CONTINUATION_LINE})*`, 'gi');

/** Database error messages name objects in quotes: `relation "users"`, `Duplicate entry '...' for key '...'`. */
const SQL_OBJECT_NAME =
  /\b(relation|table|column|constraint|database|schema|role|user|index|key|entry|view|sequence)[ \t]+(?:"[^"\r\n]{1,128}"|'[^'\r\n]{1,128}'|`[^`\r\n]{1,128}`)/gi;

function redactSqlStatement(match: string): string {
  let end = 0;
  while (end < match.length && match[end] !== ' ' && match[end] !== '\t' && match[end] !== '(') end++;
  return `${match.slice(0, end)} ${MARKERS.REDACTED_DB}`;
}

// ---------------------------------------------------------------------------
// 4. File paths: any root, spaces in directory names, Windows drive and UNC paths
// ---------------------------------------------------------------------------

/** Characters that can never be part of a path in a log line. */
const PATH_STOP = '\\r\\n:*?"\'<>|`';
const NOT_INSIDE_WORD = '(?<![A-Za-z0-9_/\\\\.-])';

/** Where a path can begin. Every alternative is anchored by a look-behind, so scanning is linear. */
const PATH_START = new RegExp(
  [
    'file:///?(?:[A-Za-z]:[/\\\\])?', // file URL
    '(?<![A-Za-z0-9])[A-Za-z]:[/\\\\]+', // Windows drive, either slash
    '(?<![A-Za-z0-9:/\\\\])\\\\\\\\(?=[A-Za-z0-9_.$-])', // UNC share
    '(?<![A-Za-z0-9._~/\\\\$@%+\\])-])/(?=[A-Za-z0-9_.@~+-])', // absolute POSIX path
    `${NOT_INSIDE_WORD}~[A-Za-z0-9_.-]*[/\\\\]`, // home directory
    `${NOT_INSIDE_WORD}(?:\\.\\.[/\\\\])+`, // relative path leaving the project
    `${NOT_INSIDE_WORD}(?:node_modules|site-packages|dist-packages|\\.?venv)[/\\\\]`, // dependency directories
  ].join('|'),
  'g',
);

/** Path body without spaces: directories, then a final segment that stops at punctuation. */
const PATH_BODY = new RegExp(`(?:[^ \\t\\f\\v${PATH_STOP}/\\\\]+[/\\\\]+)*[^ \\t\\f\\v${PATH_STOP}/\\\\()\\[\\]{},;=]*`, 'y');
/** Everything up to the next character that cannot be in a path; may contain spaces and parentheses. */
const PATH_RUN = new RegExp(`[^${PATH_STOP};,=]*`, 'y');
const LINE_NUMBER_FOLLOWS = /:[0-9]/y;

const PYTHON_ENVIRONMENT_DIRECTORIES: ReadonlySet<string> = new Set(['site-packages', 'dist-packages', 'venv', '.venv']);
/** Directory names that start the project-relative part worth keeping for debugging. */
const PROJECT_DIRECTORIES: ReadonlySet<string> = new Set(['src', 'lib', 'dist', 'build', 'test', 'tests']);

function redactPath(path: string): string {
  const segments = path.split(/[/\\]+/).filter((segment) => segment !== '');
  // `/health` gibi tek parçalı bir yol dosya yolu değil, büyük olasılıkla bir rotadır.
  if (path.startsWith('/') && segments.length < 2) return path;
  if (segments.includes('node_modules')) return MARKERS.NODE_MODULES;
  if (segments.some((segment) => PYTHON_ENVIRONMENT_DIRECTORIES.has(segment))) return MARKERS.PYTHON_ENV;
  // Mutlak ön ek (kullanıcı dizini, dağıtım kökü) tümüyle atılır; yalnızca proje içi kısım kalır.
  const projectStart = segments.findIndex((segment, index) => PROJECT_DIRECTORIES.has(segment) && index < segments.length - 1);
  if (projectStart === -1) return MARKERS.PROJECT_ROOT;
  return `${MARKERS.PROJECT_ROOT}/${segments.slice(projectStart).join('/')}`;
}

/**
 * End of a path that may contain spaces ("/Users/John Smith/Secret Project/src/db.ts").
 * Boşluklu yol yalnızca nerede bittiği belli olduğunda kabul edilir: tırnak, `:satır` ya da
 * satır sonundaki `)`. Aksi halde `-1` döner ve boşluksuz biçim kullanılır; böylece bir yolun
 * ardından gelen düz yazı yutulmaz.
 */
function spacedPathEnd(text: string, bodyStart: number, runEnd: number): number {
  const next = text[runEnd];
  if (next === '"' || next === "'" || next === '`') return runEnd;
  if (next === ':') {
    LINE_NUMBER_FOLLOWS.lastIndex = runEnd;
    return LINE_NUMBER_FOLLOWS.test(text) ? runEnd : -1;
  }
  if (next === undefined || next === '\r' || next === '\n') {
    let end = runEnd;
    while (end > bodyStart && text[end - 1] === ')') end--;
    return end < runEnd ? end : -1;
  }
  return -1;
}

/**
 * Finds and redacts file paths. Written as a scan instead of one regular expression so that the
 * "path with spaces" attempt runs at most once over any part of the text (`deadUntil`).
 */
function redactPaths(text: string): string {
  let result = '';
  let copied = 0;
  let deadUntil = 0;
  PATH_START.lastIndex = 0;
  for (let start = PATH_START.exec(text); start !== null; start = PATH_START.exec(text)) {
    const bodyStart = start.index + start[0].length;
    let end = -1;
    if (bodyStart >= deadUntil) {
      PATH_RUN.lastIndex = bodyStart;
      PATH_RUN.test(text);
      const runEnd = PATH_RUN.lastIndex;
      end = spacedPathEnd(text, bodyStart, runEnd);
      // Bu koşunun içinden başlayan her aday aynı yerde biter; yeniden taranmaz.
      if (end === -1) deadUntil = runEnd;
    }
    if (end === -1) {
      PATH_BODY.lastIndex = bodyStart;
      PATH_BODY.test(text);
      end = PATH_BODY.lastIndex;
    }
    result += text.slice(copied, start.index) + redactPath(text.slice(start.index, end));
    copied = end;
    PATH_START.lastIndex = Math.max(end, start.index + 1);
  }
  return result + text.slice(copied);
}

// ---------------------------------------------------------------------------
// 5. IP addresses
// ---------------------------------------------------------------------------

/** Candidate only; `redactIpv6` decides. Starting at a boundary keeps `Foo::bar` and `12:34:56` intact. */
const IPV6_CANDIDATE = /(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,45}(?![0-9A-Za-z:])/g;

const IPV4_ADDRESS =
  /(?<![0-9A-Za-z.])(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9]{1,2})(?![0-9A-Za-z]|\.[0-9])/g;

const HEX_DIGIT = /[0-9A-Fa-f]/;

function redactIpv6(match: string): string {
  // Tek başına `::` (kod metni, kapsam işleci) adres değildir.
  if (!HEX_DIGIT.test(match)) return match;
  // Cümle sonu noktası ya da `adres:` biçimindeki iki nokta adaya dahil olabilir; en fazla iki
  // karakter geri çekilerek denenir.
  for (let trimmed = 0; trimmed <= 2 && trimmed < match.length; trimmed++) {
    const candidate = match.slice(0, match.length - trimmed);
    if (candidate.includes(':') && candidate.indexOf(':') !== candidate.lastIndexOf(':') && parseIpv6(candidate) !== null) {
      return `${MARKERS.REDACTED_IP}${match.slice(match.length - trimmed)}`;
    }
    const last = candidate[candidate.length - 1];
    if (last !== '.' && last !== ':') break;
  }
  return match;
}

/**
 * Redacts sensitive data from arbitrary text (an error message, a log line, a stack trace).
 *
 * Order matters: URLs first (they contain `/`, `:` and digits the later passes would split),
 * then secrets, SQL, paths and finally IP addresses.
 */
export function redactSensitiveText(text: string): string {
  const withoutSecrets = text
    .replace(URL_TOKEN, redactUrl)
    .replace(SECRET_ASSIGNMENT, `$1${MARKERS.REDACTED}`)
    .replace(AUTHORIZATION_VALUE, `$1 ${MARKERS.REDACTED}`)
    .replace(KNOWN_SECRET_FORMAT, MARKERS.REDACTED_SECRET)
    .replace(SQL_STATEMENT, redactSqlStatement)
    .replace(SQL_OBJECT_NAME, `$1 ${MARKERS.REDACTED_DB}`);
  return redactPaths(withoutSecrets).replace(IPV6_CANDIDATE, redactIpv6).replace(IPV4_ADDRESS, MARKERS.REDACTED_IP);
}

const MAX_DESCRIPTION_LENGTH = 16_384;

/**
 * Turns any thrown value into text without trusting it: `toString`/`toJSON` may throw,
 * and a plain object would otherwise be logged as `[object Object]`.
 */
export function describeThrowable(value: unknown): string {
  let text: string;
  try {
    if (value instanceof Error) {
      text = typeof value.stack === 'string' && value.stack !== '' ? value.stack : `${value.name}: ${value.message}`;
    } else if (typeof value === 'string') {
      text = value;
    } else {
      text = String(value);
      if (text.startsWith('[object ') && typeof value === 'object' && value !== null) {
        const json = JSON.stringify(value);
        if (typeof json === 'string') text = json;
      }
    }
  } catch {
    text = `[unprintable ${typeof value}]`;
  }
  return text.length > MAX_DESCRIPTION_LENGTH ? `${text.slice(0, MAX_DESCRIPTION_LENGTH)}…[truncated]` : text;
}

/**
 * Sanitizes stack trace content by redacting sensitive information:
 * credentials in URLs of any scheme and whole data-store connection strings, `password=`-style
 * pairs, bearer tokens and well-known API key formats, recognised SQL statements, absolute file
 * paths (POSIX, Windows, UNC, with spaces) and IPv4/IPv6 addresses.
 *
 * @param error - An Error object, a string, or any other thrown value
 * @returns The sanitized string with all sensitive data replaced by safe markers
 */
export function sanitizeStackTrace(error: unknown): string {
  return redactSensitiveText(describeThrowable(error));
}
